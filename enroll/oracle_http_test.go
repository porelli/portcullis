// oracle_http_test.go: the generators of Task 6a's vectors, Go 1.27.4's
// net/http as pure functions (no Rust sockets): the 1.22 ServeMux on
// enroll's own four muxes plus a synthetic one (gocompat/http_mux),
// CrossOriginProtection.Check (gocompat/http_cop), cookie reading and
// Cookie.String (gocompat/http_cookie), ParseForm / mime.ParseMediaType /
// BasicAuth / MaxBytesReader / LimitReader (gocompat/http_form), the
// handler-side answers (Error, NotFound, Redirect, DetectContentType,
// CanonicalMIMEHeaderKey: gocompat/http_answer) and the server's header
// limit (gocompat/http_header_limit, a real Go server on loopback).
//
// Records are one line, fields separated by spaces; a byte string is "x"
// followed by its hex, lists are hexList (oracle_gocompat_test.go).
package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"mime"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// capW is a ResponseWriter that keeps what the handler did: its header
// map, the first status and the body (the Answer before the server's
// write rules).
type capW struct {
	h    http.Header
	code int
	body bytes.Buffer
}

func newCapW() *capW { return &capW{h: http.Header{}} }

func (w *capW) Header() http.Header { return w.h }
func (w *capW) WriteHeader(code int) {
	if w.code == 0 {
		w.code = code
	}
}
func (w *capW) Write(p []byte) (int, error) {
	if w.code == 0 {
		w.code = 200
	}
	return w.body.Write(p)
}

// headerFields: "<n> x<key> <hexList values> ..." in sorted key order.
func headerFields(h http.Header) string {
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	f := []string{strconv.Itoa(len(keys))}
	for _, k := range keys {
		f = append(f, xf(k), hexList(h[k]))
	}
	return strings.Join(f, " ")
}

// answerFields: "<code> <header fields> x<body>".
func answerFields(w *capW) string {
	code := w.code
	if code == 0 {
		code = 200
	}
	return strconv.Itoa(code) + " " + headerFields(w.h) + " " + xf(w.body.String())
}

// ---------------------------------------------------------------- mux

// enrollMuxPatterns: the patterns enroll's mux constructors register, per
// listener (main.go publicMux, invite.go register / internalHandler /
// apiHandler, ssh.go registerSSH). generateMux checks them against the
// real muxes: the same pattern for every request, and every pattern hit.
var enrollMuxPatterns = []struct {
	name     string
	patterns []string
}{
	{"public", []string{"GET /healthz", "GET /invite/authorize", "GET /invite/{token}", "POST /invite/{token}"}},
	{"oidc", []string{"POST /oidc/token", "GET /oidc/jwks"}},
	{"api", []string{
		"POST /internal/invites",
		"GET /internal/certificates",
		"POST /internal/browser-certificates",
		"POST /internal/yubikey-certificates",
		"POST /internal/yubikey-certificates/renew",
		"POST /internal/certificates/revoke",
		"PUT /internal/ssh-roles/{hg}",
		"DELETE /internal/ssh-roles/{hg}",
		"GET /internal/ssh-roles",
		"POST /internal/ssh-certificates",
		"POST /internal/ssh-host-certificates",
		"GET /internal/ssh-ca",
		"POST /internal/nodes/sign",
		"POST /internal/nodes/revoke",
	}},
	{"local", []string{"POST /internal/invites"}},
}

// extraMuxPatterns: a synthetic mux for the parts of the 1.22 tree enroll
// doesn't register (no real mux to compare with): trailing-slash and
// {x...} multis, {$}, a host pattern, method-less patterns, an escaped
// literal.
var extraMuxPatterns = []string{
	"/",
	"GET /static/",
	"GET /files/{path...}",
	"/exact/{$}",
	"GET example.com/host/",
	"POST /b/{id}/c",
	"/b/{id}/d",
	"GET /b/lit/c",
	"/%61bc",
	"DELETE /items/{id}",
	"GET /items/{id}",
	"/tree/",
}

// realEnrollMuxes builds enroll's four muxes from its own constructors
// with stub services (nothing is called: only non-matching requests reach
// a real mux's ServeHTTP).
func realEnrollMuxes(t *testing.T) map[string]*http.ServeMux {
	t.Helper()
	inv, err := newInviteService("example.com", "", "", nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]*http.ServeMux{"public": publicMux(&Server{}, inv)}
	for name, h := range map[string]http.Handler{"oidc": inv.internalHandler(), "api": inv.apiHandler(false), "local": inv.apiHandler(true)} {
		m, ok := h.(*http.ServeMux)
		if !ok {
			t.Fatalf("mux %s: %T is not a *http.ServeMux", name, h)
		}
		out[name] = m
	}
	return out
}

// wildcardNames: the named wildcards of a pattern, in order.
func wildcardNames(p string) []string {
	var names []string
	for _, seg := range strings.Split(p, "/") {
		if strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}") && seg != "{$}" {
			names = append(names, strings.TrimSuffix(seg[1:len(seg)-1], "..."))
		}
	}
	return names
}

// stubMux registers patterns with handlers that record the match.
func stubMux(patterns []string) *http.ServeMux {
	m := http.NewServeMux()
	for _, p := range patterns {
		names := wildcardNames(p)
		m.HandleFunc(p, func(w http.ResponseWriter, r *http.Request) {
			f := []string{"M", xf(p), strconv.Itoa(len(names))}
			for _, n := range names {
				f = append(f, xf(n), xf(r.PathValue(n)))
			}
			w.Header().Set("X-Stub-Match", strings.Join(f, " "))
		})
	}
	return m
}

// muxRequestURIs: the request-target corpus, shared by every mux.
func muxRequestURIs(rng *rand.Rand) []string {
	fixed := []string{
		"/", "*", "", "//", "/.", "/..", "/./", "/../", "/a/..", "/a/../", "/%2e", "/%2e%2e", "/%2E/", "/%2F", "/%2f/",
		"/healthz", "/healthz/", "//healthz", "/./healthz", "/a/../healthz", "/healthz/..", "/healthz/.", "/%2e/healthz",
		"/heal%74hz", "/healthz%2F", "/HEALTHZ", "/healthz?x=1", "/healthz?", "/healthz#f", "/healthz%23f", "/healthz;x",
		"/invite", "/invite/", "/invite/abc", "/invite/a%2Fb", "/invite/a%2fb", "/invite/a/b", "/invite/authorize",
		"/invite/authorize/", "/invite/authoriz%65", "/invite/%61uthorize", "/invite/./authorize", "/invite//x",
		"/invite/x?y=1&z", "/invite/x/", "/invite/%zz", "/invite/%", "/invite/é", "/invite/%C3%A9", "/invite/a%00b",
		"/invite/a%20b", "/invite/a+b", "/invite/a;b", "/invite/a:b", "/invite/a@b", "/invite/..", "/invite/%2e%2e",
		"/invite/.%2e", "/invite/~x", "/invite/x\x80y", "/invite/x\xffy", "/invite/\"x\"", "/invite/<x>", "/invite/{x}",
		"/invite/a|b", "/invite/a\\b", "/invite/a^b", "/invite/a`b",
		"/internal/invites", "/internal/invites/", "/internal/ssh-roles", "/internal/ssh-roles/", "/internal/ssh-roles/hg1",
		"/internal/ssh-roles/hg1/", "/internal/ssh-roles/a%2Fb", "/internal/ssh-roles//", "/internal/ssh-roles/hg%31",
		"/internal/certificates", "/internal/certificates/revoke", "/internal/yubikey-certificates/renew",
		"/internal/nodes/sign", "/internal/ssh-ca", "/oidc/token", "/oidc/jwks", "/oidc/token/", "/oidc//token",
		"http://example.com/healthz", "https://x/invite/abc", "http://h", "http://h?q", "x:80", "example.com:443",
		"/static", "/static/", "/static/a/b", "/files", "/files/", "/files/a/b%2Fc", "/exact", "/exact/", "/exact/x",
		"/host", "/host/", "/host/x", "/b/1/c", "/b/1/d", "/b/lit/c", "/b/lit/d", "/b//c", "/abc", "/%61bc", "/%61%62c",
		"/items/7", "/items/", "/items/7/", "/tree", "/tree/", "/tree/x", "/tree?a=b", "/tree%2F", "/static?x",
		"/a/b/../../tree", "/tree/./", "/x//y//", "/%",
	}
	segs := []string{"healthz", "invite", "authorize", "internal", "invites", "ssh-roles", "hg", "oidc", "token", "jwks",
		"certificates", "revoke", "nodes", "sign", "static", "files", "exact", "b", "lit", "c", "d", "items", "tree", "abc",
		".", "..", "", "%2e", "%2E%2e", "%2F", "%61", "x%20y", "é", "%zz", "{$}", "a.b"}
	out := append([]string{}, fixed...)
	for range 80 {
		var b strings.Builder
		for range 1 + rng.IntN(4) {
			b.WriteString("/" + segs[rng.IntN(len(segs))])
		}
		if rng.IntN(5) == 0 {
			b.WriteString("/")
		}
		if rng.IntN(6) == 0 {
			b.WriteString("?q=" + segs[rng.IntN(len(segs))])
		}
		out = append(out, b.String())
	}
	return uniqStrings(out)
}

// muxRecord: one request through stub (and, for a non-match, real).
func muxRecord(t *testing.T, name string, real, stub *http.ServeMux, method, uri, host string, hit map[string]bool) string {
	t.Helper()
	in := xf(name) + " " + xf(method) + " " + xf(uri) + " " + xf(host)
	raw := method + " " + uri + " HTTP/1.1\r\n"
	if host != "" {
		raw += "Host: " + host + "\r\n"
	}
	raw += "\r\n"
	req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(raw)))
	if err != nil {
		return in + " E " + xf(err.Error())
	}
	_, sp := stub.Handler(req)
	if real != nil {
		if _, rp := real.Handler(req); rp != sp {
			t.Fatalf("mux %s: %s %q host %q: enroll's mux gives pattern %q, the stub %q", name, method, uri, host, rp, sp)
		}
	}
	w := newCapW()
	stub.ServeHTTP(w, req)
	if m := w.h.Get("X-Stub-Match"); m != "" {
		p := strings.Fields(m)[1]
		hit[p] = true
		return in + " " + m
	}
	if real != nil {
		w2 := newCapW()
		real.ServeHTTP(w2, req)
		if answerFields(w2) != answerFields(w) {
			t.Fatalf("mux %s: %s %q: enroll's mux answers %s, the stub %s", name, method, uri, answerFields(w2), answerFields(w))
		}
	}
	return in + " A " + answerFields(w)
}

// patternParseCases: pattern strings for parsePattern's errors (through
// Handle's panic on a fresh mux).
var patternParseCases = []string{
	"", "/", "GET /", "GET  /a", "GET\t/a", "get /a", "G T /a", "GE\x00T /a", "GET", "GET a", "a", "example.com",
	"example.com/", "{x}/", "ex{ample.com/", "GET /a/../b", "GET /a/./b", "GET //a", "/a/../b", "CONNECT /a/../b",
	"/{", "/{x", "/x}", "/a{x}", "/{x}a", "/{}", "/{...}", "/{x...}/a", "/{x...}", "/{$}", "/{$}/a", "/a/{$}",
	"/{x}/{x}", "/{x}/{y}", "/{1x}", "/{x1}", "/{_}", "/{x-y}", "/{x.y}", "/{$x}", "/a/{x}/", "/%zz", "/%61",
	"POST /invite/{token}", "GET /invite/authorize", "PUT /internal/ssh-roles/{hg}", "GET example.com/a",
	"GET example.com:80/a", "/a b", "GET /a b", "GET /a\tb",
}

func patternParseRecord(p string) (rec string) {
	defer func() {
		if r := recover(); r != nil {
			rec = "P " + xf(p) + " E " + xf(fmt.Sprint(r))
		}
	}()
	http.NewServeMux().Handle(p, http.NotFoundHandler())
	return "P " + xf(p) + " ok"
}

func generateMux(t *testing.T) {
	rng := oracleRand("http_mux")
	reals := realEnrollMuxes(t)
	uris := muxRequestURIs(rng)
	// Every pattern's own path (wildcards filled), plain and with a
	// trailing slash.
	var own []string
	for _, m := range enrollMuxPatterns {
		for _, p := range m.patterns {
			_, path, _ := strings.Cut(p, " ")
			path = strings.NewReplacer("{token}", "tok", "{hg}", "hg-1").Replace(path)
			own = append(own, path, path+"/")
		}
	}
	uris = uniqStrings(append(uris, own...))
	methods := []string{"GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "CONNECT", "get"}
	hosts := []string{"e", "x:8443", "", "example.com", "EXAMPLE.com", "example.com:99", "[::1]:80"}
	muxes := map[string][]string{}
	var records []string
	type spec struct {
		name     string
		patterns []string
		real     *http.ServeMux
	}
	var specs []spec
	for _, m := range enrollMuxPatterns {
		specs = append(specs, spec{m.name, m.patterns, reals[m.name]})
	}
	specs = append(specs, spec{"extra", extraMuxPatterns, nil})
	for _, s := range specs {
		muxes[s.name] = s.patterns
		stub := stubMux(s.patterns)
		hit := map[string]bool{}
		for i, uri := range uris {
			hs := hosts[:1]
			if i%12 == 0 || strings.Contains(uri, "host") {
				hs = hosts
			}
			for _, h := range hs {
				for _, m := range methods {
					records = append(records, muxRecord(t, s.name, s.real, stub, m, uri, h, hit))
				}
			}
		}
		for _, p := range s.patterns {
			if !hit[xf(p)] {
				t.Fatalf("mux %s: pattern %q is never matched by the corpus", s.name, p)
			}
		}
	}
	var parse []string
	for _, p := range patternParseCases {
		parse = append(parse, patternParseRecord(p))
	}
	writeVectors(t, "gocompat/http_mux", map[string]any{"muxes": muxes, "route": records, "parse": parse})
}

// ---------------------------------------------------------------- cop

func generateCOP(t *testing.T) {
	methods := []string{"GET", "HEAD", "OPTIONS", "POST", "PUT", "get"}
	sfs := [][]string{nil, {""}, {"same-origin"}, {"none"}, {"cross-site"}, {"same-site"}, {"Same-Origin"}, {" same-origin"},
		{"same-origin", "cross-site"}, {"cross-site", "same-origin"}, {"", "same-origin"}}
	origins := [][]string{nil, {""}, {"null"}, {"https://enroll.example.com"}, {"http://enroll.example.com"},
		{"https://enroll.example.com:8443"}, {"https://ENROLL.example.com"}, {"https://enroll.example.com/"},
		{"https://enroll.example.com/p"}, {"https://u@enroll.example.com"}, {"enroll.example.com"}, {"//enroll.example.com"},
		{"https://[::1]"}, {"https://enroll.example.com%2e"}, {"https://enroll.example.com?"}, {"https://enroll.example.com#f"},
		{"\x00"}, {"https://evil.example"}, {"https://enroll.example.com:"}, {"https://enroll%2Eexample.com"},
		{"https://evil.example", "https://enroll.example.com"}, {"https://enroll.example.com", "https://evil.example"},
		{"https://[::1]:8443"}, {"https://enroll.example.com\x7f"}, {"https://enroll.example.com:x"}}
	hosts := []string{"enroll.example.com", "enroll.example.com:8443", "ENROLL.example.com", "[::1]:8443", "", "enroll.example.com."}
	cop := http.NewCrossOriginProtection()
	var records []string
	for _, m := range methods {
		for _, s := range sfs {
			for _, o := range origins {
				for _, h := range hosts {
					req := &http.Request{Method: m, Host: h, Header: http.Header{}}
					if s != nil {
						req.Header["Sec-Fetch-Site"] = s
					}
					if o != nil {
						req.Header["Origin"] = o
					}
					res := "ok"
					if err := cop.Check(req); err != nil {
						res = "E " + xf(err.Error())
					}
					records = append(records, strings.Join([]string{xf(m), hexListNil(s), hexListNil(o), xf(h), res}, " "))
				}
			}
		}
	}
	// The handler's refusal answer (Error with the Check text).
	w := newCapW()
	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("cop: next handler reached") })
	req := &http.Request{Method: "POST", Host: "enroll.example.com", Header: http.Header{"Sec-Fetch-Site": {"cross-site"}}}
	cop.Handler(next).ServeHTTP(w, req)
	writeVectors(t, "gocompat/http_cop", map[string]any{"check": records, "refusal": answerFields(w)})
}

// ---------------------------------------------------------------- cookie

func cookieList(cs []*http.Cookie) string {
	f := []string{strconv.Itoa(len(cs))}
	for _, c := range cs {
		f = append(f, xf(c.Name), xf(c.Value), b01(c.Quoted))
	}
	return strings.Join(f, " ")
}

// httpCaptureLog runs f with the standard logger writing into a buffer, no
// prefix or flags (the lines Go's net/http logs through log.Printf).
func httpCaptureLog(f func()) string {
	var buf bytes.Buffer
	out, flags, prefix := log.Writer(), log.Flags(), log.Prefix()
	log.SetOutput(&buf)
	log.SetFlags(0)
	log.SetPrefix("")
	defer func() {
		log.SetOutput(out)
		log.SetFlags(flags)
		log.SetPrefix(prefix)
	}()
	f()
	return buf.String()
}

func generateCookie(t *testing.T) {
	rng := oracleRand("http_cookie")
	pieces := []string{"portcullis_invite", "=", ";", " ", "\t", "a", "b", "\"", "\\", ",", "x=y", "portcullis_invite=", "tok-_9",
		"\x00", "\x7f", "\xff", "é", "\r", "\n", "PORTCULLIS_INVITE", "portcullis invite", "=v", "==", ";;", "portcullis_invite=\"q\""}
	lines := []string{"", " ", ";", "portcullis_invite=abc", "portcullis_invite=", "portcullis_invite", "portcullis_invite=\"abc\"",
		"portcullis_invite=\"\"", "portcullis_invite=\"", "a=1; portcullis_invite=x; portcullis_invite=y", "a=1;portcullis_invite=x",
		" portcullis_invite = x ", "portcullis_invite=x y", "portcullis_invite=x,y", "portcullis_invite=x;", "portcullis_invite=a\"b",
		"portcullis_invite=a\\b", "Portcullis_invite=x", "portcullis_invite=\xe9", "x\x00=1; portcullis_invite=ok",
		"portcullis_invite=" + strings.Repeat("A", 43), strings.Repeat("a=b;", 2999) + "portcullis_invite=x",
		strings.Repeat("a=b;", 3000) + "portcullis_invite=x", "\tportcullis_invite=x\t", "portcullis_invite=\tx",
		"portcullis_invite=x\t", "=x; portcullis_invite=y", "portcullis_invite==x"}
	lines = append(lines, randPieces(rng, pieces, 600, 8)...)
	var read []string
	for i, l := range lines {
		sets := [][]string{{l}}
		if i%3 == 0 {
			sets = append(sets, []string{l, "portcullis_invite=second"}, []string{"portcullis_invite=first", l})
		}
		for _, vs := range sets {
			req := &http.Request{Header: http.Header{"Cookie": vs}}
			c, err := req.Cookie("portcullis_invite")
			one := "none"
			if err == nil {
				one = "C " + xf(c.Value) + " " + b01(c.Quoted)
			} else if !errors.Is(err, http.ErrNoCookie) {
				t.Fatalf("cookie: %v", err)
			}
			read = append(read, hexList(vs)+" "+cookieList(req.Cookies())+" "+one)
		}
	}
	// no Cookie header at all, and an empty name
	read = append(read, hexListNil(nil)+" "+cookieList((&http.Request{Header: http.Header{}}).Cookies())+" none")

	type cfg struct {
		name, value, path, domain string
		quoted                    bool
		maxAge                    int
		httpOnly, secure, part    bool
		sameSite                  http.SameSite
	}
	cases := []cfg{
		{name: "portcullis_invite", value: "tok", path: "/invite/", maxAge: 600, secure: true, httpOnly: true, sameSite: http.SameSiteLaxMode},
		{name: "portcullis_invite", value: "", path: "/invite/", maxAge: -1, secure: true, httpOnly: true, sameSite: http.SameSiteLaxMode},
	}
	names := []string{"portcullis_invite", "", "a b", "a;b", "a\x00", "é", "a=b", "A-z_09!#$%&'*+.^`|~", "\"x\""}
	values := []string{"", "tok", "a b", "a,b", "a\"b", "a;b", "a\\b", "a\x00b", "\x7f", "é", " lead", "trail ", "\"q\"", strings.Repeat("Z", 300)}
	paths := []string{"", "/invite/", "/a;b", "/a\x00b", "/é", "/ x"}
	domains := []string{"", "example.com", ".example.com", "example.com.", "-x.com", "x-.com", "1.2.3.4", "::1", "a..b", "a_b.com", strings.Repeat("a", 64) + ".com", "localhost", "é.com", "123"}
	for range 1500 {
		cases = append(cases, cfg{
			name: names[rng.IntN(len(names))], value: values[rng.IntN(len(values))], path: paths[rng.IntN(len(paths))],
			domain: domains[rng.IntN(len(domains))], quoted: rng.IntN(4) == 0, maxAge: []int{0, 1, -1, -7, 600, 86400}[rng.IntN(6)],
			httpOnly: rng.IntN(2) == 0, secure: rng.IntN(2) == 0, part: rng.IntN(4) == 0, sameSite: http.SameSite(rng.IntN(5)),
		})
	}
	var set []string
	for _, c := range cases {
		ck := &http.Cookie{Name: c.name, Value: c.value, Quoted: c.quoted, Path: c.path, Domain: c.domain, MaxAge: c.maxAge,
			HttpOnly: c.httpOnly, Secure: c.secure, Partitioned: c.part, SameSite: c.sameSite}
		var s string
		logged := httpCaptureLog(func() { s = ck.String() })
		// SetCookie adds the header only for a non-empty String.
		w := newCapW()
		httpCaptureLog(func() { http.SetCookie(w, ck) })
		if got := w.h.Values("Set-Cookie"); (s == "") != (len(got) == 0) || (s != "" && got[0] != s) {
			t.Fatalf("cookie: SetCookie %q vs String %q", got, s)
		}
		set = append(set, strings.Join([]string{xf(c.name), xf(c.value), b01(c.quoted), xf(c.path), xf(c.domain),
			strconv.Itoa(c.maxAge), b01(c.httpOnly), b01(c.secure), b01(c.part), strconv.Itoa(int(c.sameSite)), xf(s), xf(logged)}, " "))
	}
	writeVectors(t, "gocompat/http_cookie", map[string]any{"read": read, "set": set})
}

// ---------------------------------------------------------------- form

// chunkReader returns the chunks of data in the given sizes (the last
// size repeats), then io.EOF.
type chunkReader struct {
	data  []byte
	sizes []int
	i     int
}

func (r *chunkReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, io.EOF
	}
	n := r.sizes[min(r.i, len(r.sizes)-1)]
	r.i++
	n = min(n, len(p), len(r.data))
	copy(p, r.data[:n])
	r.data = r.data[n:]
	return n, nil
}

// readSeq: every Read of r with buffers of bufs (the last repeats) until
// an error, as "n:<n>:<err>" items.
func readSeq(r io.Reader, bufs []int) string {
	var f []string
	for i := 0; i < 1000; i++ {
		p := make([]byte, bufs[min(i, len(bufs)-1)])
		n, err := r.Read(p)
		e := "nil"
		if err != nil {
			e = hx(err.Error())
		}
		f = append(f, fmt.Sprintf("%d:%s", n, e))
		if err != nil {
			break
		}
	}
	return strconv.Itoa(len(f)) + " " + strings.Join(f, " ")
}

func intsField(xs []int) string {
	s := make([]string, len(xs))
	for i, x := range xs {
		s[i] = strconv.Itoa(x)
	}
	return strings.Join(s, ",")
}

func generateForm(t *testing.T) {
	rng := oracleRand("http_form")
	cts := [][]string{nil, {""}, {"application/x-www-form-urlencoded"}, {"application/x-www-form-urlencoded; charset=utf-8"},
		{"Application/X-WWW-Form-Urlencoded"}, {" application/x-www-form-urlencoded "}, {"application/x-www-form-urlencoded;"},
		{"application/x-www-form-urlencoded; a=1; a=2"}, {"application/x-www-form-urlencoded; a=1; a=1"},
		{"application/x-www-form-urlencoded; a"}, {"application/x-www-form-urlencoded; =1"}, {"application/x-www-form-urlencoded;a=\"x y\""},
		{"application/x-www-form-urlencoded; a=\"unterminated"}, {"application/x-www-form-urlencoded; a*=utf-8''x%20y"},
		{"application/x-www-form-urlencoded; a*0=x; a*1=y"}, {"application/x-www-form-urlencoded junk"},
		{"application/json"}, {"multipart/form-data; boundary=x"}, {"text/plain"}, {"application/"}, {"/x"}, {"application"},
		{"application/x-www-form-urlencoded/x"}, {"application/x-www-form-urlencoded\x00"}, {"application/x-www-form-urlencoded\u00a0"},
		{"application/x-www-form-urlencoded, text/plain"}, {"application/x-www-form-urlencoded", "text/plain"},
		{"text/plain", "application/x-www-form-urlencoded"}, {"APPLICATION/X-WWW-FORM-URLENCODED;CHARSET=UTF-8"},
		{"application/x-www-form-urlencoded; a=1 ; b=2"}, {"application/x-www-form-urlencoded; a=1;; b=2"}, {"application/x-www-form-urlencoded ;"},
		// Unicode case folding and spaces (Task 6b carry): U+0130, a
		// trailing U+0085, a leading U+00A0.
		{"appl\u0130cation/x-www-form-urlencoded"}, {"application/x-www-form-urlencoded\u0085"}, {"\u00a0application/x-www-form-urlencoded"}}
	bodies := []string{"", "a=1", "grant_type=authorization_code&code=abc&redirect_uri=https%3A%2F%2Fauth.example.com%2Fx&code_verifier=v",
		"a=1&a=2&b=", "a=%zz&b=2", "a;b=1", "a=1;b=2", "=x", "x", "&&", "a+b=c+d", "a=%C3%A9", "a=%ff", "a=\x00", "%", "a=1&b=%",
		"client_id=portcullis-invite&client_secret=s%26cret"}
	queries := []string{"", "x=1", "a=q", "a=%zz", "a;b", "code=fromquery"}
	methods := []string{"POST", "PUT", "PATCH", "GET", "DELETE", "post"}
	var records []string
	add := func(m string, ct []string, q, body string) {
		req := &http.Request{Method: m, URL: &url.URL{RawQuery: q}, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}
		if ct != nil {
			req.Header["Content-Type"] = ct
		}
		err := req.ParseForm()
		e := "nil"
		if err != nil {
			e = xf(err.Error())
		}
		records = append(records, strings.Join([]string{xf(m), hexListNil(ct), xf(q), xf(body), valuesFields(req.PostForm), valuesFields(req.Form), e}, " "))
	}
	for _, m := range methods {
		for _, ct := range cts {
			for i, b := range bodies {
				q := queries[(i+len(m))%len(queries)]
				add(m, ct, q, b)
			}
		}
	}
	// ParseQuery's 10000-parameter edge, once each.
	add("POST", cts[2], "", strings.Repeat("k=v&", 10001))
	add("POST", cts[2], "", strings.Repeat("k=v&", 9999)+"k=v")
	add("GET", cts[2], strings.Repeat("k=v&", 10001), "")
	for range 400 {
		var b strings.Builder
		for range rng.IntN(6) {
			b.WriteString([]string{"a", "b", "=", "&", ";", "%", "%2", "%41", "+", "é", "\xff", "code", "x"}[rng.IntN(13)])
		}
		add("POST", cts[2], queries[rng.IntN(len(queries))], b.String())
	}
	// The 10 MiB cap: body = "a=" + 'b'*(n-2), only lengths recorded.
	var big []string
	for _, n := range []int{10<<20 - 1, 10 << 20, 10<<20 + 1, 10<<20 + 4096} {
		body := "a=" + strings.Repeat("b", n-2)
		req := &http.Request{Method: "POST", URL: &url.URL{}, Header: http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}, Body: io.NopCloser(strings.NewReader(body))}
		err := req.ParseForm()
		e := "nil"
		if err != nil {
			e = xf(err.Error())
		}
		big = append(big, fmt.Sprintf("%d %d %d %s", n, len(req.PostForm), len(req.PostForm.Get("a")), e))
	}
	var media []string
	for _, ct := range cts {
		for _, v := range ct {
			mt, _, err := mime.ParseMediaType(v)
			e := "nil"
			if err != nil {
				e = xf(err.Error())
			}
			media = append(media, xf(v)+" "+xf(mt)+" "+e)
		}
	}
	var basic []string
	auths := [][]string{nil, {""}, {"Basic cG9ydGN1bGxpcy1pbnZpdGU6c2VjcmV0"}, {"basic cG9ydGN1bGxpcy1pbnZpdGU6c2VjcmV0"},
		{"BASIC cG9ydGN1bGxpcy1pbnZpdGU6c2VjcmV0"}, {"Basic  cG9ydGN1bGxpcy1pbnZpdGU6c2VjcmV0"}, {"Basic cG9ydGN1bGxpcy1pbnZpdGU6"},
		{"Basic OnNlY3JldA=="}, {"Basic bm9jb2xvbg=="}, {"Basic YTpiOmM="}, {"Basic YTpi"}, {"Basic YTpi\n"}, {"Basic YTpi\r\n"},
		{"Basic !!!"}, {"Basic"}, {"Basic "}, {"Bearer abc"}, {"Basic YTpi", "Basic Yzpk"}, {"Basic YTpiww=="}, {"Basic YTp\nib"},
		{"Basic\tYTpi"}, {"Basic YTpi "}, {"Basic w6k6w6k="}}
	for _, a := range auths {
		req := &http.Request{Header: http.Header{}}
		if a != nil {
			req.Header["Authorization"] = a
		}
		u, p, ok := req.BasicAuth()
		basic = append(basic, hexListNil(a)+" "+xf(u)+" "+xf(p)+" "+b01(ok))
	}
	// MaxBytesReader and LimitReader read sequences: limit, body length,
	// the fake reader's chunk sizes, the caller's buffer sizes.
	var maxb, limit []string
	for range 600 {
		n := []int64{0, 1, 5, 4096, 65536}[rng.IntN(5)]
		l := []int{0, 1, int(n) - 1, int(n), int(n) + 1, int(n) + 7, 10000}[rng.IntN(7)]
		l = max(l, 0)
		chunks := []int{1 + rng.IntN(9000)}
		if rng.IntN(2) == 0 {
			chunks = append(chunks, 1+rng.IntN(100))
		}
		bufs := []int{[]int{1, 3, 512, 4096, 32768}[rng.IntN(5)]}
		if rng.IntN(3) == 0 {
			bufs = append([]int{0}, bufs...)
		}
		data := bytes.Repeat([]byte{'z'}, l)
		head := fmt.Sprintf("%d %d %s %s", n, l, intsField(chunks), intsField(bufs))
		maxb = append(maxb, head+" "+readSeq(http.MaxBytesReader(newCapW(), io.NopCloser(&chunkReader{data: bytes.Clone(data), sizes: chunks}), n), bufs))
		limit = append(limit, head+" "+readSeq(io.LimitReader(&chunkReader{data: bytes.Clone(data), sizes: chunks}, n), bufs))
	}
	writeVectors(t, "gocompat/http_form", map[string]any{"parse_form": records, "big": big, "media_type": media, "basic_auth": basic, "max_bytes": maxb, "limit": limit})
}

// ---------------------------------------------------------------- answers

func generateAnswer(t *testing.T) {
	rng := oracleRand("http_answer")
	var errs []string
	msgs := []string{"", "too many attempts, try again in a minute", "404 page not found", "Method Not Allowed", "a\nb", "<x>&\"'", "é\xff", "\x00"}
	pre := []http.Header{{}, {"Content-Length": {"12"}, "Cache-Control": {"no-store"}}, {"Content-Type": {"application/json"}, "Allow": {"GET, HEAD"}},
		{"X-Content-Type-Options": {"x", "y"}}}
	for _, m := range msgs {
		for _, code := range []int{400, 403, 404, 405, 413, 429, 500, 503} {
			for i, h := range pre {
				w := newCapW()
				for k, v := range h {
					w.h[k] = slices.Clone(v)
				}
				http.Error(w, m, code)
				errs = append(errs, fmt.Sprintf("%s %d %d %s", xf(m), code, i, answerFields(w)))
			}
		}
	}
	nf := newCapW()
	http.NotFound(nf, &http.Request{})
	var redirects []string
	targets := []string{"https://auth.example.com/oauth2/start?kc_idp_hint=portcullis-invite&prompt=login&rd=https%3A%2F%2Fx",
		"https://auth.example.com/realms/portcullis/broker/portcullis-invite/endpoint?code=abc&state=%3Cx%3E",
		"https://auth.example.com/é?q=é", "/a/b", "/a/../b/", "a/b", "../x", "./x?y=1", "", "?q", "/", "//evil.example/x",
		"https://x/<script>&\"'", "/a/./b/..", "x/", "/a%2Fb/../c", ":bad", "%zz", "http://[::1", "/tree/", "/p?a=1?b=2",
		"mailto:x@y", "/\xe9", "https://x/\x80"}
	reqPaths := []string{"/invite/abc", "/invite/authorize", "/", "/a/b/c", "", "/a%2Fb/c", "/x/"}
	for _, u := range targets {
		for _, m := range []string{"GET", "HEAD", "POST", "PUT"} {
			for _, code := range []int{301, 302, 303, 307} {
				for i, p := range reqPaths {
					if (i+code)%3 != 0 && m != "GET" {
						continue
					}
					w := newCapW()
					if code == 302 && i == 1 {
						w.h.Set("Content-Type", "text/plain")
					}
					r := &http.Request{Method: m, URL: &url.URL{Path: p}}
					if p == "/a%2Fb/c" {
						r.URL = &url.URL{Path: "/a/b/c", RawPath: "/a%2Fb/c"}
					}
					http.Redirect(w, r, u, code)
					redirects = append(redirects, strings.Join([]string{xf(u), xf(m), strconv.Itoa(code), xf(r.URL.Path), xf(r.URL.RawPath), b01(code == 302 && i == 1), answerFields(w)}, " "))
				}
			}
		}
	}
	// DetectContentType: the signatures, their edges, every single byte
	// and seeded mixtures.
	sniff := []string{"", "ok\n", "{\"a\":1}\n", "<!DOCTYPE HTML>", "<!doctype html>", "  \t\n<html>", "<html", "<HTML ", "<p>", "<p",
		"<a>", "<b>x", "<br/>", "<!--x", "<?xml version", " <?xml", "%PDF-1.4", "%!PS-Adobe-3.0", "\xFE\xFF\x00\x00", "\xFF\xFE\x01\x02",
		"\xEF\xBB\xBFhello", "\x00\x00\x01\x00", "BM", "GIF87a", "GIF89a", "RIFF\x01\x02\x03\x04WEBPVP8 ", "\x89PNG\r\n\x1a\n",
		"\xFF\xD8\xFF\xE0", "FORM\x00\x00\x00\x00AIFF", "ID3\x04", "OggS\x00", "MThd\x00\x00\x00\x06", "RIFF\x00\x00\x00\x00AVI ",
		"RIFF\x00\x00\x00\x00WAVE", "\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom", "\x00\x00\x00\x10ftypisomxmp4",
		"\x1A\x45\xDF\xA3", strings.Repeat("\x00", 34) + "LP", "\x00\x01\x00\x00", "OTTO", "ttcf", "wOFF", "wOF2", "\x1F\x8B\x08",
		"PK\x03\x04", "Rar!\x1A\x07\x00", "Rar!\x1A\x07\x01\x00", "\x00asm", "\x01", "a\x08b", "a\x0bb", "a\x1bb", "a\x1cb",
		"\x0c\x0d text", strings.Repeat("a", 511) + "\x00", strings.Repeat("a", 512) + "\x00", "\xff\xfe", "é", "<?XML"}
	sniff = append(sniff, allBytes()...)
	for range 600 {
		b := make([]byte, rng.IntN(40))
		for i := range b {
			b[i] = byte(rng.UintN(256))
			if rng.IntN(3) > 0 {
				const alpha = " \t\n<>!?HTMLhtml-abcPK\x00\x01\x89"
				b[i] = alpha[rng.IntN(len(alpha))]
			}
		}
		sniff = append(sniff, string(b))
	}
	var sn []string
	for _, s := range uniqStrings(sniff) {
		sn = append(sn, xf(s)+" "+xf(http.DetectContentType([]byte(s))))
	}
	var canon []string
	keys := []string{"content-type", "CONTENT-TYPE", "x-robots-tag", "sec-fetch-site", "www-authenticate", "a-", "-a", "a--b", "",
		"x y", "x_y", "é", "1a", "content-type ", "set-cookie", "X-Content-Type-Options", "cOnTeNt-LeNgTh", "a\x00", "a:b"}
	keys = append(keys, allBytes()...)
	keys = append(keys, randPieces(rng, []string{"a", "B", "-", "_", " ", "x", "Z", "1", "\xff", ".", "~"}, 400, 6)...)
	for _, k := range uniqStrings(keys) {
		canon = append(canon, xf(k)+" "+xf(textproto.CanonicalMIMEHeaderKey(k))+" "+xf(http.CanonicalHeaderKey(k)))
	}
	var status []string
	for code := 99; code <= 600; code++ {
		if s := http.StatusText(code); s != "" {
			status = append(status, strconv.Itoa(code)+" "+xf(s))
		}
	}
	writeVectors(t, "gocompat/http_answer", map[string]any{"error": errs, "not_found": answerFields(nf), "redirect": redirects,
		"sniff": sn, "canonical": canon, "status_text": status})
}

// ---------------------------------------------------------------- header limit

// headerLimitServe sends raw to a real Go server (MaxHeaderBytes unset:
// 1 MiB, plus the 4096 slack) and returns the answer without Date.
func headerLimitServe(t *testing.T, addr string, raw []byte) string {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(20 * time.Second))
	go func() { c.Write(raw) }()
	b, _ := io.ReadAll(c)
	var out []string
	for _, l := range strings.Split(string(b), "\r\n") {
		if !strings.HasPrefix(l, "Date: ") {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\r\n")
}

func generateHeaderLimit(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		preconditionSkip(t, "header_limit: listen: %v", err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok\n")) }), ReadHeaderTimeout: 10 * time.Second}
	go srv.Serve(l)
	defer srv.Close()
	addr := l.Addr().String()
	const limit = 1<<20 + 4096
	// A head of exactly n bytes: request line, Host, one padding header.
	head := func(n int) []byte {
		pre := "GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\nX-Pad: "
		const post = "\r\n\r\n"
		return []byte(pre + strings.Repeat("a", n-len(pre)-len(post)) + post)
	}
	var sizes []string
	for _, n := range []int{100, 1 << 20, limit - 4097, limit - 1, limit, limit + 1, limit + 2, limit + 4096, 2 << 20} {
		raw := head(n)
		if len(raw) != n {
			t.Fatalf("header_limit: head %d is %d bytes", n, len(raw))
		}
		sizes = append(sizes, strconv.Itoa(n)+" "+xf(headerLimitServe(t, addr, raw)))
	}
	// Header lines: Host and Connection count, n-2 padding lines.
	var counts []string
	for _, n := range []int{100, 101, 499, 500, 501, 600} {
		var b strings.Builder
		b.WriteString("GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n")
		for i := range n - 2 {
			fmt.Fprintf(&b, "X-%d: 1\r\n", i)
		}
		b.WriteString("\r\n")
		counts = append(counts, strconv.Itoa(n)+" "+xf(headerLimitServe(t, addr, []byte(b.String()))))
	}
	writeVectors(t, "gocompat/http_header_limit", map[string]any{"limit": limit, "sizes": sizes, "counts": counts})
}
