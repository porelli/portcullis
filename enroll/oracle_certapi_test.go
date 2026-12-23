// oracle_certapi_test.go: the certificate API's vectors (Task 13 of the
// Rust port): action_user (actionUser and validateCSR's email EqualFold
// over Unicode folds), clip_text, cert_api (the frame: bearer, strict
// bodies, users, the operations' outcomes and the deadline, over real
// sockets) and cert_list (GET /internal/certificates on issuedCertsWith
// against a canned Vault, both mounts).
package main

import (
	"bytes"
	"context"
	"crypto/elliptic"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	vault "github.com/hashicorp/vault/api"
)

// ---------------------------------------------------------------- action_user

type actionUserCase struct {
	In        string `json:"in"`     // hex
	Status    int    `json:"status"` // 0 = accepted
	Body      string `json:"body"`   // hex, the refusal's answer body
	User      string `json:"user"`   // hex, the accepted user
	Protected bool   `json:"protected"`
}

type csrEmailCase struct {
	Name   string `json:"name"`
	PEM    string `json:"pem"`   // hex
	User   string `json:"user"`  // hex
	Email  string `json:"email"` // hex, the LLDAP email
	Result string `json:"result"`
}

// generateActionUser: action_user.json, actionUser and protectedCertName
// over Task 3's string corpus plus fold variants of the protected names
// (İ, ſ, K among them), and validateCSR's emailAddress / email SAN
// EqualFold (main.go:591/602) over fold variants of the user's email.
func generateActionUser(t *testing.T) {
	rng := oracleRand("action_user")
	inputs := stringCorpus(rng, 3000)
	bases := []string{"admin", "portcullis-hub", "portcullis-x", "portcullis-", "portcullis", "alice", "sam", "kate", "is", "ksis"}
	for _, b := range bases {
		for range 40 {
			inputs = append(inputs, foldVariant(rng, b))
		}
	}
	inputs = append(inputs,
		"portculliſ-hub", "portcullis-ſhub", "ADMİN", "admİn", "\u212aate", "ſam", "İs", "ıs", " portcullis-enroll ", "Portcullis-X",
		"\tadmin\n", "\u00a0admin", "admin\u00a0", "\u0085admin\u0085", "\u3000alice\u3000", "alice", " alice ", "Alice", "alicé", "al ice",
		"-alice", ".alice", "_alice", "alice.", "a", "0", "a.b_c-d", strings.Repeat("a", 64), strings.Repeat("a", 65), " "+strings.Repeat("a", 64)+" ",
		"", " ", "alice\x00", "alice\xff", "\xffadmin", "PORTCULLIS-", "portcullis-\u212a", "adm\u0130n", "ADM\u0131N")
	inputs = uniqStrings(inputs)
	var users []actionUserCase
	for _, in := range inputs {
		w := httptest.NewRecorder()
		u, ok := actionUser(w, in)
		c := actionUserCase{In: hex.EncodeToString([]byte(in)), User: hex.EncodeToString([]byte(u)), Protected: protectedCertName(in)}
		if !ok {
			c.Status = w.Code
			c.Body = hex.EncodeToString(w.Body.Bytes())
		}
		users = append(users, c)
	}

	// validateCSR's email checks: CN = the user, the email in the subject
	// (UTF8String; IA5String when ASCII) or as an rfc822Name SAN, the
	// LLDAP email a fold variant (or the CSR's one is).
	_, key := xecKey(rng, elliptic.P256())
	email := func(v []byte) []byte { return xrdn(xatv(xoid(1, 2, 840, 113549, 1, 9, 1), v)) }
	san := func(v string) []byte {
		return tlv(0xa0, xextReq(xext(xoid(2, 5, 29, 17), nil, xsan(tlv(0x81, []byte(v))))))
	}
	pemOf := func(der []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
	}
	var csrs []csrEmailCase
	add := func(name, user, lldap string, subject, attrs []byte) {
		p := pemOf(xcsr{subject: subject, spki: key.spki, attrs: attrs, alg: xalg("ecdsasha256"), key: key}.build(rng))
		r := ""
		if err := validateCSR(p, user, lldap); err != nil {
			r = err.Error()
		}
		csrs = append(csrs, csrEmailCase{Name: name, PEM: hex.EncodeToString([]byte(p)), User: hex.EncodeToString([]byte(user)),
			Email: hex.EncodeToString([]byte(lldap)), Result: r})
	}
	emailUsers := []struct{ user, email string }{
		{"sam", "sam@example.com"}, {"kate", "kate@example.com"}, {"is", "is@example.com"}, {"alice", "alice@example.com"}, {"ksis", "ksis@ex.org"},
	}
	for _, eu := range emailUsers {
		variants := []string{eu.email, strings.ToUpper(eu.email)}
		for range 12 {
			variants = append(variants, foldVariant(rng, eu.email))
		}
		variants = append(variants,
			strings.ReplaceAll(eu.email, "s", "ſ"), strings.ReplaceAll(eu.email, "k", "\u212a"), strings.ReplaceAll(eu.email, "i", "İ"),
			strings.ReplaceAll(eu.email, "i", "ı"), strings.ReplaceAll(eu.email, "S", "ſ"), eu.email+" ", " "+eu.email, eu.email+"\x00")
		variants = uniqStrings(variants)
		for i, v := range variants {
			subj := xname(xcn(xutf8(eu.user)))
			add(fmt.Sprintf("%s_attr_utf8_%d", eu.user, i), eu.user, eu.email, xname(xcn(xutf8(eu.user)), email(xutf8(v))), nil)
			add(fmt.Sprintf("%s_attr_utf8_rev_%d", eu.user, i), eu.user, v, xname(xcn(xutf8(eu.user)), email(xutf8(eu.email))), nil)
			isASCII := true
			for j := 0; j < len(v); j++ {
				if v[j] >= utf8.RuneSelf {
					isASCII = false
				}
			}
			if isASCII {
				add(fmt.Sprintf("%s_attr_ia5_%d", eu.user, i), eu.user, eu.email, xname(xcn(xutf8(eu.user)), email(tlv(0x16, []byte(v)))), nil)
			}
			add(fmt.Sprintf("%s_san_%d", eu.user, i), eu.user, eu.email, subj, san(v))
			add(fmt.Sprintf("%s_san_rev_%d", eu.user, i), eu.user, v, subj, san(eu.email))
		}
	}
	writeVectors(t, "action_user", map[string]any{"users": users, "csr_email": csrs})
}

// ---------------------------------------------------------------- clip_text

type clipCase struct {
	In  string `json:"in"`  // hex
	Out string `json:"out"` // hex
}

// generateClipText: clip_text.json, clipText over the string corpus and
// long / control-heavy / invalid inputs around the 200-rune cap.
func generateClipText(t *testing.T) {
	rng := oracleRand("clip_text")
	in := stringCorpus(rng, 2000)
	in = append(in, strings.Repeat("é", 300), strings.Repeat("a", 199)+"\x00bc", strings.Repeat("a", 200)+"\x00", strings.Repeat("a", 201),
		strings.Repeat("\x00", 300), strings.Repeat("\xff", 300), strings.Repeat("a\u0085", 250), strings.Repeat("\U0001F600", 210),
		strings.Repeat("\x7f\u009fz", 260), strings.Repeat("ab\n", 150), strings.Repeat("\xe2\x80", 120), "\u200b\u2028\u2029\ufeff")
	for range 300 {
		var b strings.Builder
		n := 150 + rng.IntN(150)
		pieces := stringPieces()
		for range n {
			b.WriteString(pieces[rng.IntN(len(pieces))])
		}
		in = append(in, b.String())
	}
	var cases []clipCase
	for _, s := range uniqStrings(in) {
		cases = append(cases, clipCase{In: hex.EncodeToString([]byte(s)), Out: hex.EncodeToString([]byte(clipText(s)))})
	}
	writeVectors(t, "clip_text", map[string]any{"max": maxErrorText, "cases": cases})
}

// ---------------------------------------------------------------- shared

// capiMaskDate masks the Date header's value.
func capiMaskDate(b []byte) []byte {
	return capiDate.ReplaceAll(b, []byte("\r\nDate: *\r\n"))
}

var capiDate = regexp.MustCompile("\r\nDate: [^\r\n]*\r\n")

// capiLoopbackPort masks every 127.0.0.1 port (the remote= of the bearer
// line, the fake Vault's address in Vault's error texts).
var capiLoopbackPort = regexp.MustCompile(`127\.0\.0\.1:[0-9]+`)

// capiRaw sends raw to addr and reads until the server closes. The
// write side stays open: a client EOF would cancel the request's context
// (Go's background read).
func capiRaw(t *testing.T, addr string, raw []byte) []byte {
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(20 * time.Second))
	c.Write(raw)
	resp, _ := io.ReadAll(c)
	return resp
}

// capiNext is the request pipelined after a kept-alive one: answered
// only when the first answer kept the connection open.
const capiNext = "GET /next HTTP/1.1\r\nHost: enroll.example.org\r\nConnection: close\r\n\r\n"

type capiReq struct {
	Listener  string      `json:"listener"` // api, local
	Method    string      `json:"method"`
	Target    string      `json:"target"`
	Header    [][2]string `json:"header"`
	Body      string      `json:"body"` // hex; the body is Body + PadN × PadChar + Tail
	PadN      int         `json:"pad_n"`
	PadChar   string      `json:"pad_char"`
	Tail      string      `json:"tail"`       // hex
	KeepAlive bool        `json:"keep_alive"` // no Connection: close, capiNext pipelined after it
	Chunked   bool        `json:"chunked"`    // the body sent as one chunk
}

// capiBody: body as capiReq's fields, its longest run of one byte (over
// 256) as the padding.
func capiBody(body string) (head string, n int, c string, tail string) {
	best, at := 0, 0
	for i := 0; i < len(body); {
		j := i
		for j < len(body) && body[j] == body[i] {
			j++
		}
		if j-i > best {
			best, at = j-i, i
		}
		i = j
	}
	if best <= 256 {
		return hex.EncodeToString([]byte(body)), 0, "", ""
	}
	return hex.EncodeToString([]byte(body[:at])), best, body[at : at+1], hex.EncodeToString([]byte(body[at+best:]))
}

func (r capiReq) bytes() []byte {
	head, _ := hex.DecodeString(r.Body)
	tail, _ := hex.DecodeString(r.Tail)
	body := append(append(head, strings.Repeat(r.PadChar, r.PadN)...), tail...)
	var b bytes.Buffer
	b.WriteString(r.Method + " " + r.Target + " HTTP/1.1\r\nHost: enroll.example.org\r\n")
	if !r.KeepAlive {
		b.WriteString("Connection: close\r\n")
	}
	for _, h := range r.Header {
		b.WriteString(h[0] + ": " + h[1] + "\r\n")
	}
	if r.Chunked {
		b.WriteString("Transfer-Encoding: chunked\r\n\r\n")
		if len(body) > 0 {
			b.WriteString(strconv.FormatInt(int64(len(body)), 16) + "\r\n")
			b.Write(body)
			b.WriteString("\r\n")
		}
		b.WriteString("0\r\n\r\n")
	} else {
		if len(body) > 0 || r.Method == "POST" {
			b.WriteString("Content-Length: " + strconv.Itoa(len(body)) + "\r\n")
		}
		b.WriteString("\r\n")
		b.Write(body)
	}
	if r.KeepAlive {
		b.WriteString(capiNext)
	}
	return b.Bytes()
}

// capiTimeout is certOpTimeout / certListTimeout in these vectors (the
// Rust replay sets the same through CertApi::with_timeouts).
const capiTimeoutMs = 300

// ---------------------------------------------------------------- cert_api

type capiStep struct {
	Name string `json:"name"`
	capiReq
	Wired bool   `json:"wired"` // the operations set (else nil: 503)
	Op    string `json:"op"`    // the operation's behaviour (capiOp)
}

type capiRecord struct {
	capiStep
	Response string `json:"response"` // hex, Date masked
	Log      string `json:"log"`      // hex, loopback ports masked
	Args     string `json:"args"`     // the operation's arguments ("" = not called)
}

// capiPaths: every route and a good body for alice.
var capiPaths = []struct{ path, body string }{
	{"/internal/browser-certificates", `{"user":"alice","days":5,"max_days":30,"max_active":3}`},
	{"/internal/yubikey-certificates", `{"user":"alice","csr":"x"}`},
	{"/internal/yubikey-certificates/renew", `{"user":"alice","presented":"x","csr":"x"}`},
	{"/internal/certificates/revoke", `{"user":"alice","serial":"01:02"}`},
}

func capiScript() []capiStep {
	hub := [][2]string{{"Content-Type", "application/json"}, {"Authorization", "Bearer " + testAPISecret}}
	var steps []capiStep
	post := func(name, path, body, op string, hdr [][2]string) capiStep {
		hd, n, c, tl := capiBody(body)
		return capiStep{Name: name, capiReq: capiReq{Listener: "api", Method: "POST", Target: path, Header: hdr, Body: hd, PadN: n, PadChar: c, Tail: tl}, Wired: true, Op: op}
	}
	auths := []string{"", "Bearer ", "Bearer wrong", "Basic " + testAPISecret, testAPISecret, "bearer " + testAPISecret,
		"Bearer " + testAPISecret + "x", "Bearer  " + testAPISecret, "Bearer " + testAPISecret[:len(testAPISecret)-1], "BEARER " + testAPISecret,
		"Bearer\t" + testAPISecret, "Bearer " + testAPISecret + " "}
	allPaths := append([]struct{ path, body string }{{"/internal/certificates", ""}}, capiPaths...)
	for _, p := range allPaths {
		method := "POST"
		if p.body == "" {
			method = "GET"
		}
		for i, a := range auths {
			hdr := [][2]string{{"Content-Type", "application/json"}}
			if a != "" {
				hdr = append(hdr, [2]string{"Authorization", a})
			}
			st := post(fmt.Sprintf("auth_%d %s", i, p.path), p.path, p.body, "ok", hdr)
			st.Method = method
			steps = append(steps, st)
		}
		// Two Authorization headers: Go reads the first.
		st := post("auth_two_first_good "+p.path, p.path, p.body, "ok", append(append([][2]string{}, hub...), [2]string{"Authorization", "Bearer wrong"}))
		st.Method = method
		steps = append(steps, st)
		st = post("auth_two_first_bad "+p.path, p.path, p.body, "ok", [][2]string{{"Authorization", "Bearer wrong"}, {"Authorization", "Bearer " + testAPISecret}})
		st.Method = method
		steps = append(steps, st)
		// The loopback listener doesn't serve the certificate routes.
		st = post("loopback "+p.path, p.path, p.body, "ok", hub)
		st.Method, st.Listener = method, "local"
		steps = append(steps, st)
		// Unwired: 503 after the bearer, before the body.
		st = post("unwired "+p.path, p.path, "not json", "ok", hub)
		st.Method, st.Wired = method, false
		steps = append(steps, st)
		st = post("unwired_no_bearer "+p.path, p.path, p.body, "ok", nil)
		st.Method, st.Wired = method, false
		steps = append(steps, st)
		st = post("ok "+p.path, p.path, p.body, "ok", hub)
		st.Method = method
		steps = append(steps, st)
	}
	for _, p := range capiPaths {
		trim := strings.TrimSuffix(p.body, "}")
		bodies := []struct{ name, body string }{
			{"unknown_field", trim + `,"extra":1}`},
			{"unknown_field_first", `{"extra":1,` + p.body[1:]},
			{"trailing_json", p.body + `{}`},
			{"trailing_text", p.body + ` x`},
			{"trailing_ws", p.body + " \n\t\r "},
			{"leading_ws", " \n" + p.body},
			{"not_json", "user=alice"},
			{"empty", ""},
			{"ws_only", "   "},
			{"array", "[" + p.body + "]"},
			{"null", "null"},
			{"string", `"alice"`},
			{"no_user", `{"user":"  "}`},
			{"empty_object", `{}`},
			{"user_null", strings.Replace(p.body, `"alice"`, `null`, 1)},
			{"user_number", strings.Replace(p.body, `"alice"`, `5`, 1)},
			{"user_upper_key", strings.Replace(p.body, `"user"`, `"USER"`, 1)},
			{"user_mixed_key", strings.Replace(p.body, `"user"`, `"uSeR"`, 1)},
			{"dup_user", strings.Replace(p.body, `"user":"alice"`, `"user":"admin","user":"alice"`, 1)},
			{"dup_user_protected_last", strings.Replace(p.body, `"user":"alice"`, `"user":"alice","user":"admin"`, 1)},
			{"user_escaped", strings.Replace(p.body, `"alice"`, `"\u0061lice"`, 1)},
			{"user_spaces", strings.Replace(p.body, `"alice"`, `" alice\t"`, 1)},
			{"user_invalid_utf8", strings.Replace(p.body, `"alice"`, "\"al\xffice\"", 1)},
			{"truncated", p.body[:len(p.body)-1]},
			{"bad_escape", strings.Replace(p.body, `"alice"`, `"\x"`, 1)},
			{"too_large", trim + `,"pad":"` + strings.Repeat("a", 64<<10) + `"}`},
			{"too_large_ws", p.body + strings.Repeat(" ", 64<<10)},
			{"at_limit_ws", p.body + strings.Repeat(" ", (64<<10)-len(p.body))},
			{"over_limit_ws", p.body + strings.Repeat(" ", (64<<10)-len(p.body)+1)},
			{"at_limit_trailing", p.body + strings.Repeat(" ", (64<<10)-len(p.body)-1) + "x"},
		}
		if strings.Contains(p.path, "browser") {
			bodies = append(bodies,
				struct{ name, body string }{"days_string", strings.Replace(p.body, `5`, `"5"`, 1)},
				struct{ name, body string }{"days_float", strings.Replace(p.body, `5`, `5.5`, 1)},
				struct{ name, body string }{"days_exp", strings.Replace(p.body, `5`, `5e0`, 1)},
				struct{ name, body string }{"days_big", strings.Replace(p.body, `5`, `99999999999999999999`, 1)},
				struct{ name, body string }{"days_negative", strings.Replace(p.body, `5`, `-7`, 1)},
				struct{ name, body string }{"days_null", strings.Replace(p.body, `5`, `null`, 1)},
				struct{ name, body string }{"days_max", strings.Replace(p.body, `5`, `9223372036854775807`, 1)},
			)
		}
		for _, b := range bodies {
			steps = append(steps, post("body_"+b.name+" "+p.path, p.path, b.body, "ok", hub))
		}
		// Too large and kept alive: the MaxBytesReader trip closes the
		// connection; a body at the limit doesn't.
		for _, b := range []struct{ name, body string }{
			{"keepalive_too_large", trim + `,"pad":"` + strings.Repeat("a", 64<<10) + `"}`},
			{"keepalive_over_limit_ws", p.body + strings.Repeat(" ", (64<<10)-len(p.body)+1)},
			{"keepalive_at_limit_ws", p.body + strings.Repeat(" ", (64<<10)-len(p.body))},
			{"keepalive_bad_small", "user=alice"},
			{"keepalive_ok", p.body},
			// Long bodies the decoder stops early in: after the handler
			// Go judges the body (w.reqBody, the *body whatever r.Body
			// is) from where its decoder stopped: 256 KiB or more unread
			// (Content-Length) closes, less is drained; a chunked one is
			// drained up to 256 KiB + 1.
			{"keepalive_bad_70k", "x" + strings.Repeat("a", 70000)},
			{"keepalive_bad_270k", "x" + strings.Repeat("a", 270000)},
			{"keepalive_bad_300k", "x" + strings.Repeat("a", 300000)},
			{"keepalive_bad_340k", "x" + strings.Repeat("a", 340000)},
			{"keepalive_trailing_200k", p.body + " x" + strings.Repeat("a", 200000)},
			{"keepalive_trailing_300k", p.body + " x" + strings.Repeat("a", 300000)},
		} {
			st := post(b.name+" "+p.path, p.path, b.body, "ok", hub)
			st.KeepAlive = true
			steps = append(steps, st)
			st.Name = "chunked_" + st.Name
			st.Chunked = true
			steps = append(steps, st)
		}
		// Expect: 100-continue: Go closes unless its body saw EOF.
		expect := append(append([][2]string{}, hub...), [2]string{"Expect", "100-continue"})
		for _, b := range []struct{ name, body string }{
			{"expect_bad_small", "x" + strings.Repeat("a", 1000)},
			{"expect_bad_300k", "x" + strings.Repeat("a", 300000)},
			{"expect_ok", p.body},
		} {
			st := post("keepalive_"+b.name+" "+p.path, p.path, b.body, "ok", expect)
			st.KeepAlive = true
			steps = append(steps, st)
		}
		for i, u := range []string{"admin", "Admin", "ADMİN", "portcullis-hub", "Portcullis-X", " portcullis-enroll ", "portculliſ-hub",
			"\u212aate", "ADMIN", "Alice", "alicé", "al ice", "-alice", "", strings.Repeat("a", 65), strings.Repeat("a", 64), "bob", "a.b_c-d"} {
			ub, _ := json.Marshal(u)
			steps = append(steps, post(fmt.Sprintf("user_%d %s", i, p.path), p.path, strings.Replace(p.body, `"alice"`, string(ub), 1), "ok", hub))
		}
		for _, op := range []string{"refuse", "refuse_long", "refuse_ctrl", "refuse_429", "fail", "fail_multiline", "wrapped_deadline",
			"canceled", "deadline", "hang", "slow_ok"} {
			steps = append(steps, post("op_"+op+" "+p.path, p.path, p.body, op, hub))
		}
	}
	for _, op := range []string{"big", "nil_p12", "empty_result"} {
		steps = append(steps, post("op_"+op+" /internal/browser-certificates", capiPaths[0].path, capiPaths[0].body, op, hub))
	}
	for _, op := range []string{"empty_result", "pem_html"} {
		steps = append(steps, post("op_"+op+" /internal/yubikey-certificates", capiPaths[1].path, capiPaths[1].body, op, hub))
		steps = append(steps, post("op_"+op+" /internal/yubikey-certificates/renew", capiPaths[2].path, capiPaths[2].body, op, hub))
	}
	// The listing's own outcomes.
	for _, op := range []string{"ok", "empty_result", "nil_list", "big", "fail", "hang", "slow_ok"} {
		st := post("list_"+op, "/internal/certificates", "", op, hub)
		st.Method = "GET"
		steps = append(steps, st)
	}
	// Method and path edges of the mux (the routes' own 405 / 404).
	for _, mt := range []struct{ m, p string }{{"GET", "/internal/browser-certificates"}, {"POST", "/internal/certificates"},
		{"PUT", "/internal/certificates/revoke"}, {"POST", "/internal/certificates/revoke/"}, {"HEAD", "/internal/certificates"}} {
		st := post("mux "+mt.m+" "+mt.p, mt.p, "", "ok", hub)
		st.Method = mt.m
		steps = append(steps, st)
	}
	return steps
}

// capiNotAfter: the results' NotAfter (an offset zone: the answer is UTC).
var capiNotAfter = time.Date(2027, 1, 2, 3, 4, 5, 6, time.FixedZone("x", 3600))

// capiRecords: the listing op's canned records.
func capiRecords(n int) []certRecord {
	out := []certRecord{
		{User: "ålice", Serial: "1a:2b", Kind: "yubikey", NotBefore: "2027-01-01T03:04:05Z", NotAfter: "2027-01-02T03:04:05Z"},
		{User: "bob<&>", Serial: "3c:4d", Kind: "browser", NotBefore: "2027-01-01T03:04:05Z", NotAfter: "2027-01-02T03:04:05Z", Revoked: true},
	}
	for i := range n {
		out = append(out, certRecord{User: fmt.Sprintf("user%d", i), Serial: fmt.Sprintf("%02x:%02x", i, i), Kind: "browser",
			NotBefore: "2027-01-01T03:04:05Z", NotAfter: "2027-01-02T03:04:05Z", Revoked: i%3 == 0})
	}
	return out
}

func generateCertAPI(t *testing.T) {
	oldOp, oldList := certOpTimeout, certListTimeout
	certOpTimeout, certListTimeout = capiTimeoutMs*time.Millisecond, capiTimeoutMs*time.Millisecond
	defer func() { certOpTimeout, certListTimeout = oldOp, oldList }()
	s, _ := testInvites(t)
	release := make(chan struct{})
	defer close(release)
	var mu sync.Mutex
	var cur capiStep
	var args string
	step := func() capiStep { mu.Lock(); defer mu.Unlock(); return cur }
	called := func(a string) { mu.Lock(); args = a; mu.Unlock() }
	// outcome: the error of a failing op, after waiting as op says; ok
	// = nil.
	outcome := func(ctx context.Context, op string) error {
		switch op {
		case "refuse":
			return refuse(404, "no such certificate")
		case "refuse_long":
			return refuse(400, "%s", strings.Repeat("é", 300)+"\x01\n")
		case "refuse_ctrl":
			return refuse(403, "%s", "bad\x00\x7f\u0085x\xff\tend")
		case "refuse_429":
			return refuse(429, "%s", "too many browser certificates")
		case "fail":
			return errors.New("vault: secret-token-xyz")
		case "fail_multiline":
			return errors.New("Error making API request.\n\nCode: 500. Errors:\n\n* internal")
		case "wrapped_deadline":
			return fmt.Errorf("read pki_int/cert/x: %w", context.DeadlineExceeded)
		case "canceled":
			return fmt.Errorf("vault: %w", context.Canceled)
		case "deadline":
			<-ctx.Done()
			return ctx.Err()
		case "hang":
			<-release
		case "slow_ok":
			time.Sleep(50 * time.Millisecond)
		}
		return nil
	}
	wire := func() {
		s.issueBrowser = func(ctx context.Context, user string, days, maxDays, maxActive int) (*browserCertResult, error) {
			op := step().Op
			called(fmt.Sprintf("browser %q %d %d %d", user, days, maxDays, maxActive))
			if err := outcome(ctx, op); err != nil {
				return nil, err
			}
			switch op {
			case "big":
				p := make([]byte, 3000)
				for i := range p {
					p[i] = byte(i * 7)
				}
				return &browserCertResult{P12: p, Password: "ABCDE-FGHJK-MNPQR-STVWX", Serial: "0a:0b", Filename: "alice-0a0b.p12", NotAfter: capiNotAfter}, nil
			case "nil_p12":
				return &browserCertResult{Password: "PW", Serial: "0a:0b", Filename: "a.p12", NotAfter: capiNotAfter}, nil
			case "empty_result":
				return &browserCertResult{}, nil
			}
			return &browserCertResult{P12: []byte{1, 2, 3, 0xff}, Password: "PW<1>", Serial: "0a:0b", Filename: "alice.p12", NotAfter: capiNotAfter}, nil
		}
		yk := func(ctx context.Context, op string) (*yubiKeyCertResult, error) {
			if err := outcome(ctx, op); err != nil {
				return nil, err
			}
			switch op {
			case "empty_result":
				return &yubiKeyCertResult{}, nil
			case "pem_html":
				return &yubiKeyCertResult{PEM: "-----BEGIN CERTIFICATE-----\n<a>&b\u2028\n-----END CERTIFICATE-----\n", Serial: "ÉÀ", NotAfter: time.Date(-5, 1, 1, 0, 0, 0, 0, time.UTC)}, nil
			}
			return &yubiKeyCertResult{PEM: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n", Serial: "1a:2b", NotAfter: capiNotAfter}, nil
		}
		s.issueYubiKey = func(ctx context.Context, user, csr string) (*yubiKeyCertResult, error) {
			called(fmt.Sprintf("issue %q %q", user, csr))
			return yk(ctx, step().Op)
		}
		s.renewYubiKey = func(ctx context.Context, user, presented, csr string) (*yubiKeyCertResult, error) {
			called(fmt.Sprintf("renew %q %q %q", user, presented, csr))
			return yk(ctx, step().Op)
		}
		s.revoke = func(ctx context.Context, user, serial string) error {
			called(fmt.Sprintf("revoke %q %q", user, serial))
			return outcome(ctx, step().Op)
		}
		s.listCertificates = func(ctx context.Context) ([]certRecord, error) {
			op := step().Op
			called("list")
			if err := outcome(ctx, op); err != nil {
				return nil, err
			}
			switch op {
			case "big":
				return capiRecords(40), nil
			case "empty_result":
				return []certRecord{}, nil
			case "nil_list":
				return nil, nil
			}
			return capiRecords(0), nil
		}
	}
	unwire := func() {
		s.issueBrowser, s.issueYubiKey, s.renewYubiKey, s.revoke, s.listCertificates = nil, nil, nil, nil, nil
	}
	servers := map[string]*httptest.Server{"api": httptest.NewServer(s.apiHandler(false)), "local": httptest.NewServer(s.apiHandler(true))}
	defer func() {
		for _, srv := range servers {
			srv.Close()
		}
	}()
	var logs bytes.Buffer
	var logMu sync.Mutex
	prevOut, prevFlags := log.Writer(), log.Flags()
	log.SetOutput(lockedWriter{&logMu, &logs})
	log.SetFlags(0)
	defer func() { log.SetOutput(prevOut); log.SetFlags(prevFlags) }()

	var recs []capiRecord
	for _, st := range capiScript() {
		mu.Lock()
		cur, args = st, ""
		mu.Unlock()
		if st.Wired {
			wire()
		} else {
			unwire()
		}
		logMu.Lock()
		logs.Reset()
		logMu.Unlock()
		resp := capiRaw(t, strings.TrimPrefix(servers[st.Listener].URL, "http://"), st.bytes())
		// The server's lines are written before the answer.
		logMu.Lock()
		lg := capiLoopbackPort.ReplaceAll(logs.Bytes(), []byte("127.0.0.1:*"))
		logMu.Unlock()
		mu.Lock()
		a := args
		mu.Unlock()
		recs = append(recs, capiRecord{capiStep: st, Response: hex.EncodeToString(capiMaskDate(resp)), Log: hex.EncodeToString(lg), Args: a})
	}
	// The body sweep on every POST route (bad bodies: no operation runs).
	wire()
	var sweep []sweepRecord
	for _, p := range capiPaths {
		sweep = append(sweep, bodySweep(t, strings.TrimPrefix(servers["api"].URL, "http://"), p.path, `{"user":"`, testAPISecret,
			sweepConfigs([]int{2500, 4096, 5000, 7000}, []int{0, 40000}))...)
	}
	writeVectors(t, "cert_api", map[string]any{"timeout_ms": capiTimeoutMs, "api_secret": testAPISecret, "steps": recs, "sweep": sweep})
}

type lockedWriter struct {
	mu *sync.Mutex
	b  *bytes.Buffer
}

func (w lockedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.Write(p)
}

// ---------------------------------------------------------------- cert_list

// clAnswer is one canned Vault answer; Body "HANG" never answers.
type clAnswer struct {
	Status int    `json:"status"`
	Body   string `json:"body"` // hex
}

type clScenario struct {
	Name    string              `json:"name"`
	Answers map[string]clAnswer `json:"answers"` // "<method> <request URI>"; missing = ReadDefault, else 404 {"errors":[]}
	// ReadDefault answers every "GET /v1/<mount>/cert/..." not in Answers.
	ReadDefault *clAnswer `json:"read_default"`
}

type clRecord struct {
	clScenario
	Requests []string `json:"requests"` // the Vault requests, in order
	Response string   `json:"response"` // hex, Date masked
	Log      string   `json:"log"`      // hex, loopback ports masked
}

func generateCertList(t *testing.T) {
	rng := oracleRand("cert_list")
	_, key := xecKey(rng, elliptic.P256())
	xtrueL := true
	issuer := xname(xcn(xutf8("Portcullis Intermediate CA")))
	const ekuClient, ekuServer = 2, 1
	certDER := func(cn []byte, ca bool, ekus []int, validity []byte, serial int64) []byte {
		var exts [][]byte
		if ca {
			exts = append(exts, xext(xoid(2, 5, 29, 19), &xtrueL, xseq(xbool(true))))
		}
		if ekus != nil {
			var oids [][]byte
			for _, e := range ekus {
				oids = append(oids, xoid(1, 3, 6, 1, 5, 5, 7, 3, e))
			}
			exts = append(exts, xext(xoid(2, 5, 29, 37), nil, xseq(oids...)))
		}
		var subject []byte
		if cn == nil {
			subject = xname()
		} else {
			subject = xname(xcn(cn))
		}
		return xcert{serial: xint(serial), issuer: issuer, subject: subject, validity: validity, spki: key.spki, extList: exts,
			alg: xalg("ecdsasha256"), signer: key}.build(rng)
	}
	val := xvalidity("270101030405Z", "270102030405Z")
	pemCert := func(der []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	cert := func(cn string, ekus ...int) string { return pemCert(certDER(xutf8(cn), false, ekus, val, 7)) }
	js := func(v any) clAnswer {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return clAnswer{Status: 200, Body: hex.EncodeToString(b)}
	}
	raw := func(status int, body string) clAnswer {
		return clAnswer{Status: status, Body: hex.EncodeToString([]byte(body))}
	}
	list := func(keys ...any) clAnswer { return js(map[string]any{"data": map[string]any{"keys": keys}}) }
	read := func(data map[string]any) clAnswer { return js(map[string]any{"data": data}) }
	ok := func(cn string) clAnswer {
		return read(map[string]any{"certificate": cert(cn, ekuClient), "revocation_time": 0})
	}
	const li, lf = "GET /v1/pki_int/certs?list=true", "GET /v1/pki_file/certs?list=true"
	ri := func(s string) string { return "GET /v1/pki_int/cert/" + s }
	rf := func(s string) string { return "GET /v1/pki_file/cert/" + s }

	var sc []clScenario
	sc = append(sc, clScenario{Name: "both_mounts", Answers: map[string]clAnswer{
		li:          list("1a:2b", "3C:4D", "5e:6f", "7a:8b", "9c:0d", "aa:01", "aa:02", "aa:03", "aa:04"),
		ri("1a:2b"): ok("Alice"),
		ri("3C:4D"): read(map[string]any{"certificate": cert("bob", ekuClient), "revocation_time": 1767225600, "revocation_time_rfc3339": "2026-01-01T00:00:00Z"}),
		ri("5e:6f"): read(map[string]any{"certificate": cert("*.example.org", ekuServer), "revocation_time": 0}),
		ri("7a:8b"): read(map[string]any{"certificate": pemCert(certDER(xutf8("Portcullis Intermediate CA"), true, nil, val, 9)), "revocation_time": 0}),
		ri("9c:0d"): read(map[string]any{"certificate": cert("both", ekuClient, ekuServer), "revocation_time": 0}),
		ri("aa:01"): ok("ÅLICE"),
		ri("aa:02"): ok("\u212aATE İs"),
		ri("aa:03"): read(map[string]any{"certificate": pemCert(certDER(nil, false, []int{ekuClient}, val, 3)), "revocation_time": 0}),
		ri("aa:04"): read(map[string]any{"certificate": pemCert(certDER(xutf8("gen"), false, []int{ekuClient},
			xseq(tlv(0x18, []byte("20500101000000Z")), tlv(0x18, []byte("99991231235959Z"))), 4)), "revocation_time": 0}),
		lf:          list("01:02", "03:04", "05:06"),
		rf("01:02"): ok("carol"),
		rf("03:04"): read(map[string]any{"certificate": cert("dave", ekuClient), "revocation_time": 5}),
		rf("05:06"): read(map[string]any{"certificate": "-----BEGIN FOO-----\n" + strings.TrimPrefix(strings.TrimSuffix(cert("typed", ekuClient), "-----END CERTIFICATE-----\n"), "-----BEGIN CERTIFICATE-----\n") + "-----END FOO-----\n", "revocation_time": 0, "extra": []any{1}}),
	}})
	sc = append(sc, clScenario{Name: "empty", Answers: map[string]clAnswer{}})
	sc = append(sc, clScenario{Name: "keys_empty", Answers: map[string]clAnswer{li: list(), lf: list()}})
	sc = append(sc, clScenario{Name: "keys_null", Answers: map[string]clAnswer{li: js(map[string]any{"data": map[string]any{"keys": nil}})}})
	sc = append(sc, clScenario{Name: "data_null", Answers: map[string]clAnswer{li: raw(200, `{"data":null}`)}})
	sc = append(sc, clScenario{Name: "no_data", Answers: map[string]clAnswer{li: raw(200, `{}`)}})
	sc = append(sc, clScenario{Name: "keys_string", Answers: map[string]clAnswer{li: raw(200, `{"data":{"keys":"x"}}`)}})
	sc = append(sc, clScenario{Name: "keys_object", Answers: map[string]clAnswer{li: raw(200, `{"data":{"keys":{"a":1}}}`)}})
	sc = append(sc, clScenario{Name: "list_404_errors", Answers: map[string]clAnswer{li: raw(404, `{"errors":["no handler for route"]}`)}})
	sc = append(sc, clScenario{Name: "list_403", Answers: map[string]clAnswer{li: raw(403, `{"errors":["permission denied"]}`)}})
	sc = append(sc, clScenario{Name: "list_500_file", Answers: map[string]clAnswer{li: list("1a:2b"), ri("1a:2b"): ok("alice"), lf: raw(500, `{"errors":["internal error"]}`)}})
	sc = append(sc, clScenario{Name: "list_not_json", Answers: map[string]clAnswer{li: raw(200, `<html>`)}})
	for i, k := range []string{`5`, `1e3`, `-0.5`, `true`, `null`, `{"b":[1,"x",null],"a":1}`, `[1,2]`, `[]`, `{}`, `""`, `"a/b"`, `"a?b"`, `"a#b"`, `"/"`, `["a",{"k":true}]`} {
		sc = append(sc, clScenario{Name: fmt.Sprintf("bad_key_%d", i), Answers: map[string]clAnswer{
			li: raw(200, `{"data":{"keys":["1a:2b",`+k+`]}}`), ri("1a:2b"): ok("alice")}})
	}
	for i, k := range []string{`5`, `"a/b"`} {
		sc = append(sc, clScenario{Name: fmt.Sprintf("bad_key_first_%d", i), Answers: map[string]clAnswer{li: raw(200, `{"data":{"keys":[`+k+`,"1a:2b"]}}`)}})
	}
	bad := map[string]clAnswer{
		"read_500":        raw(500, `{"errors":["internal error"]}`),
		"read_404":        raw(404, `{"errors":[]}`),
		"read_404_text":   raw(404, `not found`),
		"read_403":        raw(403, `{"errors":["permission denied"]}`),
		"data_null":       raw(200, `{"data":null}`),
		"data_empty":      raw(200, `{"data":{}}`),
		"no_data_key":     raw(200, `{"lease_id":""}`),
		"cert_number":     read(map[string]any{"certificate": 5, "revocation_time": 0}),
		"cert_garbage":    read(map[string]any{"certificate": "garbage", "revocation_time": 0}),
		"cert_bad_der":    read(map[string]any{"certificate": pemCert([]byte{0x30, 0x03, 0x02, 0x01, 0x01}), "revocation_time": 0}),
		"cert_trunc":      read(map[string]any{"certificate": pemCert(certDER(xutf8("x"), false, []int{ekuClient}, val, 5)[:40]), "revocation_time": 0}),
		"rt_missing":      read(map[string]any{"certificate": cert("carol", ekuClient)}),
		"rt_string":       read(map[string]any{"certificate": cert("carol", ekuClient), "revocation_time": "yesterday"}),
		"rt_null":         read(map[string]any{"certificate": cert("carol", ekuClient), "revocation_time": nil}),
		"rt_negative":     read(map[string]any{"certificate": cert("carol", ekuClient), "revocation_time": -1}),
		"rt_float":        raw(200, `{"data":{"certificate":`+string(mustJSON(cert("carol", ekuClient)))+`,"revocation_time":1.5}}`),
		"rt_exp":          raw(200, `{"data":{"certificate":`+string(mustJSON(cert("carol", ekuClient)))+`,"revocation_time":1e3}}`),
		"rt_zero_float":   raw(200, `{"data":{"certificate":`+string(mustJSON(cert("carol", ekuClient)))+`,"revocation_time":0.0}}`),
		"rt_true":         read(map[string]any{"certificate": cert("carol", ekuClient), "revocation_time": true}),
		"rt_huge":         raw(200, `{"data":{"certificate":`+string(mustJSON(cert("carol", ekuClient)))+`,"revocation_time":99999999999999999999}}`),
		"rt_string_zero":  read(map[string]any{"certificate": cert("carol", ekuClient), "revocation_time": "0"}),
		"server_leaf_bad": read(map[string]any{"certificate": cert("srv", ekuServer), "revocation_time": "bad"}),
	}
	for _, n := range sortedKeys(bad) {
		sc = append(sc, clScenario{Name: n, Answers: map[string]clAnswer{li: list("1a:2b", "bb:01"), ri("1a:2b"): ok("alice"), ri("bb:01"): bad[n]}})
		sc = append(sc, clScenario{Name: n + "_file", Answers: map[string]clAnswer{li: list("1a:2b"), ri("1a:2b"): ok("alice"), lf: list("bb:01"), rf("bb:01"): bad[n]}})
	}
	// Unusual serials (no '/', '?' or '#'): the read's path and the
	// lowercased answer.
	odd := []string{"AB:CD", "é1", "a b", "a%2Fb", "a%zz", "a;b", "a\u2028b", "x+y", "a..b", "."}
	ans := map[string]clAnswer{}
	var keys []any
	for _, k := range odd {
		keys = append(keys, k)
	}
	ans[li] = list(keys...)
	// The read URIs as Go's client sends them: answered whatever they are.
	okAns := ok("odd")
	sc = append(sc, clScenario{Name: "odd_serials", Answers: ans, ReadDefault: &okAns})
	// ".." as a key: Go's client cleans the path (a read of /v1/pki_int).
	sc = append(sc, clScenario{Name: "dotdot_serial", Answers: map[string]clAnswer{li: list("1a:2b", ".."), ri("1a:2b"): ok("alice")}, ReadDefault: &okAns})
	many := map[string]clAnswer{}
	var mk []any
	for i := range 40 {
		s := fmt.Sprintf("%02x:%02x:%02x", i, i*3, i*7)
		mk = append(mk, s)
		many[rf(s)] = read(map[string]any{"certificate": cert(fmt.Sprintf("User%d", i), ekuClient), "revocation_time": i % 2})
	}
	many[lf] = list(mk...)
	sc = append(sc, clScenario{Name: "many", Answers: many})
	sc = append(sc, clScenario{Name: "hang_list", Answers: map[string]clAnswer{li: raw(200, "HANG")}})
	sc = append(sc, clScenario{Name: "hang_read", Answers: map[string]clAnswer{li: list("1a:2b", "bb:01"), ri("1a:2b"): ok("alice"), ri("bb:01"): raw(200, "HANG")}})
	sc = append(sc, clScenario{Name: "hang_file_list", Answers: map[string]clAnswer{li: list("1a:2b"), ri("1a:2b"): ok("alice"), lf: raw(200, "HANG")}})

	oldList := certListTimeout
	certListTimeout = capiTimeoutMs * time.Millisecond
	defer func() { certListTimeout = oldList }()
	s, _ := testInvites(t)
	var logs bytes.Buffer
	var logMu sync.Mutex
	prevOut, prevFlags := log.Writer(), log.Flags()
	log.SetOutput(lockedWriter{&logMu, &logs})
	log.SetFlags(0)
	defer func() { log.SetOutput(prevOut); log.SetFlags(prevFlags) }()
	api := httptest.NewServer(s.apiHandler(false))
	defer api.Close()
	hang := make(chan struct{})
	defer close(hang)
	var recs []clRecord
	for _, scn := range sc {
		var reqMu sync.Mutex
		var reqs []string
		vs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			k := r.Method + " " + r.RequestURI
			reqMu.Lock()
			reqs = append(reqs, k)
			reqMu.Unlock()
			a, ok := scn.Answers[k]
			if !ok {
				a = raw(404, `{"errors":[]}`)
				if scn.ReadDefault != nil && strings.HasPrefix(r.URL.Path, "/v1/") && strings.Contains(r.URL.Path, "/cert/") {
					a = *scn.ReadDefault
				}
			}
			body, _ := hex.DecodeString(a.Body)
			if string(body) == "HANG" {
				select {
				case <-hang:
				case <-r.Context().Done():
				}
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(a.Status)
			w.Write(body)
		}))
		cfg := vault.DefaultConfig()
		cfg.Address = vs.URL
		cfg.MaxRetries = 0
		vc, err := vault.NewClient(cfg)
		if err != nil {
			t.Fatal(err)
		}
		vc.SetToken("t")
		s.listCertificates = func(ctx context.Context) ([]certRecord, error) { return issuedCertsWith(ctx, vc) }
		logMu.Lock()
		logs.Reset()
		logMu.Unlock()
		req := capiReq{Method: "GET", Target: "/internal/certificates", Header: [][2]string{{"Authorization", "Bearer " + testAPISecret}}}
		resp := capiRaw(t, strings.TrimPrefix(api.URL, "http://"), req.bytes())
		logMu.Lock()
		lg := capiLoopbackPort.ReplaceAll(logs.Bytes(), []byte("127.0.0.1:*"))
		logMu.Unlock()
		vs.Close()
		reqMu.Lock()
		rq := append([]string{}, reqs...)
		reqMu.Unlock()
		recs = append(recs, clRecord{clScenario: scn, Requests: rq, Response: hex.EncodeToString(capiMaskDate(resp)), Log: hex.EncodeToString(lg)})
	}
	writeVectors(t, "cert_list", map[string]any{"timeout_ms": capiTimeoutMs, "api_secret": testAPISecret, "scenarios": recs})
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

func sortedKeys[V any](m map[string]V) []string {
	var k []string
	for x := range m {
		k = append(k, x)
	}
	sortStrings(k)
	return k
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}
