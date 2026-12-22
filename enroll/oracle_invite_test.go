package main

// Task 10 generators (the invite state machine's pure parts): jose (the
// id_token's header and payload segments and the JWKS body for a fixed
// test key), valid_landing, client_ip and rate_limit.

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"testing"
	"time"
)

// joseKeyLabel: the fixed test key's scalar is sha256 of this label (a
// public test vector key, never a deployment's: enroll makes its key at
// start). The vector carries the label, not the scalar.
const joseKeyLabel = "portcullis enroll oracle jose test key"

// joseKid is the fixed key id (enroll's is randomToken(9): 12 characters).
const joseKid = "oracleKid012"

// joseClientSecret / joseVerifier: the token requests' fixed test values
// (never in the vector; the Rust replay uses the same constants).
const (
	joseClientSecret = "oracle-client-secret"
	joseVerifier     = "oracle-verifier-oracle-verifier-oracle-verifier"
)

func joseKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	d := sha256.Sum256([]byte(joseKeyLabel))
	k, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), d[:])
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// joseUsers: names a CLI invite can carry into the claims (the loopback
// path checks no grammar), with go-jose's escaping classes.
func joseUsers() []string {
	return []string{
		"alice", "admin", "a.b-c_d", "Alice", "a b", "a\"b", `a\b`, "a/b", "a<b>&c", "a\x00b", "a\x01b", "a\x08b", "a\x0cb", "a\nb", "a\rb", "a\tb",
		"a\x1fb", "a\x7fb", "\u00e9", "\u2028", "\u2029", "\U0001F600", "a\xffb", "\xc3", "\xed\xa0\x80", "a=b,c+d", "#a", "a;b", "",
	}
}

type joseCase struct {
	Domain    string `json:"domain"`
	User      string `json:"user"`  // hex
	Nonce     string `json:"nonce"` // hex; "" = none
	Now       int64  `json:"now"`
	Status    int    `json:"status"`
	Header    string `json:"header"`     // hex of the response headers, "K: V\n" sorted
	Body      string `json:"body"`       // hex, access_token / id_token values replaced by "<A>" / "<I>"
	Access    int    `json:"access"`     // the access_token's length
	JWSHeader string `json:"jws_header"` // hex of the decoded protected header
	Payload   string `json:"payload"`    // hex of the decoded payload
	Segments  string `json:"segments"`   // the id_token's first two segments as sent
	SigOK     bool   `json:"sig_ok"`     // Go verified its own r||s signature (random: not recorded)
	Log       string `json:"log"`        // hex, the log lines without timestamps
}

func sortedHeader(h http.Header) string {
	var lines []string
	for k, vs := range h {
		for _, v := range vs {
			lines = append(lines, k+": "+v+"\n")
		}
	}
	sort.Strings(lines)
	return strings.Join(lines, "")
}

func generateJose(t *testing.T) {
	key := joseKey(t)
	var logs bytes.Buffer
	prevOut, prevFlags := log.Writer(), log.Flags()
	log.SetOutput(&logs)
	log.SetFlags(0)
	defer func() { log.SetOutput(prevOut); log.SetFlags(prevFlags) }()

	sum := sha256.Sum256([]byte(joseVerifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	nonces := []string{"", "n-0S6_WzA2Mj", "a\"b<c>&\x00\u2028\xff"}
	nows := []int64{1766400000, 0, -1, 1 << 40}
	var cases []joseCase
	for _, d := range []string{"example.com", "sky.example"} {
		for ui, u := range joseUsers() {
			for ni, n := range nonces {
				if ni > 0 && ui%4 != 0 {
					continue
				}
				now := time.Unix(nows[(ui+ni)%len(nows)], 0)
				s := &inviteService{domain: d, clientSecret: joseClientSecret, now: func() time.Time { return now },
					invites: map[string]*invite{}, redemptions: map[string]*redemption{}, codes: map[string]*authCode{},
					fails: map[string][]time.Time{}, key: key, kid: joseKid}
				code := "oracle-code"
				s.codes[hashKey(code)] = &authCode{User: u, Nonce: n, RedirectURI: s.redirectURI(), Challenge: challenge,
					Expires: now.Add(codeTTL)}
				f := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {s.redirectURI()},
					"client_id": {inviteClientID}, "client_secret": {joseClientSecret}, "code_verifier": {joseVerifier}}
				r := httptest.NewRequest("POST", "/oidc/token", strings.NewReader(f.Encode()))
				r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				w := httptest.NewRecorder()
				logs.Reset()
				s.handleToken(w, r)
				c := joseCase{Domain: d, User: hexs(u), Nonce: hexs(n), Now: now.Unix(), Status: w.Code,
					Header: hexs(sortedHeader(w.Header())), Log: hexs(logs.String())}
				var out map[string]any
				body := w.Body.Bytes()
				if err := json.Unmarshal(body, &out); err != nil {
					t.Fatalf("jose: token body: %v", err)
				}
				at, _ := out["access_token"].(string)
				idt, _ := out["id_token"].(string)
				if at == "" || idt == "" {
					t.Fatalf("jose: token answer %d %s", w.Code, body)
				}
				c.Access = len(at)
				masked := bytes.Replace(body, []byte(`"`+at+`"`), []byte(`"<A>"`), 1)
				masked = bytes.Replace(masked, []byte(`"`+idt+`"`), []byte(`"<I>"`), 1)
				c.Body = hex.EncodeToString(masked)
				parts := strings.Split(idt, ".")
				if len(parts) != 3 {
					t.Fatalf("jose: id_token has %d segments", len(parts))
				}
				hb, err1 := base64.RawURLEncoding.DecodeString(parts[0])
				pb, err2 := base64.RawURLEncoding.DecodeString(parts[1])
				sb, err3 := base64.RawURLEncoding.DecodeString(parts[2])
				if err1 != nil || err2 != nil || err3 != nil || len(sb) != 64 {
					t.Fatalf("jose: segments: %v %v %v %d", err1, err2, err3, len(sb))
				}
				h := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
				c.SigOK = ecdsa.Verify(&key.PublicKey, h[:], new(big.Int).SetBytes(sb[:32]), new(big.Int).SetBytes(sb[32:]))
				c.JWSHeader, c.Payload, c.Segments = hex.EncodeToString(hb), hex.EncodeToString(pb), parts[0]+"."+parts[1]
				cases = append(cases, c)
			}
		}
	}
	s := &inviteService{key: key, kid: joseKid}
	w := httptest.NewRecorder()
	s.handleJWKS(w, httptest.NewRequest("GET", "/oidc/jwks", nil))
	pub, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	writeVectors(t, "jose", map[string]any{
		"key_label": joseKeyLabel, "kid": joseKid, "public": hex.EncodeToString(pub),
		"jwks":  map[string]any{"status": w.Code, "header": hexs(sortedHeader(w.Header())), "body": hex.EncodeToString(w.Body.Bytes())},
		"cases": cases,
	})
}

// validLandingDomains: the configured domains the landing check runs for
// (lowercase, as config refuses anything else).
var validLandingDomains = []string{"example.com", "sky.example", "pixel.com", "a.b.example", "x.com"}

func generateValidLanding(t *testing.T) {
	rng := oracleRand("valid_landing")
	raws := append(urlHostile(), urlSeeded(rng, 600)...)
	for _, d := range validLandingDomains {
		raws = append(raws, "https://"+d, "https://"+d+"/", "https://x."+d+"/p?q#f", "https://x"+d+"/", "https://"+d+".evil/",
			"https://"+strings.ToUpper(d)+"/", "https://"+d+":443/", "https://u@"+d+"/", "http://"+d+"/", "https://"+d+"./")
	}
	var cases []map[string]any
	for _, raw := range raws {
		var ok []bool
		for _, d := range validLandingDomains {
			ok = append(ok, (&inviteService{domain: d}).validLanding(raw))
		}
		cases = append(cases, map[string]any{"raw": hexs(raw), "ok": ok})
	}
	writeVectors(t, "valid_landing", map[string]any{"domains": validLandingDomains, "cases": cases})
}

func generateClientIP(t *testing.T) {
	rng := oracleRand("client_ip")
	xffs := [][]string{nil, {}, {""}, {"", "9.9.9.9"}, {"1.2.3.4"}, {"1.2.3.4, 5.6.7.8"}, {"1.2.3.4,5.6.7.8", "9.9.9.9"},
		{" 1.2.3.4 , \t5.6.7.8\t "}, {","}, {", "}, {"1.2.3.4,"}, {"1.2.3.4, "}, {",,,"}, {"a,b,c"}, {"::1"}, {"[::1]:80"},
		{"\xff\xfe"}, {"1.2.3.4,\xff"}, {"x\x00y"}, {"\u00a0"}, {"1.2.3.4\u00a0"}, {"\u20281.2.3.4"}, {"\x0b1.2.3.4\x0c"},
		{"\x1c1.2.3.4\x1f"}, {"\x851.2.3.4"}, {"unknown"}, {"   "}}
	remotes := []string{"192.0.2.1:1234", "[2001:db8::1]:443", "[::1]:80", "192.0.2.1", "", ":80", "[::1]", "[::1", "a:b:c",
		"host:80", "[fe80::1%eth0]:80", "\xff:1", " 1.2.3.4:5", "1.2.3.4:", "@"}
	pieces := []string{"1.2.3.4", "::1", ",", ", ", " ", "\t", "\xff", "a", "", "\u00a0", "\x00", "[", "]", ":"}
	for range 80 {
		var v []string
		for range 1 + rng.IntN(2) {
			var b strings.Builder
			for range rng.IntN(5) {
				b.WriteString(pieces[rng.IntN(len(pieces))])
			}
			v = append(v, b.String())
		}
		xffs = append(xffs, v)
	}
	var cases []map[string]any
	for i, x := range xffs {
		for j, remote := range remotes {
			if i > 2 && j%5 != i%5 {
				continue
			}
			r := &http.Request{Header: http.Header{}, RemoteAddr: remote}
			if x != nil {
				r.Header["X-Forwarded-For"] = x
			}
			var xh []string
			for _, v := range x {
				xh = append(xh, hexs(v))
			}
			cases = append(cases, map[string]any{"xff": xh, "has_xff": x != nil, "remote": hexs(remote), "ip": hexs(clientIP(r))})
		}
	}
	writeVectors(t, "client_ip", map[string]any{"cases": cases})
}

// generateRateLimit: scripted fail / limited / advance steps over a fake
// clock and three client IPs; each limited answer and the failure counts
// are recorded.
func generateRateLimit(t *testing.T) {
	rng := oracleRand("rate_limit")
	ips := []string{"192.0.2.1", "192.0.2.2", "2001:db8::1"}
	steps := []time.Duration{0, time.Millisecond, time.Second, 59*time.Second + 999*time.Millisecond, time.Minute,
		time.Minute + time.Nanosecond, 30 * time.Second, time.Nanosecond}
	var scripts []map[string]any
	run := func(gen func(now *time.Time, s *inviteService, ops *[]map[string]any)) {
		now := time.Unix(1766400000, 0)
		s := &inviteService{now: func() time.Time { return now }, invites: map[string]*invite{}, redemptions: map[string]*redemption{},
			codes: map[string]*authCode{}, fails: map[string][]time.Time{}}
		var ops []map[string]any
		gen(&now, s, &ops)
		scripts = append(scripts, map[string]any{"ops": ops})
	}
	fail := func(s *inviteService, ops *[]map[string]any, ip string) {
		s.fail(ip)
		*ops = append(*ops, map[string]any{"op": "fail", "ip": ip})
	}
	check := func(s *inviteService, ops *[]map[string]any, ip string) {
		l := s.limited(ip)
		s.mu.Lock()
		n := len(s.fails[ip])
		s.mu.Unlock()
		*ops = append(*ops, map[string]any{"op": "limited", "ip": ip, "limited": l, "count": n})
	}
	advance := func(now *time.Time, ops *[]map[string]any, d time.Duration) {
		*now = now.Add(d)
		*ops = append(*ops, map[string]any{"op": "advance", "ns": d.Nanoseconds()})
	}
	// The edges: 19 / 20 / 21 failures, then the window's end to the
	// nanosecond (a failure exactly a minute old has left it).
	run(func(now *time.Time, s *inviteService, ops *[]map[string]any) {
		for i := range 21 {
			check(s, ops, ips[0])
			fail(s, ops, ips[0])
			if i == 9 {
				advance(now, ops, 30*time.Second)
			}
		}
		check(s, ops, ips[0])
		check(s, ops, ips[1])
		advance(now, ops, 30*time.Second-time.Nanosecond)
		check(s, ops, ips[0])
		advance(now, ops, time.Nanosecond)
		check(s, ops, ips[0])
		advance(now, ops, 30*time.Second-time.Nanosecond)
		check(s, ops, ips[0])
		advance(now, ops, time.Nanosecond)
		check(s, ops, ips[0])
	})
	for sc := range 12 {
		failP := 5 + sc%4
		run(func(now *time.Time, s *inviteService, ops *[]map[string]any) {
			for range 80 + rng.IntN(80) {
				ip := ips[rng.IntN(len(ips))]
				if sc%3 == 0 {
					ip = ips[0]
				}
				switch k := rng.IntN(12); {
				case k < failP:
					fail(s, ops, ip)
				case k < 11:
					check(s, ops, ip)
				default:
					advance(now, ops, steps[rng.IntN(len(steps))])
				}
			}
		})
	}
	writeVectors(t, "rate_limit", map[string]any{"fail_per_min": inviteFailPerMin, "scripts": scripts})
}
