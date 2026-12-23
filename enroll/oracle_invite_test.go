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
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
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

// ---------------------------------------------------------------- invite_flow

// flowStep is one scripted request of the invite_flow transcript. The
// placeholders in Target / Header / Body: {tok} (the last captured setup
// link token), {tok0} (the first one), {cookie}, {code}, {api} (the Hub
// API secret), {client} (the OIDC client secret), {challenge} (S256 of
// {verifier}), {verifier}, {redirect} (the broker URI, query-escaped).
// Capture names what to take from the answer: tok (the JSON url), cookie
// (Set-Cookie), code (Location's code).
type flowStep struct {
	Name     string              `json:"name"`
	Listener string              `json:"listener"` // public, internal, api, local
	Method   string              `json:"method"`
	Target   string              `json:"target"`
	Header   [][2]string         `json:"header"`
	Body     string              `json:"body"`
	Capture  string              `json:"capture"`
	Groups   map[string][]string `json:"groups"` // replaces the group answers (null = keep)
	LDAPDown *bool               `json:"ldap_down,omitempty"`
	KCDown   *bool               `json:"kc_down,omitempty"`
	TOTPDown *bool               `json:"totp_down,omitempty"`
	Advance  int64               `json:"advance,omitempty"` // seconds, before the request
}

// flowVerifier: the PKCE verifier of the script (a test value).
const flowVerifier = "verifier-verifier-verifier-verifier-verifier"

func flowScript() []flowStep {
	t, f := true, false
	same := [][2]string{{"Sec-Fetch-Site", "same-origin"}}
	hub := [][2]string{{"Content-Type", "application/json"}, {"Authorization", "Bearer {api}"}}
	js := [][2]string{{"Content-Type", "application/json"}}
	formH := [][2]string{{"Content-Type", "application/x-www-form-urlencoded"}}
	authz := "/invite/authorize?client_id=keycloak&code_challenge={challenge}&code_challenge_method=S256&nonce=n0&redirect_uri={redirect}&response_type=code&scope=openid&state=st"
	tokenBody := func(secret, verifier string) string {
		return "client_id=keycloak&client_secret=" + secret + "&code={code}&code_verifier=" + verifier + "&grant_type=authorization_code&redirect_uri={redirect}"
	}
	create := func(name, user string) flowStep {
		return flowStep{Name: name, Listener: "api", Method: "POST", Target: "/internal/invites", Header: hub, Body: `{"username":"` + user + `"}`, Capture: "tok"}
	}
	redeem := flowStep{Name: "redeem", Listener: "public", Method: "POST", Target: "/invite/{tok}", Header: same, Capture: "cookie"}
	authorize := flowStep{Name: "authorize", Listener: "public", Method: "GET", Target: authz, Header: [][2]string{{"Cookie", "portcullis_invite={cookie}"}}, Capture: "code"}
	tok := func(name, secret, verifier string) flowStep {
		return flowStep{Name: name, Listener: "internal", Method: "POST", Target: "/oidc/token", Header: formH, Body: tokenBody(secret, verifier)}
	}
	script := []flowStep{
		// The full flow (TestInviteFullFlow's order).
		create("create_first", "alice"),
		{Name: "keep_first", Listener: "api", Method: "POST", Target: "/internal/invites", Header: hub, Body: `{"username":"alice","ttl":"2h","landing":"https://hub.example.org/x?y=1"}`, Capture: "tok"},
		{Name: "show_revoked", Listener: "public", Method: "GET", Target: "/invite/{tok0}"},
		{Name: "show", Listener: "public", Method: "GET", Target: "/invite/{tok}"},
		{Name: "head_show", Listener: "public", Method: "HEAD", Target: "/invite/{tok}"},
		{Name: "redeem_cross_site", Listener: "public", Method: "POST", Target: "/invite/{tok}", Header: [][2]string{{"Sec-Fetch-Site", "cross-site"}}},
		{Name: "redeem_wrong_method", Listener: "public", Method: "PUT", Target: "/invite/{tok}", Header: same},
		redeem,
		{Name: "redeem_again", Listener: "public", Method: "POST", Target: "/invite/{tok}", Header: same},
		{Name: "authorize_bad_redirect", Listener: "public", Method: "GET", Target: strings.Replace(authz, "{redirect}", "https%3A%2F%2Fevil.example.com%2Fcb", 1), Header: [][2]string{{"Cookie", "portcullis_invite={cookie}"}}},
		{Name: "authorize_no_cookie", Listener: "public", Method: "GET", Target: authz},
		authorize,
		{Name: "authorize_again", Listener: "public", Method: "GET", Target: authz, Header: [][2]string{{"Cookie", "portcullis_invite={cookie}"}}},
		tok("token_wrong_secret", "wrong", flowVerifier),
		tok("token_wrong_verifier", "{client}", "wrong-verifier"),
		tok("token_burnt_code", "{client}", flowVerifier),
		{Name: "token_basic_wrong", Listener: "internal", Method: "POST", Target: "/oidc/token", Header: append([][2]string{{"Authorization", "Basic a2V5Y2xvYWs6d3Jvbmc="}}, formH...), Body: "grant_type=authorization_code"},
		{Name: "token_grant", Listener: "internal", Method: "POST", Target: "/oidc/token", Header: formH, Body: "client_id=keycloak&client_secret={client}&grant_type=password"},
		{Name: "token_get", Listener: "internal", Method: "GET", Target: "/oidc/token"},
		create("create_again", "bob"),
		{Name: "show_bob", Listener: "public", Method: "GET", Target: "/invite/{tok}", Header: [][2]string{{"X-Forwarded-For", "198.51.100.7, 203.0.113.9"}}},
		redeem,
		authorize,
		tok("token", "{client}", flowVerifier),
		tok("token_reused", "{client}", flowVerifier),
		{Name: "jwks", Listener: "internal", Method: "GET", Target: "/oidc/jwks"},

		// The API's refusals.
		{Name: "api_no_secret", Listener: "api", Method: "POST", Target: "/internal/invites", Header: js, Body: `{"username":"alice"}`},
		{Name: "api_wrong_secret", Listener: "api", Method: "POST", Target: "/internal/invites", Header: [][2]string{{"Authorization", "Bearer wrong"}}, Body: `{"username":"alice"}`},
		{Name: "api_basic", Listener: "api", Method: "POST", Target: "/internal/invites", Header: [][2]string{{"Authorization", "Basic {api}"}}, Body: `{"username":"alice"}`},
		create("api_admin", "Admin"),
		create("api_hub", "portcullis-hub"),
		create("api_nobody", "nobody"),
		create("api_carol", "carol"),
		create("api_dave", "dave"),
		create("api_name", "a=b"),
		create("api_space", "  bob  "),
		{Name: "api_unknown_key", Listener: "api", Method: "POST", Target: "/internal/invites", Header: hub, Body: `{"username":"alice","x":1}`},
		{Name: "api_two_values", Listener: "api", Method: "POST", Target: "/internal/invites", Header: hub, Body: `{"username":"alice"} {"username":"bob"}`},
		{Name: "api_bad_ttl", Listener: "api", Method: "POST", Target: "/internal/invites", Header: hub, Body: `{"username":"alice","ttl":"soon"}`},
		{Name: "api_long_ttl", Listener: "api", Method: "POST", Target: "/internal/invites", Header: hub, Body: `{"username":"alice","ttl":"169h"}`},
		{Name: "api_bad_landing", Listener: "api", Method: "POST", Target: "/internal/invites", Header: hub, Body: `{"username":"alice","landing":"https://p\u0130xel.example.org/"}`},
		{Name: "api_get", Listener: "api", Method: "GET", Target: "/internal/invites", Header: hub},
		{Name: "local_admin", Listener: "local", Method: "POST", Target: "/internal/invites", Header: js, Body: `{"username":"admin"}`, Capture: "tok"},
		{Name: "local_authenticator", Listener: "local", Method: "POST", Target: "/internal/invites", Header: js, Body: `{"username":"admin","authenticator":true}`},
		{Name: "local_hub", Listener: "local", Method: "POST", Target: "/internal/invites", Header: js, Body: `{"username":"portcullis-hub"}`},
		{Name: "show_admin", Listener: "public", Method: "GET", Target: "/invite/{tok}"},

		// The authenticator option and Keycloak failures.
		{Name: "api_authenticator", Listener: "api", Method: "POST", Target: "/internal/invites", Header: hub, Body: `{"username":"bob","authenticator":true}`, Capture: "tok"},
		{Name: "redeem_totp_down", Listener: "public", Method: "POST", Target: "/invite/{tok}", Header: same, TOTPDown: &t},
		{Name: "redeem_kc_down", Listener: "public", Method: "POST", Target: "/invite/{tok}", Header: same, KCDown: &t, TOTPDown: &f},
		{Name: "redeem_ldap_down", Listener: "public", Method: "POST", Target: "/invite/{tok}", Header: same, KCDown: &f, LDAPDown: &t},
		{Name: "redeem_promoted", Listener: "public", Method: "POST", Target: "/invite/{tok}", Header: same, LDAPDown: &f, Groups: map[string][]string{"bob": {"grafana_admins", "ops_root"}}},
		{Name: "redeem_cancelled", Listener: "public", Method: "POST", Target: "/invite/{tok}", Header: same, Groups: map[string][]string{}},

		// The promotion between redeem and authorize, and authorize and token.
		create("create_carl", "bob"),
		redeem,
		{Name: "authorize_promoted", Listener: "public", Method: "GET", Target: authz, Header: [][2]string{{"Cookie", "portcullis_invite={cookie}"}}, Groups: map[string][]string{"bob": {"lldap_admin"}}},
		{Name: "create_after", Listener: "api", Method: "POST", Target: "/internal/invites", Header: hub, Body: `{"username":"bob"}`, Capture: "tok", Groups: map[string][]string{}},
		redeem,
		authorize,
		{Name: "token_promoted", Listener: "internal", Method: "POST", Target: "/oidc/token", Header: formH, Body: tokenBody("{client}", flowVerifier), Groups: map[string][]string{"bob": {"lldap_password_manager"}}},
		{Name: "create_ldap_down", Listener: "api", Method: "POST", Target: "/internal/invites", Header: hub, Body: `{"username":"bob"}`, Capture: "tok", Groups: map[string][]string{}},
		redeem,
		{Name: "authorize_ldap_down", Listener: "public", Method: "GET", Target: authz, Header: [][2]string{{"Cookie", "portcullis_invite={cookie}"}}, LDAPDown: &t},

		// Expiry and the rate limit (the last: it locks 127.0.0.1 out).
		{Name: "create_short", Listener: "api", Method: "POST", Target: "/internal/invites", Header: hub, Body: `{"username":"alice","ttl":"1h"}`, Capture: "tok", LDAPDown: &f},
		{Name: "show_expired", Listener: "public", Method: "GET", Target: "/invite/{tok}", Advance: 7200},
		{Name: "show_malformed", Listener: "public", Method: "GET", Target: "/invite/short"},
		{Name: "show_encoded", Listener: "public", Method: "GET", Target: "/invite/%2e%2e%2fetc"},
	}
	// Three failures so far in this minute: 17 more reach the budget.
	steps := script
	for i := range 17 {
		steps = append(steps, flowStep{Name: "show_bad_" + strconv.Itoa(i), Listener: "public", Method: "GET", Target: "/invite/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"})
	}
	return append(steps,
		flowStep{Name: "show_limited", Listener: "public", Method: "GET", Target: "/invite/{tok}"},
		flowStep{Name: "redeem_limited", Listener: "public", Method: "POST", Target: "/invite/{tok}", Header: same},
		flowStep{Name: "authorize_limited", Listener: "public", Method: "GET", Target: authz, Header: [][2]string{{"Cookie", "portcullis_invite={cookie}"}}},
		flowStep{Name: "show_other_ip", Listener: "public", Method: "GET", Target: "/invite/{tok}", Header: [][2]string{{"X-Forwarded-For", "192.0.2.50"}}},
		flowStep{Name: "show_next_minute", Listener: "public", Method: "GET", Target: "/invite/{tok}", Advance: 60},
	)
}

// flowMask: the Date header's value, the id_token, the JWKS key's id and
// coordinates and every 43-character base64url run (tokens, cookies,
// codes, access tokens) masked, in that order; the Rust replay masks its
// answers the same way (tests/invite.rs flow_mask).
func flowMask(b []byte) []byte {
	s := string(b)
	if i := strings.Index(s, "\r\nDate: "); i >= 0 {
		if j := strings.Index(s[i+2:], "\r\n"); j >= 0 {
			s = s[:i+2] + "Date: *" + s[i+2+j:]
		}
	}
	s = regexp.MustCompile(`eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+`).ReplaceAllString(s, "<IDT>")
	s = regexp.MustCompile(`"kid":"[A-Za-z0-9_-]{12}"`).ReplaceAllString(s, `"kid":"<KID>"`)
	s = regexp.MustCompile(`"x":"[A-Za-z0-9_-]{43}","y":"[A-Za-z0-9_-]{43}"`).ReplaceAllString(s, `"x":"<X>","y":"<Y>"`)
	var out strings.Builder
	run := 0
	isB64 := func(c byte) bool {
		return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-'
	}
	for i := 0; i <= len(s); i++ {
		if i < len(s) && isB64(s[i]) {
			run++
			continue
		}
		if run == 43 {
			out.WriteString("<T>")
		} else {
			out.WriteString(s[i-run : i])
		}
		run = 0
		if i < len(s) {
			out.WriteByte(s[i])
		}
	}
	return []byte(out.String())
}

var flowRemotePort = regexp.MustCompile(`remote=127\.0\.0\.1:[0-9]+`)

type flowRecord struct {
	flowStep
	Response string `json:"response"` // hex, masked
	Log      string `json:"log"`      // hex, the step's log lines (no timestamps), remote port masked
}

func generateInviteFlow(t *testing.T) {
	s, _ := testInvites(t)
	now := time.Unix(1766400000, 0)
	s.now = func() time.Time { return now }
	var mu sync.Mutex
	groups := map[string][]string{}
	ldapDown, kcDown, totpDown := false, false, false
	defaultGroups := s.userGroups
	s.userGroups = func(u string) ([]string, error) {
		mu.Lock()
		defer mu.Unlock()
		if ldapDown {
			return nil, errors.New("ldap down")
		}
		if g, ok := groups[u]; ok {
			return g, nil
		}
		return defaultGroups(u)
	}
	s.protectedGroups = protectedGroupSet("ops_root", "/nonexistent")
	s.requirePasskey = func(string) error {
		mu.Lock()
		defer mu.Unlock()
		if kcDown {
			return errors.New("keycloak down")
		}
		return nil
	}
	s.requireTotp = func(string) error {
		mu.Lock()
		defer mu.Unlock()
		if totpDown {
			return errors.New("totp down")
		}
		return nil
	}
	servers := map[string]*httptest.Server{
		"public": httptest.NewServer(inviteMux(s)), "internal": httptest.NewServer(s.internalHandler()),
		"api": httptest.NewServer(s.apiHandler(false)), "local": httptest.NewServer(s.apiHandler(true)),
	}
	defer func() {
		for _, srv := range servers {
			srv.Close()
		}
	}()
	var logs bytes.Buffer
	prevOut, prevFlags := log.Writer(), log.Flags()
	log.SetOutput(&logs)
	log.SetFlags(0)
	defer func() { log.SetOutput(prevOut); log.SetFlags(prevFlags) }()

	sum := sha256.Sum256([]byte(flowVerifier))
	vars := map[string]string{
		"{api}": testAPISecret, "{client}": testSecret, "{verifier}": flowVerifier,
		"{challenge}": base64.RawURLEncoding.EncodeToString(sum[:]), "{redirect}": url.QueryEscape(s.redirectURI()),
	}
	subst := func(x string) string {
		for k, v := range vars {
			x = strings.ReplaceAll(x, k, v)
		}
		return x
	}
	var recs []flowRecord
	for _, st := range flowScript() {
		mu.Lock()
		if st.Groups != nil {
			groups = st.Groups
		}
		if st.LDAPDown != nil {
			ldapDown = *st.LDAPDown
		}
		if st.KCDown != nil {
			kcDown = *st.KCDown
		}
		if st.TOTPDown != nil {
			totpDown = *st.TOTPDown
		}
		mu.Unlock()
		now = now.Add(time.Duration(st.Advance) * time.Second)
		var req strings.Builder
		req.WriteString(st.Method + " " + subst(st.Target) + " HTTP/1.1\r\nHost: enroll.example.org\r\nConnection: close\r\n")
		for _, h := range st.Header {
			req.WriteString(h[0] + ": " + subst(h[1]) + "\r\n")
		}
		body := subst(st.Body)
		if body != "" || st.Method == "POST" {
			req.WriteString("Content-Length: " + strconv.Itoa(len(body)) + "\r\n")
		}
		req.WriteString("\r\n" + body)
		c, err := net.Dial("tcp", strings.TrimPrefix(servers[st.Listener].URL, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		logs.Reset()
		c.Write([]byte(req.String()))
		resp, _ := io.ReadAll(c)
		c.Close()
		// The server's own log lines (none expected) are written before
		// the answer is read in full.
		got := string(resp)
		switch st.Capture {
		case "tok":
			if m := regexp.MustCompile(`/invite/([A-Za-z0-9_-]{43})"`).FindStringSubmatch(got); m != nil {
				if _, ok := vars["{tok0}"]; !ok {
					vars["{tok0}"] = m[1]
				}
				vars["{tok}"] = m[1]
			}
		case "cookie":
			if m := regexp.MustCompile(`Set-Cookie: portcullis_invite=([A-Za-z0-9_-]{43});`).FindStringSubmatch(got); m != nil {
				vars["{cookie}"] = m[1]
			}
		case "code":
			if m := regexp.MustCompile(`[?&]code=([A-Za-z0-9_-]{43})`).FindStringSubmatch(got); m != nil {
				vars["{code}"] = m[1]
			}
		}
		recs = append(recs, flowRecord{flowStep: st, Response: hex.EncodeToString(flowMask(resp)),
			Log: hex.EncodeToString(flowRemotePort.ReplaceAll(logs.Bytes(), []byte("remote=127.0.0.1:*")))})
	}
	writeVectors(t, "invite_flow", map[string]any{"now": 1766400000, "domain": "example.org", "steps": recs})
}

// ---------------------------------------------------------------- invite_body

// inviteBodyRecord is one request of invite_body: POST /internal/invites
// on apiHandler(false) with bodies its decoder stops early in, kept
// alive (capiNext pipelined after it): after the handler Go's server
// drains the body from where the decoder stopped (io.LimitReader(r.Body,
// 4096) leaves r.Body a *body: its unread size, the expect-continue
// reader's EOF).
type inviteBodyRecord struct {
	Name string `json:"name"`
	capiReq
	Response string `json:"response"` // hex, Date masked
	Log      string `json:"log"`      // hex, no timestamps, loopback ports masked
}

func inviteBodyScript() []inviteBodyRecord {
	// {api}: the Hub API secret (the replay puts its own in).
	hub := [][2]string{{"Content-Type", "application/json"}, {"Authorization", "Bearer {api}"}}
	expect := append(append([][2]string{}, hub...), [2]string{"Expect", "100-continue"})
	nobody := `{"username":"nobody"}`
	var out []inviteBodyRecord
	add := func(name, body string, hdr [][2]string, chunked bool) {
		hd, n, c, tl := capiBody(body)
		out = append(out, inviteBodyRecord{Name: name, capiReq: capiReq{Listener: "api", Method: "POST", Target: "/internal/invites",
			Header: hdr, Body: hd, PadN: n, PadChar: c, Tail: tl, KeepAlive: true, Chunked: chunked}})
	}
	bodies := []struct{ name, body string }{
		{"bad_small", "user=alice"},
		{"bad_1000", "x" + strings.Repeat("a", 1000)},
		{"bad_5000", "x" + strings.Repeat("a", 5000)},
		{"bad_200k", "x" + strings.Repeat("a", 200000)},
		{"bad_262200", "x" + strings.Repeat("a", 262200)},
		{"bad_264000", "x" + strings.Repeat("a", 264000)},
		{"bad_266300", "x" + strings.Repeat("a", 266300)},
		{"bad_300k", "x" + strings.Repeat("a", 300000)},
		{"trailing_264000", nobody + " x" + strings.Repeat("a", 264000)},
		{"ok", nobody},
		{"ok_ws_5000", nobody + strings.Repeat(" ", 5000)},
		{"ok_ws_270000", nobody + strings.Repeat(" ", 270000)},
	}
	for _, b := range bodies {
		add(b.name, b.body, hub, false)
		add("chunked_"+b.name, b.body, hub, true)
	}
	for _, b := range []struct{ name, body string }{
		{"expect_bad_small", "user=alice"},
		{"expect_bad_1000", "x" + strings.Repeat("a", 1000)},
		{"expect_ok", nobody},
		{"expect_ok_ws_5000", nobody + strings.Repeat(" ", 5000)},
	} {
		add(b.name, b.body, expect, false)
		add("chunked_"+b.name, b.body, expect, true)
	}
	return out
}

func generateInviteBody(t *testing.T) {
	s, _ := testInvites(t)
	srv := httptest.NewServer(s.apiHandler(false))
	defer srv.Close()
	var mu sync.Mutex
	var buf bytes.Buffer
	prevOut, prevFlags := log.Writer(), log.Flags()
	log.SetOutput(lockedWriter{&mu, &buf})
	log.SetFlags(0)
	defer func() { log.SetOutput(prevOut); log.SetFlags(prevFlags) }()
	recs := inviteBodyScript()
	for i := range recs {
		mu.Lock()
		buf.Reset()
		mu.Unlock()
		raw := bytes.ReplaceAll(recs[i].bytes(), []byte("{api}"), []byte(testAPISecret))
		resp := capiRaw(t, strings.TrimPrefix(srv.URL, "http://"), raw)
		mu.Lock()
		lines := capiLoopbackPort.ReplaceAll(buf.Bytes(), []byte("127.0.0.1:*"))
		mu.Unlock()
		recs[i].Response = hex.EncodeToString(capiMaskDate(resp))
		recs[i].Log = hex.EncodeToString(lines)
	}
	sweep := bodySweep(t, strings.TrimPrefix(srv.URL, "http://"), "/internal/invites", `{"username":"`, testAPISecret,
		sweepConfigs([]int{2000, 3000, 3900, 4600}, []int{0}))
	writeVectors(t, "invite_body", map[string]any{"api_secret": testAPISecret, "steps": recs, "sweep": sweep})
}
