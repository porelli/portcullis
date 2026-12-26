package authz

// oracle_authz_test.go: mcp-gate's oracle for authz.go and protocol.go:
// Target over request targets read by net/http, config.NormalizeHost over
// hosts, Check over token corpora × snapshots × request shapes with an
// injected now (authz_test.go's cases, then generated mutations), and
// CheckProtocol over headers × bodies × versions, with each accepted
// case's R5 decoy flag (PORTING "Reviewed exceptions"). Ruling MG2;
// replayed by mcp-gate/tests/authz.rs and tests/protocol.rs.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/portcullis/mcp-gate/internal/config"
	"github.com/portcullis/mcp-gate/internal/mcpsdk"
	"github.com/portcullis/mcp-gate/internal/signin"
)

// ---- targets and hosts ----

type azTarget struct {
	Target  string  `json:"target"`
	ReadErr bool    `json:"read_err,omitempty"`
	OK      bool    `json:"ok"`
	Path    *string `json:"path,omitempty"`
}

func azTargets() []string {
	base := []string{
		"/mcp", "/mcp?x=1", "/%6Dcp", "/mc%70", "/mcp%2F", "https://gitea.example.com/mcp", "http://gitea.example.com/mcp",
		"//gitea.example.com/mcp", "/", "", "*", "mcp", "/mcp/", "/mcp?", "/mcp?a=%20", "/mcp#x", "/mcp?x#y", "/m%63p",
		"/mcp%3F", "/mcp%23", "/%2e%2e/mcp", "/../mcp", "/./mcp", "/a/../mcp", "/mcp/.", "/mcp//", "///mcp", "/mcp;x",
		"/mcp%25", "/mcp%", "/mcp%2", "/mcp%zz", "/mcp+", "/mcp%2B", "/mcp%20", "/m cp", "/mcp\x7f", "/mcp\x01", "/é",
		"/%C3%A9", "/mcp%FF", "/\\mcp", "/mcp\\", "/.well-known/oauth-protected-resource/mcp",
		"/.well-known/oauth-protected-resource/%6Dcp", "/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp/",
		"/.well-known/oauth-protected-resource/mcp?x", "/.well-known/oauth-protected-resource//mcp", "/MCP", "/mcp@x", "/~mcp",
		"/mcp!$&'()*+,;=:@", "/mcp[]", "/mcp{}", "/mcp|", "/mcp^", "/mcp`", "/mcp\"", "/mcp<>", "HTTP://x/mcp", "x:/mcp",
		"/mcp?%zz", "/mcp?\x7f", "/%00", "/a%2fb", "/a%2Fb", "/%7e", "/~", "/a b?c", "/?", "/??", "/#",
	}
	return base
}

func azReadTarget(target string) (*http.Request, error) {
	raw := "GET " + target + " HTTP/1.1\r\nHost: gitea.example.com\r\n\r\n"
	return http.ReadRequest(bufio.NewReader(strings.NewReader(raw)))
}

var azHosts = []string{
	"gitea.example.com", "GITEA.example.com", "gitea.example.com.", "gitea.example.com..", "gitea.example.com:443",
	"gitea.example.com.:443", "GITEA.EXAMPLE.COM.:8443", "gitea.example.com:", "gitea.example.com:0", "gitea.example.com:65535",
	"gitea.example.com:99999", "gitea.example.com:123456", "gitea.example.com:x", "gitea.example.com:+1", "gitea.example.com:-1",
	"gitea.example.com:1:2", "[::1]", "[::1]:443", "::1", "127.0.0.1", "127.0.0.1:80", "", ".", ":", ":443", "..", "a", "A",
	"gitea.example.com/", "gitea.example.com\x00", "gitea example.com", "gitea.example.com\t", "ǅ.example.com",
	"g\u0130tea.example.com", "\u212aelvin.example.com", "gıtea.example.com", "xn--gtea-xoa.example.com", "gitea.ex_ample.com",
	"-gitea.example.com", "gitea-.example.com", "gitea..example.com", strings.Repeat("a", 63) + ".com", strings.Repeat("a", 64) + ".com",
	strings.Repeat("a.", 126) + "a", strings.Repeat("a.", 127) + "a", "hub.example.com", "HUB.example.com:443", "mcp.example.com",
	"people.example.com.", "evil.example", "gitea.example.com@evil", "user@gitea.example.com", "ＧＩＴＥＡ.example.com", "é.example.com",
	"gitea.example.com:443 ", " gitea.example.com",
}

// ---- tokens ----

type azKeys struct {
	rsa  joseRSA
	rsa2 joseRSA
	ec   joseEC
	rng  *rand.Rand
	t    *testing.T
}

func (k *azKeys) jwks() string {
	set := map[string]any{"keys": []any{
		joseRSAJWK("rsa1", k.rsa, map[string]any{"alg": "RS256", "use": "sig"}),
		joseECJWK("ec1", k.ec, map[string]any{"alg": "ES256", "use": "sig"}),
		joseRSAJWK("rsa-noalg", k.rsa, map[string]any{"use": "sig"}),
		map[string]any{"kty": "oct", "kid": "oct", "alg": "HS256", "use": "sig", "k": joseU([]byte("0123456789abcdef0123456789abcdef"))},
	}}
	return joseJSON(k.t, set)
}

// sign: a compact JWS of the payload with the kid's header and the alg.
func (k *azKeys) sign(alg, kid string, payload []byte) string {
	h := map[string]any{"alg": alg, "typ": "JWT"}
	if kid != "" {
		h["kid"] = kid
	}
	input := joseU([]byte(joseJSON(k.t, h))) + "." + joseU(payload)
	var sig []byte
	switch alg {
	case "RS256":
		key := k.rsa
		if kid == "rotated" {
			key = k.rsa2
		}
		sig = key.rs256([]byte(input))
	case "ES256":
		sig = joseRS(k.ec.es256(k.t, k.rng, []byte(input)))
	case "HS256":
		secret := k.rsa.n.Bytes()
		if kid == "oct" {
			secret = []byte("0123456789abcdef0123456789abcdef")
		}
		m := hmac.New(sha256.New, secret)
		m.Write([]byte(input))
		sig = m.Sum(nil)
	case "none":
		return input + "."
	}
	return input + "." + joseU(sig)
}

func (k *azKeys) claims(c map[string]any) []byte {
	b, err := json.Marshal(c)
	if err != nil {
		k.t.Fatal(err)
	}
	return b
}

// ---- snapshots ----

type azSnapshot struct {
	Gate *string `json:"gate"`
	Off  bool    `json:"off,omitempty"`
	Err  bool    `json:"err,omitempty"`
}

func azEncode(t *testing.T, f *config.File) string {
	b, err := f.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := config.DecodeFile(b); err != nil {
		t.Fatalf("oracle: a snapshot that doesn't validate: %v", err)
	}
	return string(b)
}

func azSnapshots(t *testing.T) (map[string]azSnapshot, map[string]*config.Snapshot) {
	b, err := os.ReadFile(filepath.Join("..", "config", "testdata", "mcp-gate.json"))
	if err != nil {
		t.Fatal(err)
	}
	load := func(text string) *config.File {
		f, err := config.DecodeFile([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	base := string(b)
	out := map[string]azSnapshot{}
	sns := map[string]*config.Snapshot{}
	put := func(name, text string, off bool) {
		s := text
		out[name] = azSnapshot{Gate: &s, Off: off}
		f := load(text)
		sns[name] = &config.Snapshot{File: f, Off: off}
	}
	put("base", base, false)
	giteaRule := func(f *config.File, r signin.Rule) {
		for i := range f.Resources {
			if f.Resources[i].URL == giteaURL {
				f.Resources[i].Rule = r
			}
		}
	}
	f := load(base)
	f.Methods = []string{"password", "totp"}
	giteaRule(f, signin.Rule{Op: signin.OpAll, Items: []signin.Rule{{Leaf: signin.Password}, {Leaf: signin.TOTP}}})
	for i := range f.Resources {
		// Every rule must name switched-on methods only.
		if f.Resources[i].URL != giteaURL {
			f.Resources[i].Rule = signin.Rule{Op: signin.OpAny, Items: []signin.Rule{{Leaf: signin.Password}}}
		}
	}
	put("password_totp", azEncode(t, f), false)
	f = load(base)
	f.AllowedOrigins = []string{"https://claude.ai"}
	put("origins", azEncode(t, f), false)
	f = load(base)
	f.Enabled = false
	put("disabled", azEncode(t, f), true)
	// The file says enabled: false but the snapshot isn't marked Off.
	put("disabled_not_off", azEncode(t, f), false)
	put("bok", strings.ReplaceAll(base, `"bob"`, `"bok"`), false)
	f = load(base)
	giteaRule(f, signin.Rule{Op: signin.OpAny, Items: []signin.Rule{{Leaf: signin.YubiKeyCert}, {Leaf: signin.SecurityKey}}})
	put("cert_rule", azEncode(t, f), false)
	out["missing"] = azSnapshot{Off: true}
	sns["missing"] = &config.Snapshot{Off: true}
	out["corrupt"] = azSnapshot{Err: true}
	sns["corrupt"] = &config.Snapshot{Err: fmt.Errorf("bad")}
	return out, sns
}

// ---- check cases ----

type azHeader [2]string

type azCase struct {
	Group    string     `json:"group"`
	Name     string     `json:"name"`
	Snapshot string     `json:"snapshot"`
	Host     string     `json:"host"`
	Target   string     `json:"target"`
	Headers  []azHeader `json:"headers"`
	Now      string     `json:"now"`
	Decision azDecision `json:"decision"`
}

type azDecision struct {
	Status   int      `json:"status"`
	Reason   string   `json:"reason"`
	Message  string   `json:"message"`
	WWW      string   `json:"www"`
	User     string   `json:"user"`
	Client   string   `json:"client"`
	Resource *string  `json:"resource"`
	Methods  []string `json:"methods"`
}

type azGen struct {
	t     *testing.T
	v     *Verifier
	sns   map[string]*config.Snapshot
	cases []azCase
}

func (g *azGen) run(group, name, snap, host, target string, headers []azHeader, at time.Time) {
	g.t.Helper()
	var b strings.Builder
	b.WriteString("POST " + target + " HTTP/1.1\r\nHost: " + host + "\r\n")
	for _, h := range headers {
		b.WriteString(h[0] + ": " + h[1] + "\r\n")
	}
	b.WriteString("\r\n")
	r, err := http.ReadRequest(bufio.NewReader(strings.NewReader(b.String())))
	if err != nil {
		g.t.Fatalf("oracle: %s/%s: request: %v", group, name, err)
	}
	// What the handler sees: the request target, the Host, the headers.
	var hs []azHeader
	keys := make([]string, 0, len(r.Header))
	for k := range r.Header {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, v := range r.Header[k] {
			hs = append(hs, azHeader{k, v})
		}
	}
	sn := g.sns[snap]
	d := g.v.Check(context.Background(), sn, FromHTTP(r, at))
	out := azDecision{Status: d.Status, Reason: d.Reason, Message: d.Message, WWW: d.WWWAuthenticate, User: d.User, Client: d.Client, Methods: []string{}}
	if d.Resource != nil {
		u := d.Resource.URL
		out.Resource = &u
	}
	for m, ok := range d.Methods {
		if ok {
			out.Methods = append(out.Methods, m)
		}
	}
	sort.Strings(out.Methods)
	if strings.Contains(fmt.Sprintf("%+v", d), "eyJ") {
		g.t.Fatalf("oracle: %s/%s: the decision carries the token", group, name)
	}
	g.cases = append(g.cases, azCase{Group: group, Name: name, Snapshot: snap, Host: r.Host, Target: r.RequestURI,
		Headers: hs, Now: at.Format(time.RFC3339Nano), Decision: out})
}

func bearerH(tok string) []azHeader { return []azHeader{{"Authorization", "Bearer " + tok}} }

func (g *azGen) gitea(group, name, snap string, headers []azHeader, at time.Time) {
	g.run(group, name, snap, "gitea.example.com", "/mcp", headers, at)
}

// The cases of authz_test.go, as Go's tests run them (fixture keys).
func (g *azGen) ported(k *azKeys) {
	base := baseClaims(now)
	rs := func(c map[string]any) string { return k.sign("RS256", "rsa1", k.claims(c)) }
	tok := func(c map[string]any) []azHeader { return bearerH(rs(c)) }
	hs := k.sign("HS256", "rsa1", k.claims(base))
	none := k.sign("none", "rsa1", k.claims(base))
	unknownKid := k.sign("RS256", "rotated", k.claims(base))
	later := time.Date(2027, 4, 1, 0, 0, 0, 0, time.UTC)
	G := "TestTokenMatrix"
	g.gitea(G, "valid RS256", "base", tok(base), now)
	g.gitea(G, "valid ES256", "base", bearerH(k.sign("ES256", "ec1", k.claims(base))), now)
	g.gitea(G, "scheme case-insensitive", "base", []azHeader{{"Authorization", "bearer " + rs(base)}}, now)
	g.gitea(G, "no header", "base", nil, now)
	g.gitea(G, "Basic scheme", "base", []azHeader{{"Authorization", "Basic YTpi"}}, now)
	g.gitea(G, "garbage token", "base", bearerH("not-a-jwt"), now)
	for _, c := range []struct {
		name string
		kv   []any
	}{
		{"wrong aud", []any{"aud", []string{"https://grafana.example.com/mcp"}}},
		{"aud string", []any{"aud", giteaURL}},
		{"aud + other resource", []any{"aud", []string{giteaURL, "https://grafana.example.com/mcp"}}},
		{"aud + deleted resource", []any{"aud", []string{giteaURL, "https://old.example.com/mcp"}}},
		{"aud + any http URL", []any{"aud", []string{giteaURL, "HTTP://x.example"}}},
		{"aud + account", []any{"aud", []string{"account", giteaURL}}},
		{"no aud", []any{"aud", nil}},
		{"azp forward-auth", []any{"azp", "portcullis-forward-auth"}},
		{"azp app client", []any{"azp", "gitea"}},
		{"azp ai_client on a companion", []any{"azp", "ai-chat-mcp"}},
		{"no azp", []any{"azp", nil}},
		{"wrong iss", []any{"iss", "https://auth.evil.example/realms/portcullis"}},
		{"expired", []any{"exp", now.Add(-61 * time.Second).Unix()}},
		{"expired within leeway", []any{"exp", now.Add(-59 * time.Second).Unix()}},
		{"no exp", []any{"exp", nil}},
		{"nbf +120 s", []any{"nbf", now.Add(120 * time.Second).Unix()}},
		{"nbf +59 s", []any{"nbf", now.Add(59 * time.Second).Unix()}},
		{"iat +120 s", []any{"iat", now.Add(120 * time.Second).Unix()}},
		{"typ Refresh", []any{"typ", "Refresh"}},
		{"typ ID", []any{"typ", "ID"}},
		{"missing scope", []any{"scope", "openid mcp:grafana.grafana"}},
		{"scope prefix only", []any{"scope", "mcp:gitea.gitea2"}},
		{"amr spk", []any{"amr", []string{"spk"}}},
		{"amr dpk + pwd", []any{"amr", []string{"pwd", "dpk"}}},
		{"amr pwd (off)", []any{"amr", []string{"pwd"}}},
		{"amr unknown", []any{"amr", []string{"gold", "HWK", "webauthn"}}},
		{"amr inv", []any{"amr", []string{"inv"}}},
		{"no amr", []any{"amr", nil}},
		{"empty amr", []any{"amr", []string{}}},
		{"amr a string", []any{"amr", "hwk"}},
		{"amr with a number", []any{"amr", []any{"hwk", 5}}},
		{"acr hwk without amr", []any{"amr", nil, "acr", "hwk"}},
		{"amr mtls (never counts)", []any{"amr", []string{"mtls"}}},
		{"amr file (never counts)", []any{"amr", []string{"file"}}},
		{"not in population", []any{"preferred_username", "carol"}},
		{"no username", []any{"preferred_username", nil}},
		{"expiring in the future", []any{"preferred_username", "bob"}},
	} {
		g.gitea(G, c.name, "base", tok(with(base, c.kv...)), now)
	}
	g.gitea(G, "alg none", "base", bearerH(none), now)
	g.gitea(G, "HS256 with the modulus", "base", bearerH(hs), now)
	g.gitea(G, "unknown kid", "base", bearerH(unknownKid), now)
	g.gitea(G, "amr otp alone on password and code", "password_totp", tok(with(base, "amr", []string{"otp"})), now)
	g.gitea(G, "amr pwd + otp on password and code", "password_totp", tok(with(base, "amr", []string{"pwd", "otp"})), now)
	g.gitea(G, "expiring in the past", "base", tok(with(baseClaims(later), "preferred_username", "bob")), later)
	g.gitea(G, "Origin evil", "base", append(tok(base), azHeader{"Origin", "https://evil.example"}), now)
	g.gitea(G, "Origin listed", "origins", append(tok(base), azHeader{"Origin", "https://claude.ai"}), now)
	g.gitea(G, "Origin null", "base", append(tok(base), azHeader{"Origin", "null"}), now)
	g.gitea(G, "enabled false", "disabled", tok(base), now)
	g.gitea("generated_snapshots", "enabled false, not off", "disabled_not_off", tok(base), now)
	g.gitea(G, "missing file", "missing", tok(base), now)
	g.gitea(G, "corrupt file", "corrupt", tok(base), now)
	g.run(G, "unknown resource", "base", "gitea.example.com", "/other", tok(base), now)
	g.run(G, "host normalised", "base", "GITEA.example.com.:443", "/mcp", tok(base), now)
	g.run(G, "query token (no header)", "base", "gitea.example.com", "/mcp?access_token="+rs(base), nil, now)

	G = "TestAIClientNotOnAdminResource"
	admin := with(baseClaims(now), "aud", []string{"https://hub.example.com/mcp"}, "scope", "openid mcp:portcullis.admin", "preferred_username", "root")
	for _, azp := range []string{"ai-chat-mcp", "portcullis-ai-claude"} {
		g.run(G, azp, "base", "hub.example.com", "/mcp", tok(with(admin, "azp", azp)), now)
	}

	G = "TestJWKSOnlyPublicSigningKeys"
	g.gitea(G, "HS256 with an oct key", "base", bearerH(k.sign("HS256", "oct", k.claims(base))), now)

	G = "TestFromHTTPHostOnly"
	g.run(G, "forwarded headers ignored", "base", "gitea.example.com", "/mcp?access_token=x",
		[]azHeader{{"X-Forwarded-Host", "hub.example.com"}, {"X-Forwarded-Uri", "/other"}, {"Origin", "https://claude.ai"}}, now)
	g.run(G, "two Authorization headers", "base", "gitea.example.com", "/mcp",
		[]azHeader{{"Authorization", "Bearer " + rs(base)}, {"Authorization", "Bearer " + rs(base)}}, now)
	g.run(G, "two Origin headers", "origins", "gitea.example.com", "/mcp",
		append(tok(base), azHeader{"Origin", "https://claude.ai"}, azHeader{"Origin", "https://claude.ai"}), now)
	g.run(G, "empty Origin", "origins", "gitea.example.com", "/mcp", append(tok(base), azHeader{"Origin", ""}), now)

	G = "TestQueryTokenAndKidConfusion"
	good := rs(base)
	g.run(G, "query token", "base", "gitea.example.com", "/mcp?access_token="+good, nil, now)
	g.run(G, "header token", "base", "gitea.example.com", "/mcp?access_token="+good, bearerH(good), now)
	g.gitea(G, "RSA kid with ES256", "base", bearerH(k.sign("ES256", "rsa1", k.claims(base))), now)
	g.gitea(G, "EC kid with RS256", "base", bearerH(k.sign("RS256", "ec1", k.claims(base))), now)
	g.gitea(G, "alg-less RSA kid, ES256", "base", bearerH(k.sign("ES256", "rsa-noalg", k.claims(base))), now)
	g.gitea(G, "alg-less RSA kid, RS256", "base", bearerH(k.sign("RS256", "rsa-noalg", k.claims(base))), now)

	G = "TestRequestTargetStrict"
	for _, target := range []string{"/mcp", "/mcp?x=1", "/%6Dcp", "/mc%70", "/mcp%2F", "https://gitea.example.com/mcp",
		"http://gitea.example.com/mcp", "//gitea.example.com/mcp"} {
		g.run(G, target, "base", "gitea.example.com", target, nil, now)
	}

	G = "TestUsernameASCIIOnly"
	for _, user := range []string{"bok", "BOK", "bo\u212A", "BO\u212A", "b\u00f6k", "bok\u0000", "bo k", "", "a@b", "a+b", ".bok", "-bok", strings.Repeat("a", 65)} {
		g.gitea(G, fmt.Sprintf("%q", user), "bok", tok(with(base, "preferred_username", user)), now)
	}

	G = "TestTokenNeverCountsCertificates"
	for _, amr := range [][]string{{"mtls"}, {"mtls", "file", "inv"}, {"spk", "mtls"}, {"mtls", "hwk"}} {
		g.gitea(G, strings.Join(amr, ","), "cert_rule", tok(with(base, "amr", amr)), now)
	}

	G = "TestPopulationBeforeSignInRule"
	for _, c := range []struct {
		name, host, scope, user string
		amr                     []string
		at                      time.Time
	}{
		{"companion non-member, rule unmet", "gitea.example.com", "mcp:gitea.gitea", "carol", []string{"pwd"}, now},
		{"companion past expiring, rule unmet", "gitea.example.com", "mcp:gitea.gitea", "bob", []string{"mtls"}, later},
		{"companion member, rule unmet", "gitea.example.com", "mcp:gitea.gitea", "alice", []string{"pwd"}, now},
		{"people, synced passkey", "people.example.com", "mcp:portcullis.people", "alice", []string{"spk"}, now},
		{"people, certificate only", "people.example.com", "mcp:portcullis.people", "alice", []string{"mtls"}, now},
		{"people, touch", "people.example.com", "mcp:portcullis.people", "alice", []string{"hwk"}, now},
		{"admin, device-bound passkey", "hub.example.com", "mcp:portcullis.admin", "root", []string{"dpk"}, now},
		{"admin, certificate only", "hub.example.com", "mcp:portcullis.admin", "root", []string{"mtls"}, now},
		{"admin non-member, rule unmet", "hub.example.com", "mcp:portcullis.admin", "alice", []string{"dpk"}, now},
		{"admin, touch", "hub.example.com", "mcp:portcullis.admin", "root", []string{"hwk"}, now},
	} {
		url := "https://" + c.host + "/mcp"
		cl := with(baseClaims(c.at), "aud", []string{url}, "scope", "openid "+c.scope, "preferred_username", c.user, "amr", c.amr)
		g.run(G, c.name, "base", c.host, "/mcp", tok(cl), c.at)
	}

	G = "TestImpersonatedTokenRefused"
	imp := map[string]any{"id": "0f3c" + strings.Repeat("a", 28), "until": now.Add(10 * time.Minute).Unix()}
	null := json.RawMessage("null")
	for _, c := range []struct {
		name string
		kv   []any
	}{
		{"act and pc_imp", []any{"act", map[string]any{"sub": "root"}, "pc_imp", imp}},
		{"act only", []any{"act", map[string]any{"sub": "root"}}},
		{"pc_imp only", []any{"pc_imp", imp}},
		{"act null", []any{"act", null}},
		{"pc_imp null", []any{"pc_imp", null}},
		{"act a string", []any{"act", "root"}},
		{"act empty object", []any{"act", map[string]any{}}},
		{"non-member with act", []any{"act", map[string]any{"sub": "root"}, "preferred_username", "carol"}},
		{"act without the scope", []any{"act", map[string]any{"sub": "root"}, "scope", "openid"}},
		{"no act or pc_imp", nil},
		{"non-member without act", []any{"preferred_username", "carol"}},
	} {
		g.gitea(G, c.name, "base", tok(with(base, c.kv...)), now)
	}
}

// generated: claim, header and request mutations around the base token.
func (g *azGen) generated(k *azKeys, rng *rand.Rand) {
	base := baseClaims(now)
	rs := func(c map[string]any) string { return k.sign("RS256", "rsa1", k.claims(c)) }
	n := now.Unix()
	values := map[string][]any{
		"iss": {issuer + "/", "HTTPS://auth.example.com/realms/portcullis", "", 5, nil, []string{issuer}},
		"aud": {[]string{}, []string{"account"}, []string{giteaURL, giteaURL}, []string{"https://GITEA.example.com/mcp"},
			[]string{giteaURL + "/"}, []string{giteaURL, "ftp://x"}, []string{giteaURL, "https:"}, []string{giteaURL, "HTTPS://Y"},
			[]any{giteaURL, 5}, 5, "", "account", []string{"https://hub.example.com/mcp"}, []string{giteaURL, "urn:x"}},
		"azp": {"", "PORTCULLIS-AI-CLAUDE", "portcullis-ai-claude ", 5, []string{"portcullis-ai-claude"}, "portcullis-ai-generic", "portcullis-ai-claude-code"},
		"typ": {"bearer", "BEARER", "Bearer ", "", 5, nil, "JWT"},
		"scope": {"mcp:gitea.gitea", " mcp:gitea.gitea ", "openid\tmcp:gitea.gitea", "openid\u00a0mcp:gitea.gitea", "openid\u0085mcp:gitea.gitea",
			"openid\u2028mcp:gitea.gitea", "MCP:gitea.gitea", "mcp:gitea.gitea\u200b", "", 5, nil, []string{"mcp:gitea.gitea"}, "openid,mcp:gitea.gitea",
			"openid\vmcp:gitea.gitea", "openid\fmcp:gitea.gitea", "openid\u3000mcp:gitea.gitea"},
		"exp": {n - 60, n - 61, n - 59, n, n + 1, float64(n) + 0.5, float64(n-60) + 0.9, float64(n-61) + 0.999, int64(1) << 62, int64(9223372036854775807),
			float64(1e19), float64(-1e19), -1, 0, "1893456000", nil, true, 1e300, int64(9223372036854775807) - 62135596800 + 1,
			int64(9223372036854775807) - 62135596800, int64(9223372036854775807) - 62135596800 - 1, int64(-9223372036854775807)},
		"nbf": {n + 60, n + 61, n + 59, float64(n+60) + 0.5, float64(n) + 60.999, int64(1) << 62, int64(9223372036854775807), float64(1e19), -1, 0,
			"x", nil, true, int64(9223372036854775807) - 62135596800 + 1, float64(-1e19)},
		"iat": {n + 60, n + 61, n + 59, int64(9223372036854775807), float64(1e19), "x", nil, int64(9223372036854775807) - 62135596800 + 1},
		"preferred_username": {"alice", "ALICE", "Alice ", " alice", "al ice", "alıce", "ALİCE", "\u212aarol", "ali\u017fe", "alice.",
			"a", "A", "0", strings.Repeat("a", 64), strings.Repeat("A", 64), 5, []string{"alice"}, "bob", "BOB", "root", "carol",
			"alice\n", "alice\x00", "аlice", "ａｌｉｃｅ"},
		"amr": {[]string{"hwk", "hwk"}, []string{"HWK"}, []string{"spk", "dpk", "hwk", "pwd", "otp", "mtls", "file"}, []string{""},
			[]any{nil}, []any{"hwk", nil}, map[string]any{"hwk": true}, 5, "", []string{"hwk "}, []string{"pwd", "otp"}},
		"act":    {false, 0, "", []any{}, map[string]any{"sub": ""}},
		"pc_imp": {false, 0, "", []any{}},
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	G := "generated_claims"
	for _, key := range keys {
		for i, v := range values[key] {
			name := fmt.Sprintf("%s#%d", key, i)
			c := with(base, key, v)
			if v == nil {
				c = with(base, key, nil)
			}
			g.gitea(G, name, "base", bearerH(rs(c)), now)
		}
	}
	// Raw payloads (not from a map): duplicate keys, nested shapes.
	for i, p := range []string{
		`{"iss":"` + issuer + `","aud":"` + giteaURL + `","azp":"portcullis-ai-claude","typ":"Bearer","scope":"mcp:gitea.gitea","amr":["hwk"],"preferred_username":"alice","exp":` + fmt.Sprint(n+300) + `,"typ":"Refresh"}`,
		`{"iss":"` + issuer + `","aud":"` + giteaURL + `","azp":"portcullis-ai-claude","typ":"Bearer","scope":"mcp:gitea.gitea","amr":["hwk"],"preferred_username":"alice","exp":` + fmt.Sprint(n+300) + `,"TYP":"Refresh"}`,
		`{"iss":"` + issuer + `","aud":"` + giteaURL + `","azp":"portcullis-ai-claude","typ":"Bearer","scope":"mcp:gitea.gitea","amr":["hwk"],"preferred_username":"alice","exp":` + fmt.Sprint(n+300) + `,"Preferred_Username":"carol"}`,
		`{"iss":"` + issuer + `","aud":"` + giteaURL + `","azp":"portcullis-ai-claude","typ":"Bearer","scope":"mcp:gitea.gitea","amr":["hwk"],"preferred_username":"alice","exp":` + fmt.Sprint(n+300) + `,"ACT":{}}`,
		`{"iss":"` + issuer + `","aud":"` + giteaURL + `","azp":"portcullis-ai-claude","typ":"Bearer","scope":"mcp:gitea.gitea","amr":["hwk"],"preferred_username":"alice","exp":` + fmt.Sprint(n+300) + `,"Pc_Imp":{}}`,
		`{"iss":"` + issuer + `","aud":"` + giteaURL + `","azp":"portcullis-ai-claude","typ":"Bearer","scope":"mcp:gitea.gitea","amr":["hwk"],"preferred_username":"alice","exp":` + fmt.Sprint(n+300) + `,"exp":` + fmt.Sprint(n-300) + `}`,
		`{"iss":"` + issuer + `","aud":"` + giteaURL + `","azp":"portcullis-ai-claude","typ":"Bearer","scope":"mcp:gitea.gitea","amr":["hwk"],"preferred_username":"alice","exp":` + fmt.Sprint(n+300) + `,"Exp":` + fmt.Sprint(n-300) + `}`,
		`{"iss":"` + issuer + `","aud":"` + giteaURL + `","azp":"portcullis-ai-claude","typ":"Bearer","scope":"mcp:gitea.gitea","amr":["hwk"],"preferred_username":"alice","exp":` + fmt.Sprint(n+300) + `,"AUD":"https://hub.example.com/mcp"}`,
		`{"iss":"` + issuer + `","aud":"` + giteaURL + `","azp":"portcullis-ai-claude","typ":"Bearer","scope":"mcp:gitea.gitea","amr":["hwk"],"preferred_username":"alice","exp":` + fmt.Sprint(n+300) + `}x`,
		`[]`, `null`, `{}`, `{"iss":"` + issuer + `"}`,
	} {
		g.gitea("generated_payloads", fmt.Sprintf("payload#%d", i), "base", bearerH(k.sign("RS256", "rsa1", []byte(p))), now)
	}
	// Authorization header shapes.
	good := rs(base)
	G = "generated_headers"
	for i, h := range []string{
		"Bearer " + good, "BEARER " + good, "bEaReR " + good, "Bearer  " + good, "Bearer\t" + good, "Bearer " + good + " ",
		" Bearer " + good, "Bearer", "Bearer ", "Bearer " + good + "x", "Bearer " + good + ".", "Bearer " + strings.Replace(good, ".", "..", 1),
		"Bearer " + good + "=", "Bearer " + good + "+", "Bearer " + "a.b.c", "Bearer " + "a.b", "Bearer .b.c", "Bearer a..c",
		"Bearer " + good + "\u00e9", "Token " + good, "Bearerx " + good, "Bearer " + strings.Repeat("a", 16385), "Bearer " + strings.Repeat("a", 5000) + "." + strings.Repeat("b", 5000) + "." + strings.Repeat("c", 6382),
		"Bearer " + strings.Repeat("a", 5000) + "." + strings.Repeat("b", 5000) + "." + strings.Repeat("c", 6383),
	} {
		g.gitea(G, fmt.Sprintf("auth#%d", i), "base", []azHeader{{"Authorization", h}}, now)
	}
	// Request shapes: hosts, targets, origins, nows.
	G = "generated_requests"
	for i, host := range []string{"gitea.example.com:8443", "GITEA.EXAMPLE.COM", "gitea.example.com..", "gitea.example.com:", "grafana.example.com",
		"mcp.example.com", "people.example.com", "hub.example.com", "other.example.com", "gitea.example.com:99999"} {
		g.run(G, fmt.Sprintf("host#%d", i), "base", host, "/mcp", bearerH(good), now)
	}
	for i, target := range []string{"/mcp/", "/MCP", "/mcp?", "/mcp?a=b&c", "/mcp#x", "/mcp;x", "/", "/.well-known/oauth-protected-resource/mcp"} {
		g.run(G, fmt.Sprintf("target#%d", i), "base", "gitea.example.com", target, bearerH(good), now)
	}
	for i, o := range []string{"https://claude.ai", "https://claude.ai/", "HTTPS://claude.ai", "null", "https://claude.ai.", " https://claude.ai"} {
		g.gitea(G, fmt.Sprintf("origin#%d", i), "origins", append(bearerH(good), azHeader{"Origin", o}), now)
	}
	for i, at := range []time.Time{now.Add(4*time.Minute + 59*time.Second), now.Add(6 * time.Minute), now.Add(6*time.Minute + time.Nanosecond),
		now.Add(5*time.Minute + 59*time.Second + 999999999*time.Nanosecond), now.Add(-time.Minute - time.Second), now.Add(-time.Minute - time.Second - time.Nanosecond),
		now.Add(-time.Minute - 999*time.Millisecond), time.Date(2027, 3, 31, 23, 59, 59, 999999999, time.UTC), time.Date(2027, 4, 1, 0, 0, 0, 0, time.UTC)} {
		c := base
		if at.Year() == 2027 {
			c = with(baseClaims(at), "preferred_username", "bob")
		}
		g.gitea(G, fmt.Sprintf("now#%d", i), "base", bearerH(rs(c)), at)
	}
	for _, snap := range []string{"password_totp", "origins", "disabled", "disabled_not_off", "bok", "cert_rule", "missing", "corrupt"} {
		for i, amr := range [][]string{{"hwk"}, {"pwd"}, {"pwd", "otp"}, {"spk"}, {"mtls", "hwk"}} {
			g.gitea("generated_snapshots", fmt.Sprintf("%s#%d", snap, i), snap, bearerH(rs(with(base, "amr", amr))), now)
		}
	}
	// Seeded: two claims changed at once.
	for i := 0; i < 400; i++ {
		c := base
		for j := 0; j < 2; j++ {
			key := keys[rng.IntN(len(keys))]
			c = with(c, key, values[key][rng.IntN(len(values[key]))])
		}
		g.gitea("generated_seeded", fmt.Sprintf("seeded#%d", i), "base", bearerH(rs(c)), now)
	}
}

// azRT answers every JWKS fetch with the set.
type azRT struct{ body string }

func (rt azRT) RoundTrip(req *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Status: "200 OK", Header: http.Header{},
		Body: io.NopCloser(strings.NewReader(rt.body)), ContentLength: int64(len(rt.body)), Request: req}, nil
}

// ---- protocol ----

type azProto struct {
	Headers []azHeader `json:"headers"`
	Body    joseSegs2  `json:"body"`
	Version *string    `json:"version,omitempty"`
	Status  int        `json:"status,omitempty"`
	Code    int        `json:"code,omitempty"`
	Msg     string     `json:"msg,omitempty"`
	Answer  string     `json:"answer,omitempty"`
	Decoy   bool       `json:"decoy,omitempty"`
	R10     string     `json:"r10,omitempty"`
}

type joseSegs2 = []joseSeg

// azDecoy: R5's rule, written independently of Rust's: a top-level
// params key that encoding/json folds onto a checked field but that isn't
// spelled exactly so.
func azDecoy(method string, params json.RawMessage, version string, h http.Header) bool {
	checked := []string{"_meta"}
	if method == "initialize" {
		checked = append(checked, "protocolVersion")
	}
	if version == "2026-07-28" {
		if _, named, _ := mcpsdk.Name(method, params); named {
			if method == "resources/read" {
				checked = append(checked, "uri")
			} else {
				checked = append(checked, "name")
			}
		}
	}
	dec := json.NewDecoder(strings.NewReader(string(params)))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return false
	}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return false
		}
		k, _ := t.(string)
		for _, f := range checked {
			if k != f && strings.EqualFold(k, f) {
				return true
			}
		}
		var skip json.RawMessage
		if dec.Decode(&skip) != nil {
			return false
		}
	}
	return false
}

// ---- R10 (PORTING "Reviewed exceptions"), written independently of
// Rust's: the levels come from the go-sdk types by reflection. ----

// r10Level: an object the gate decodes with encoding/json's field
// matching: its fields by exact JSON name, in struct order.
type r10Level struct {
	names    []string
	children map[string]r10Child
}

// r10Child: what a field's value is to R10: another level (an object, or
// an array of them), the `_meta` map (its protocolVersion key), or
// nothing (a scalar, a map, any, json.RawMessage, a type with its own
// UnmarshalJSON).
type r10Child struct {
	level *r10Level
	array bool
	meta  bool
}

var r10Unmarshaler = reflect.TypeFor[json.Unmarshaler]()

func r10Build(t reflect.Type) *r10Level {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct || reflect.PointerTo(t).Implements(r10Unmarshaler) {
		return nil
	}
	l := &r10Level{children: map[string]r10Child{}}
	var walk func(t reflect.Type)
	walk = func(t reflect.Type) {
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			if f.Anonymous && name == "" && f.Type.Kind() == reflect.Struct {
				walk(f.Type)
				continue
			}
			if name == "-" || !f.IsExported() {
				continue
			}
			if name == "" {
				name = f.Name
			}
			l.names = append(l.names, name)
			ft := f.Type
			for ft.Kind() == reflect.Pointer {
				ft = ft.Elem()
			}
			switch {
			case name == "_meta" && ft.Kind() == reflect.Map:
				l.children[name] = r10Child{meta: true}
			case ft.Kind() == reflect.Struct:
				if sub := r10Build(ft); sub != nil {
					l.children[name] = r10Child{level: sub}
				}
			case ft.Kind() == reflect.Slice || ft.Kind() == reflect.Array:
				if sub := r10Build(ft.Elem()); sub != nil {
					l.children[name] = r10Child{level: sub, array: true}
				}
			}
		}
	}
	walk(t)
	return l
}

var (
	r10ProtoMeta = r10Build(reflect.TypeFor[struct {
		Meta map[string]json.RawMessage `json:"_meta"`
	}]())
	r10Initialize   = r10Build(reflect.TypeFor[mcp.InitializeParams]())
	r10CallTool     = r10Build(reflect.TypeFor[mcp.CallToolParams]())
	r10GetPrompt    = r10Build(reflect.TypeFor[mcp.GetPromptParams]())
	r10ReadResource = r10Build(reflect.TypeFor[mcp.ReadResourceParams]())
	r10CallToolRaw  = r10Build(reflect.TypeFor[mcp.CallToolParamsRaw]())
)

// r10Paths: every level as sorted paths (`root.field=kind`), compared by
// tests/protocol.rs with Rust's own tables.
func r10Paths() []string {
	var out []string
	var walk func(prefix string, l *r10Level)
	walk = func(prefix string, l *r10Level) {
		for _, n := range l.names {
			c := l.children[n]
			p := prefix + "." + n
			switch {
			case c.meta:
				out = append(out, p+"=meta")
			case c.level != nil && c.array:
				out = append(out, p+"=array")
				walk(p+"[]", c.level)
			case c.level != nil:
				out = append(out, p+"=object")
				walk(p, c.level)
			default:
				out = append(out, p+"=leaf")
			}
		}
		if len(l.names) == 0 {
			out = append(out, prefix+"=empty")
		}
	}
	for _, r := range []struct {
		name string
		l    *r10Level
	}{{"protocol_meta", r10ProtoMeta}, {"initialize", r10Initialize}, {"call_tool", r10CallTool},
		{"get_prompt", r10GetPrompt}, {"read_resource", r10ReadResource}, {"call_tool_raw", r10CallToolRaw}} {
		walk(r.name, r.l)
	}
	sort.Strings(out)
	return out
}

// r10Object walks one object of level l: a key repeated exactly
// (duplicate), a key that bytes.EqualFold (= encoding/json's foldName)
// matches to a field but isn't spelled so (fold); exact fields recurse.
func r10Object(raw []byte, l *r10Level, fold, dup *bool) {
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return
	}
	seen := map[string]bool{}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return
		}
		k, _ := t.(string)
		if seen[k] {
			*dup = true
		}
		seen[k] = true
		var v json.RawMessage
		if dec.Decode(&v) != nil {
			return
		}
		c, exact := l.children[k]
		if !exact && !slices.Contains(l.names, k) {
			for _, n := range l.names {
				if bytes.EqualFold([]byte(k), []byte(n)) {
					*fold = true
				}
			}
			continue
		}
		switch {
		case c.meta:
			r10Meta(v, fold, dup)
		case c.level != nil && c.array:
			var items []json.RawMessage
			if json.Unmarshal(v, &items) == nil {
				for _, it := range items {
					r10Object(it, c.level, fold, dup)
				}
			}
		case c.level != nil:
			r10Object(v, c.level, fold, dup)
		}
	}
}

// r10Meta: `_meta`'s one key the gate reads.
func r10Meta(raw []byte, fold, dup *bool) {
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return
	}
	seen := false
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return
		}
		k, _ := t.(string)
		if k == mcpsdk.MetaKeyProtocolVersion {
			if seen {
				*dup = true
			}
			seen = true
		} else if bytes.EqualFold([]byte(k), []byte(mcpsdk.MetaKeyProtocolVersion)) {
			*fold = true
		}
		var v json.RawMessage
		if dec.Decode(&v) != nil {
			return
		}
	}
}

// azR10: the levels the gate decoded for an accepted request (protocol.go's
// _meta struct always; initialize's params; Name's params on 2026-07-28;
// tools/call's CallToolParamsRaw) and what R10 finds in them: "fold" (any
// fold), else "duplicate", else "". A tools/call that parseCall refuses
// (main.go, right after CheckProtocol) gets nothing from R10: Go refuses it.
func azR10(method string, params json.RawMessage, version string) string {
	if method == "tools/call" {
		if _, _, err := mcpsdk.CallParams(params); err != nil {
			return ""
		}
	}
	levels := []*r10Level{r10ProtoMeta}
	if method == "initialize" {
		levels = append(levels, r10Initialize)
	}
	if version == "2026-07-28" {
		switch method {
		case "tools/call":
			levels = append(levels, r10CallTool)
		case "prompts/get":
			levels = append(levels, r10GetPrompt)
		case "resources/read":
			levels = append(levels, r10ReadResource)
		}
	}
	if method == "tools/call" {
		levels = append(levels, r10CallToolRaw)
	}
	var fold, dup bool
	for _, l := range levels {
		r10Object(params, l, &fold, &dup)
	}
	switch {
	case fold:
		return "fold"
	case dup:
		return "duplicate"
	}
	return ""
}

// r10Pins: the requests of every tests/vectors/accepted/protocol_r10_*.json
// pin (body = before + member + after), so the vector holds Go's own
// outcome for each.
func r10Pins(t *testing.T) [][2]any {
	files, err := filepath.Glob(filepath.Join("..", "..", "tests", "vectors", "accepted", "protocol_r10_*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("oracle: no R10 pins: %v", err)
	}
	sort.Strings(files)
	var out [][2]any
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var pin struct {
			Levels []struct {
				Headers []azHeader `json:"headers"`
				Before  string     `json:"before"`
				After   string     `json:"after"`
				Cases   []struct {
					Member string `json:"member"`
				} `json:"cases"`
			} `json:"levels"`
		}
		if err := json.Unmarshal(b, &pin); err != nil || len(pin.Levels) == 0 {
			t.Fatalf("oracle: %s: %v", f, err)
		}
		for _, l := range pin.Levels {
			for _, c := range l.Cases {
				out = append(out, [2]any{l.Headers, l.Before + c.Member + l.After})
			}
		}
	}
	return out
}

func azBodies(rng *rand.Rand) []string {
	req := func(method, params string) string {
		if params == "" {
			return `{"jsonrpc":"2.0","id":1,"method":"` + method + `"}`
		}
		return `{"jsonrpc":"2.0","id":1,"method":"` + method + `","params":` + params + `}`
	}
	initP := func(v, extra string) string {
		return `{"protocolVersion":"` + v + `","capabilities":{},"clientInfo":{"name":"c","version":"1"}` + extra + `}`
	}
	var out []string
	for _, v := range []string{"2025-06-18", "2025-11-25", "2026-07-28", "2024-11-05", "", "2026-07-28x"} {
		out = append(out, req("initialize", initP(v, "")),
			req("initialize", initP(v, `,"_meta":{"io.modelcontextprotocol/protocolVersion":"2025-11-25"}`)),
			req("initialize", initP(v, `,"_meta":{"io.modelcontextprotocol/protocolVersion":"`+v+`"}`)),
			req("initialize", initP(v, `,"PROTOCOLVERSION":"2025-06-18"`)),
			req("initialize", initP(v, `,"protocolversion":"bogus"`)),
			req("initialize", initP(v, `,"_META":{"io.modelcontextprotocol/protocolVersion":"bogus"}`)),
			req("initialize", initP(v, `,"_meta":{"io.modelcontextprotocol/protocolVersion":5}`)),
			req("initialize", initP(v, `,"_meta":{"IO.modelcontextprotocol/protocolVersion":"bogus"}`)),
			req("initialize", initP(v, `,"_meta":5`)),
			req("initialize", initP(v, `,"_meta":null`)),
		)
	}
	out = append(out,
		req("initialize", `{"protocolVerſion":"2025-06-18","protocolVersion":"2025-11-25"}`),
		req("initialize", `{"PROTOCOLVERSION":"2025-11-25"}`),
		req("initialize", `{"protocolVersion":"2025-11-25","protocolVersion":"2025-06-18"}`),
		req("initialize", `{"protocolVersion":5}`), req("initialize", `5`), req("initialize", `null`), req("initialize", ""),
		req("initialize", `{"protocolVersion":"2025-11-25","capabilities":5}`),
		// R10 inside initialize's nested levels (the pins hold the edges).
		req("initialize", `{"protocolVersion":"2025-11-25","capabilities":{"roots":{"liſtChanged":true}}}`),
		req("initialize", `{"protocolVersion":"2025-11-25","clientInfo":{"name":"c","NAME":"d","version":"1"}}`),
		req("initialize", `{"protocolVersion":"2025-11-25","clientInfo":{"icons":[{"src":"a"},{"SRC":"b"}]}}`),
		req("initialize", `{"protocolVersion":"2025-11-25","clientInfo":{"icons":[{"src":"a","src":"b"}]}}`),
		req("initialize", `{"protocolVersion":"2025-11-25","capabilities":{"sampling":{"tools":{},"tools":{}}}}`),
		req("initialize", `{"protocolVersion":"2025-11-25","capabilities":{"experimental":{"a":1,"a":2,"A":3}}}`),
		req("initialize", `{"protocolVersion":"2025-11-25","capabilities":{"elicitation":{"url":{"x":1,"x":2}}}}`),
		req("initialize", `{"protocolVersion":"2025-11-25","clientInfo":{"ｎａｍｅ":"d","na\u212ae":"e"}}`),
		req("initialize", `{"protocolVersion":"2025-11-25","clientInfo":{"icons":5}}`),
		req("initialize", `{"protocolVersion":"2025-11-25","capabilities":{"roots":[{"listChanged":true}]}}`),
		`{"jsonrpc":"2.0","method":"initialize","params":`+initP("2025-11-25", "")+`}`,
		`{"jsonrpc":"2.0","id":1,"result":{}}`, `{"jsonrpc":"2.0","id":1,"error":{"code":1,"message":"x"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`, `{`, `[`+req("tools/list", "")+`]`, `{"jsonrpc":"1.0","id":1,"method":"x"}`,
		`null`, `5`, `""`, ` `, `{"jsonrpc":"2.0","id":1}`, `{"jsonrpc":"2.0","id":1,"method":"tools/list"} x`,
	)
	names := []string{"a", "get_issue", "", "é", "a b", "A"}
	for _, m := range []string{"tools/call", "prompts/get", "resources/read", "tools/list", "ping"} {
		field := "name"
		if m == "resources/read" {
			field = "uri"
		}
		for _, n := range names {
			out = append(out, req(m, `{"`+field+`":"`+n+`","arguments":{}}`))
		}
		upper := strings.ToUpper(field)
		title := strings.ToUpper(field[:1]) + field[1:]
		for _, p := range []string{
			`{"` + field + `":"a","` + upper + `":"b"}`, `{"` + upper + `":"b","` + field + `":"a"}`, `{"` + title + `":"b"}`,
			`{"` + field + `":"a","` + field + `":"b"}`, `{"` + field + `":"a","argumentſ":{"x":1}}`,
			`{"` + field + `":"a","requeſtState":"s","requestState":"t"}`, `{"` + field + `":"a","_meta":{},"_meta":{}}`,
			`{"` + field + `":"a","_meta":{"io.modelcontextprotocol/protocolVerſion":"x"}}`,
			`{"` + field + `":5}`, `{"` + field + `":null}`, `{}`, `5`, `null`, `[]`, `{"` + field + `":"a","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`,
			`{"` + field + `":"a","_meta":{"io.modelcontextprotocol/protocolVersion":"2025-11-25"}}`,
			`{"` + field + `":"a","_META":{"io.modelcontextprotocol/protocolVersion":"2025-11-25"}}`,
			`{"` + field + `":"a","_Meta":{}}`, `{"` + field + `":"a","_meta":{},"_meta":{"io.modelcontextprotocol/protocolVersion":"2025-11-25"}}`,
			`{"` + field + `":"a","_meta":{"io.modelcontextprotocol/protocolVersion":"2025-11-25"},"_META":{}}`,
			`{"` + field + `":"a","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"},"_META":{"io.modelcontextprotocol/protocolVersion":"2025-11-25"}}`,
			`{"` + field + `":"a","inputResponses":{"k":5}}`, `{"` + field + `":"a","inputResponses":{"k":{"action":"accept"}}}`,
			`{"` + field + `":"a","n\u0061me":"b"}`, `{"` + field + `":"a","protocolVersion":"x","PROTOCOLVERSION":"y"}`,
		} {
			out = append(out, req(m, p))
		}
		out = append(out, req(m, ""))
	}
	// Seeded: key-case flips over the request params.
	n := len(out)
	for i := 0; i < 300; i++ {
		b := out[rng.IntN(n)]
		j := strings.Index(b, `"params":{"`)
		if j < 0 {
			continue
		}
		k := j + len(`"params":{"`) + rng.IntN(3)
		if k < len(b) {
			c := b[k]
			if c >= 'a' && c <= 'z' {
				c -= 32
			} else if c >= 'A' && c <= 'Z' {
				c += 32
			}
			out = append(out, b[:k]+string(c)+b[k+1:])
		}
	}
	return out
}

func (g *azGen) protocol(t *testing.T, rng *rand.Rand) []azProto {
	var out []azProto
	run := func(headers []azHeader, body string) {
		h := http.Header{}
		for _, kv := range headers {
			h.Add(kv[0], kv[1])
		}
		c := azProto{Headers: headers, Body: joseSegs([]byte(body))}
		if c.Headers == nil {
			c.Headers = []azHeader{}
		}
		v, err := CheckProtocol(h, []byte(body))
		if err != nil {
			c.Status, c.Code, c.Msg = err.Status, err.Code, err.Msg
			c.Answer = fmt.Sprintf(`{"jsonrpc":"2.0","id":null,"error":{"code":%d,"message":%q}}`, err.Code, err.Msg)
		} else {
			c.Version = &v
			if msg, derr := mcpsdk.Decode([]byte(body)); derr == nil && msg.IsRequest && len(msg.Params) > 0 {
				c.Decoy = azDecoy(msg.Method, msg.Params, v, h)
				c.R10 = azR10(msg.Method, msg.Params, v)
			}
		}
		out = append(out, c)
	}
	// protocol_test.go's cases.
	for _, v := range []string{"2025-06-18", "2025-11-25", "2026-07-28"} {
		run([]azHeader{{"MCP-Protocol-Version", v}, {"Mcp-Method", "tools/list"}}, toolsList)
	}
	for _, v := range []string{"2025-03-26", "2024-11-05", "", "2026-07-28x"} {
		run([]azHeader{{"MCP-Protocol-Version", v}}, toolsList)
	}
	// R10's pinned edges (Go's own outcome for each pinned request).
	for _, p := range r10Pins(t) {
		run(p[0].([]azHeader), p[1].(string))
	}
	run(nil, "")
	run([]azHeader{{"MCP-Protocol-Version", "2025-06-18"}}, "")
	run([]azHeader{{"MCP-Protocol-Version", "2025-06-18"}, {"MCP-Protocol-Version", "2025-06-18"}}, "")
	versions := [][]azHeader{nil, {{"MCP-Protocol-Version", "2025-06-18"}}, {{"MCP-Protocol-Version", "2025-11-25"}},
		{{"MCP-Protocol-Version", "2026-07-28"}}, {{"MCP-Protocol-Version", "2025-03-26"}},
		{{"MCP-Protocol-Version", "2026-07-28"}, {"MCP-Protocol-Version", "2026-07-28"}}, {{"mcp-protocol-version", "2026-07-28"}}}
	for _, body := range azBodies(rng) {
		msg, derr := mcpsdk.Decode([]byte(body))
		method, name := "tools/list", "a"
		if derr == nil && msg.IsRequest {
			method = msg.Method
			if n, named, _ := mcpsdk.Name(msg.Method, msg.Params); named {
				name = n
			}
		}
		for vi, vh := range versions {
			if vi != 0 && vi != 3 && vi != 6 {
				run(vh, body)
				continue
			}
			for _, mh := range [][]azHeader{nil, {{"Mcp-Method", method}}, {{"Mcp-Method", method + "x"}}, {{"Mcp-Method", method}, {"Mcp-Method", method}}} {
				for _, nh := range [][]azHeader{nil, {{"Mcp-Name", name}}, {{"Mcp-Name", name + "x"}}, {{"Mcp-Name", name}, {"Mcp-Name", name}}} {
					hs := append(append(append([]azHeader{}, vh...), mh...), nh...)
					run(hs, body)
				}
			}
		}
	}
	return out
}

func TestOracleAuthz(t *testing.T) {
	seed := oracleSeed(t)
	rng := rand.New(rand.NewPCG(seed, 0x617574687a))
	_, rsaKeys := joseKeys(t)
	k := &azKeys{rsa: rsaKeys["r2048a"], rsa2: rsaKeys["r2048b"], ec: joseGenEC(t, rng, elliptic.P256()), rng: rng, t: t}

	var targets []azTarget
	for _, target := range azTargets() {
		c := azTarget{Target: target}
		r, err := azReadTarget(target)
		if err != nil {
			c.ReadErr = true
		} else {
			p, ok := Target(r)
			c.OK = ok
			if ok {
				c.Path = &p
			}
		}
		targets = append(targets, c)
	}
	writeVectors(t, "target.json.gz", map[string]any{"cases": targets})

	type hostCase struct {
		Host string `json:"host"`
		Want string `json:"want"`
	}
	var hosts []hostCase
	for _, h := range azHosts {
		hosts = append(hosts, hostCase{h, config.NormalizeHost(h)})
	}
	writeVectors(t, "normalize_host.json.gz", map[string]any{"cases": hosts})

	snaps, sns := azSnapshots(t)
	jwks := k.jwks()
	v := &Verifier{now: func() time.Time { return now }}
	v.keys = &keySet{url: joseJWKSURL, hc: jwksClient(&http.Client{Transport: azRT{jwks}}), now: func() time.Time { return now }}
	g := &azGen{t: t, v: v, sns: sns}
	g.ported(k)
	g.generated(k, rng)
	writeVectors(t, "authz_check.json.gz", map[string]any{
		"jwks":      jwks,
		"jwks_url":  joseJWKSURL,
		"snapshots": snaps,
		"cases":     g.cases,
	})

	writeVectors(t, "protocol.json.gz", map[string]any{"cases": g.protocol(t, rng), "r10_levels": r10Paths()})
}
