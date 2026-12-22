// oracle_keycloak_test.go: the keycloak_transcript generator (Task 9,
// ruling E5).
//
// enroll's own Keycloak client (newKeycloakClient, then RequirePasskey /
// RequireTotp: gocloak v14.0.4 over resty v2.17.2) against the recording
// loopback server of oracle_vault_test.go (vtServer: canned raw answers,
// every request recorded as it reached the socket). Each case is one
// client over a secret file and a fake clock (clockNow), its operations
// in order (the token cache spans them); it records every request, the
// connections opened and each operation's error text (or the panic
// gocloak's caller hits on a `[null]` user list). Only loopback sockets;
// no real Keycloak.
package main

import (
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type kcOp struct {
	Op       string `json:"op"`        // passkey, totp
	User     string `json:"user"`      // hex
	AdvanceS int64  `json:"advance_s"` // the clock moves this far before the op
	Secret   string `json:"secret"`    // hex; written to the secret file before the op when SetSecret
	Set      bool   `json:"set_secret"`
}

type kcCase struct {
	Name    string     `json:"name"`
	Base    string     `json:"base"`   // "$HOSTPORT" / "$PORT" = the server's, "$DEADPORT" a closed port
	File    string     `json:"file"`   // "file", "missing", "dir"
	Secret  string     `json:"secret"` // hex: the file's first contents
	Ops     []kcOp     `json:"ops"`
	Answers []vtAnswer `json:"answers"`
}

type kcResult struct {
	Err   string `json:"err"` // hex of err.Error() ("$SECRET" = the secret file's path)
	IsErr bool   `json:"is_err"`
	Panic string `json:"panic"` // hex of the recovered value's text; "" = none
}

type kcOut struct {
	kcCase
	Results  []kcResult  `json:"results"`
	Requests []vtRequest `json:"requests"`
	Conns    int         `json:"connections"`
}

// kcClock0: the fake clock's start (any fixed instant).
var kcClock0 = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

func kcRun(t *testing.T, c kcCase) kcOut {
	t.Helper()
	srv := newVTServer(t, c.Answers)
	_, port, _ := net.SplitHostPort(srv.hostport)
	base := strings.ReplaceAll(strings.ReplaceAll(c.Base, "$HOSTPORT", srv.hostport), "$PORT", port)
	dead := ""
	if strings.Contains(base, "$DEADPORT") {
		dead = ldDeadPort(t)
		base = strings.ReplaceAll(base, "$DEADPORT", dead)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "keycloak-client-secret")
	sec, _ := hex.DecodeString(c.Secret)
	switch c.File {
	case "file":
		if err := os.WriteFile(path, sec, 0o600); err != nil {
			t.Fatal(err)
		}
	case "dir":
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
	case "missing":
	default:
		t.Fatalf("%s: file %q", c.Name, c.File)
	}
	now := kcClock0
	saved := clockNow
	clockNow = func() time.Time { return now }
	defer func() { clockNow = saved }()
	k := newKeycloakClient(base, "portcullis", "portcullis-enroll", path)
	out := kcOut{kcCase: c, Results: []kcResult{}, Requests: []vtRequest{}}
	scrub := func(b []byte) []byte {
		b = srv.scrub(b)
		b = []byte(strings.ReplaceAll(string(b), path, "$SECRET"))
		if dead != "" {
			b = []byte(strings.ReplaceAll(string(b), dead, "$DEADPORT"))
		}
		return b
	}
	for _, op := range c.Ops {
		now = now.Add(time.Duration(op.AdvanceS) * time.Second)
		if op.Set {
			s, _ := hex.DecodeString(op.Secret)
			if err := os.WriteFile(path, s, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		u, _ := hex.DecodeString(op.User)
		var r kcResult
		func() {
			defer func() {
				if p := recover(); p != nil {
					r.Panic = hex.EncodeToString([]byte(fmt.Sprint(p)))
				}
			}()
			var err error
			switch op.Op {
			case "passkey":
				err = k.RequirePasskey(string(u))
			case "totp":
				err = k.RequireTotp(string(u))
			default:
				t.Fatalf("%s: op %q", c.Name, op.Op)
			}
			if err != nil {
				r.IsErr = true
				r.Err = hex.EncodeToString(scrub([]byte(err.Error())))
			}
		}()
		out.Results = append(out.Results, r)
	}
	time.Sleep(vtSettle(vtCase{Answers: c.Answers}))
	srv.close()
	srv.mu.Lock()
	defer srv.mu.Unlock()
	for _, p := range srv.problems {
		t.Errorf("%s: %s", c.Name, p)
	}
	out.Requests = append(out.Requests, srv.reqs...)
	out.Conns = len(srv.conns)
	return out
}

// ---- answer builders

func kcAns(status int, ct, body string, extra ...string) vtAnswer {
	h := append([]string{}, extra...)
	if ct != "" {
		h = append([]string{"Content-Type: " + ct}, h...)
	}
	return vtResp(status, h, body)
}

func kcJSON(status int, body string, extra ...string) vtAnswer {
	return kcAns(status, "application/json", body, extra...)
}

func kcToken(expires int64) vtAnswer {
	return kcJSON(200, fmt.Sprintf(`{"access_token":"tok","expires_in":%d,"refresh_expires_in":0,"token_type":"Bearer","not-before-policy":0,"scope":"profile email"}`, expires))
}

var (
	kcTok    = kcToken(300)
	kcUsers  = kcJSON(200, `[{"id":"u1","username":"bob","enabled":true,"createdTimestamp":1700000000000}]`)
	kcPut    = vtResp(204, nil, "")
	kcSecret = hexs(testKCSecret + "\n")
)

func kcUser(actions string) vtAnswer {
	return kcJSON(200, `{"id":"u1","username":"bob","enabled":true,"requiredActions":`+actions+`}`)
}

func kcPass(user string) kcOp { return kcOp{Op: "passkey", User: hexs(user)} }
func kcTotp(user string) kcOp { return kcOp{Op: "totp", User: hexs(user)} }

// kcFlow: one passkey op for bob with the given answers.
func kcFlow(name string, answers ...vtAnswer) kcCase {
	return kcCase{Name: name, Base: "http://$HOSTPORT", File: "file", Secret: kcSecret,
		Ops: []kcOp{kcPass("bob")}, Answers: answers}
}

// kcUsersCase: the user search answered with `users` (then, when it
// names u1 as bob, the rest of a passkey flow).
func kcUsersCase(name string, users vtAnswer, more ...vtAnswer) kcCase {
	return kcFlow(name, append([]vtAnswer{kcTok, users}, more...)...)
}

func kcCases() []kcCase {
	base := "http://$HOSTPORT"
	var cs []kcCase
	add := func(c kcCase) { cs = append(cs, c) }

	// The flows of keycloak_test.go and their neighbours.
	add(kcFlow("passkey_added", kcTok, kcUsers, kcUser(`["VERIFY_EMAIL"]`), kcPut))
	add(kcFlow("passkey_present", kcTok, kcUsers, kcUser(`["webauthn-register-passwordless"]`)))
	add(kcFlow("passkey_no_actions", kcTok, kcUsers, kcUser(`[]`), kcPut))
	add(kcFlow("passkey_actions_null", kcTok, kcUsers, kcUser(`null`), kcPut))
	add(kcFlow("passkey_actions_absent", kcTok, kcUsers, kcJSON(200, `{"id":"u1","username":"bob"}`), kcPut))
	add(kcFlow("passkey_actions_escaped", kcTok, kcUsers, kcUser(`["<a&b>","\u2028x","é","\u0000"]`), kcPut))
	add(kcFlow("passkey_action_case", kcTok, kcUsers, kcUser(`["WEBAUTHN-REGISTER-PASSWORDLESS"]`), kcPut))
	add(kcFlow("passkey_actions_dup", kcTok, kcUsers, kcUser(`["CONFIGURE_TOTP","CONFIGURE_TOTP"]`), kcPut))
	add(kcCase{Name: "totp_added", Base: base, File: "file", Secret: kcSecret, Ops: []kcOp{kcTotp("bob")},
		Answers: []vtAnswer{kcTok, kcUsers, kcUser(`["webauthn-register-passwordless"]`), kcPut}})
	add(kcCase{Name: "totp_present", Base: base, File: "file", Secret: kcSecret, Ops: []kcOp{kcTotp("bob")},
		Answers: []vtAnswer{kcTok, kcUsers, kcUser(`["CONFIGURE_TOTP"]`)}})
	add(kcCase{Name: "passkey_then_totp", Base: base, File: "file", Secret: kcSecret,
		Ops:     []kcOp{kcPass("bob"), kcTotp("bob")},
		Answers: []vtAnswer{kcTok, kcUsers, kcUser(`[]`), kcPut, kcUsers, kcUser(`["webauthn-register-passwordless"]`), kcPut}})
	add(kcCase{Name: "passkey_twice", Base: base, File: "file", Secret: kcSecret,
		Ops:     []kcOp{kcPass("bob"), kcPass("bob")},
		Answers: []vtAnswer{kcTok, kcUsers, kcUser(`[]`), kcPut, kcUsers, kcUser(`["webauthn-register-passwordless"]`)}})
	add(kcCase{Name: "other_user_then_bob", Base: base, File: "file", Secret: kcSecret,
		Ops:     []kcOp{kcPass("bo"), kcPass("bob")},
		Answers: []vtAnswer{kcTok, kcJSON(200, `[{"id":"u2","username":"bobby"}]`), kcUsers, kcUser(`[]`), kcPut}})

	// Usernames: the query (exact=true, username=) and the exact match.
	for i, u := range []string{"Bob", "é", "a b", "a+b", "a&b=c", "a%2Fb", "a/b", "x\"y", "<b>", "", "\xff", "a\x00b", "a\nb", "😀", strings.Repeat("u", 300)} {
		add(kcCase{Name: fmt.Sprintf("user_%02d", i), Base: base, File: "file", Secret: kcSecret,
			Ops: []kcOp{kcPass(u)}, Answers: []vtAnswer{kcTok, kcUsers}})
	}
	add(kcCase{Name: "user_unicode_match", Base: base, File: "file", Secret: kcSecret, Ops: []kcOp{kcPass("é")},
		Answers: []vtAnswer{kcTok, kcJSON(200, `[{"id":"u1","username":"\u00e9"}]`), kcUser(`[]`), kcPut}})
	add(kcCase{Name: "user_lt_match", Base: base, File: "file", Secret: kcSecret, Ops: []kcOp{kcPass("<b>")},
		Answers: []vtAnswer{kcTok, kcJSON(200, `[{"id":"u1","username":"\u003cb\u003e"}]`), kcUser(`[]`), kcPut}})

	// Base URLs (gocloak joins strings, resty parses the result).
	for i, b := range []string{"http://$HOSTPORT/", "http://$HOSTPORT//", "http://$HOSTPORT/auth", "http://$HOSTPORT/auth/",
		"http://localhost:$PORT", "http://$HOSTPORT?x=1", "http://$HOSTPORT#frag", "HTTP://$HOSTPORT", "http://$HOSTPORT/a%20b",
		"http://$HOSTPORT/%zz", "http://$DEADPORT", "ftp://$HOSTPORT", "http://", "$HOSTPORT", "http://[::1", "http://$HOSTPORT/a b"} {
		add(kcCase{Name: fmt.Sprintf("base_%02d", i), Base: b, File: "file", Secret: kcSecret, Ops: []kcOp{kcPass("bob")},
			Answers: []vtAnswer{kcTok, kcUsers, kcUser(`[]`), kcPut}})
	}

	// The secret file.
	add(kcCase{Name: "secret_missing", Base: base, File: "missing", Ops: []kcOp{kcPass("bob")}})
	add(kcCase{Name: "secret_dir", Base: base, File: "dir", Ops: []kcOp{kcPass("bob")}})
	add(kcCase{Name: "secret_short", Base: base, File: "file", Secret: hexs(strings.Repeat("s", 31) + "\n"), Ops: []kcOp{kcPass("bob")}})
	add(kcCase{Name: "secret_short_padded", Base: base, File: "file", Secret: hexs("  " + strings.Repeat("s", 31) + " \t\n"), Ops: []kcOp{kcPass("bob")}})
	add(kcCase{Name: "secret_empty", Base: base, File: "file", Secret: "", Ops: []kcOp{kcPass("bob")}})
	add(kcCase{Name: "secret_unicode_space", Base: base, File: "file", Secret: hexs("\u00a0" + testKCSecret + "\u2003"),
		Ops: []kcOp{kcPass("bob")}, Answers: []vtAnswer{kcTok, kcUsers, kcUser(`[]`), kcPut}})
	add(kcCase{Name: "secret_escaped", Base: base, File: "file", Secret: hexs("a:b%c d+e/f?g&h=i é~" + strings.Repeat("x", 16)),
		Ops: []kcOp{kcPass("bob")}, Answers: []vtAnswer{kcTok, kcUsers, kcUser(`[]`), kcPut}})
	add(kcCase{Name: "secret_wrong", Base: base, File: "file", Secret: hexs(strings.Repeat("w", 40)),
		Ops: []kcOp{kcPass("bob")}, Answers: []vtAnswer{kcJSON(401, `{"error":"unauthorized_client","error_description":"Invalid client or Invalid client credentials"}`)}})
	add(kcCase{Name: "secret_rotated_cached", Base: base, File: "file", Secret: kcSecret,
		Ops:     []kcOp{kcPass("bob"), {Op: "passkey", User: hexs("bob"), Set: true, Secret: hexs("short")}},
		Answers: []vtAnswer{kcTok, kcUsers, kcUser(`[]`), kcPut, kcUsers, kcUser(`["webauthn-register-passwordless"]`)}})
	add(kcCase{Name: "secret_rotated_expired", Base: base, File: "file", Secret: kcSecret,
		Ops:     []kcOp{kcPass("bob"), {Op: "passkey", User: hexs("bob"), AdvanceS: 600, Set: true, Secret: hexs(strings.Repeat("n", 33))}},
		Answers: []vtAnswer{kcTok, kcUsers, kcUser(`[]`), kcPut, kcTok, kcUsers, kcUser(`["webauthn-register-passwordless"]`)}})
	add(kcCase{Name: "secret_removed_expired", Base: base, File: "file", Secret: kcSecret,
		Ops:     []kcOp{kcPass("bob"), {Op: "passkey", User: hexs("bob"), AdvanceS: 600, Set: true, Secret: ""}},
		Answers: []vtAnswer{kcTok, kcUsers, kcUser(`[]`), kcPut}})

	// The token cache: valid until 15 s before expires_in.
	for i, tc := range []struct{ exp, adv int64 }{
		{300, 284}, {300, 285}, {300, 286}, {16, 0}, {16, 1}, {15, 0}, {14, 0}, {0, 0}, {-5, 0},
		{9223372036854775807, 0}, {9223372036854775807, 1}, {-9223372036854775808, 0}, {9223372036, 1 << 40}, {9223372037, 0},
	} {
		// Whether the cache still holds the token is what the vector
		// pins: the second op's first request gets a token when it asks
		// for one, else the token answer is taken as the search's (the
		// answers are shared in order), which the transcript shows.
		ans := []vtAnswer{kcToken(tc.exp), kcUsers, kcUser(`[]`), kcPut, kcToken(300), kcUsers, kcUser(`["webauthn-register-passwordless"]`)}
		add(kcCase{Name: fmt.Sprintf("cache_%02d", i), Base: base, File: "file", Secret: kcSecret,
			Ops:     []kcOp{kcPass("bob"), {Op: "passkey", User: hexs("bob"), AdvanceS: tc.adv}},
			Answers: ans})
	}

	// Token endpoint answers.
	tokBodies := []struct {
		status int
		ct     string
		body   string
	}{
		{401, "application/json", `{"error":"unauthorized_client"}`},
		{401, "application/json", `{"errorMessage":"nope"}`},
		{401, "application/json", `{"error_description":"bad creds"}`},
		{401, "application/json", `{"error":"a","errorMessage":"b","error_description":"c"}`},
		{401, "application/json", `{"error":"","errorMessage":"","error_description":""}`},
		{401, "application/json", `{}`},
		{401, "application/json", `{`},
		{401, "application/json", `{"error":5,"errorMessage":"m"}`},
		{401, "application/json", `{"error":"invalid_grant"} x`},
		{401, "application/json", `{"ERROR":"upper"}`},
		{401, "text/html", `{"error":"not json typed"}`},
		{401, "", `{"error":"no type"}`},
		{400, "text/plain", "bad request"},
		{403, "application/problem+json", `{"error":"problem"}`},
		{500, "", ""},
		{503, "application/json; charset=utf-8", `{"error":"x","error_description":"y"}`},
		{418, "application/xml", `<HTTPErrorResponse><Error>xml</Error></HTTPErrorResponse>`},
		{200, "text/plain", `{"access_token":"tok","expires_in":300}`},
		{200, "application/json", `{"expires_in":300}`},
		{200, "application/json", `{"access_token":"","expires_in":300}`},
		{200, "application/json", `{"access_token":5,"expires_in":300}`},
		{200, "application/json", `{"access_token":"tok","expires_in":"300"}`},
		{200, "application/json", `{"access_token":"tok","expires_in":1.5}`},
		{200, "application/json", `{"access_token":"tok","expires_in":1e3}`},
		{200, "application/json", `{"access_token":"tok","expires_in":99999999999999999999}`},
		{200, "application/json", `{"access_token":"tok","expires_in":300} x`},
		{200, "application/json", `{"access_token":"tok","expires_in":300}{}`},
		{200, "application/json", ``},
		{200, "application/json", "  \n"},
		{200, "application/json", `null`},
		{200, "application/json", `[]`},
		{200, "application/json", `"tok"`},
		{200, "application/json", `{"access_token":"tok","scope":5}`},
		{200, "application/json", `{"access_token":"tok","Access_Token":"tok2","expires_in":300}`},
		{200, "application/json", `{"ACCESS_TOKEN":"tok","expires_in":300}`},
		{200, "application/json", `{"access_token":"t\u00f6k","expires_in":300}`},
		{200, "application/json", `{"access_token":"tok","expires_in":300,"extra":{"a":[1,2,{"b":null}]}}`},
		{200, "application/json", `{"access_token":"tok",}`},
		{200, "application/json", `{"access_token":"tok" "expires_in":300}`},
		{200, "text/json", `{"access_token":"tok","expires_in":300}`},
		{200, "Application/JSON", `{"access_token":"tok","expires_in":300}`},
		{200, "application/jsonx", `{"access_token":"tok","expires_in":300}`},
		{200, "application/json-seq", `{"access_token":"tok","expires_in":300}`},
		{200, "application/vnd.api+json;v=1", `{"access_token":"tok","expires_in":300}`},
		{200, "image/png; text/json", `{"access_token":"tok","expires_in":300}`},
		{200, "application/j\u017fon", `{"access_token":"tok","expires_in":300}`},
		{200, "application/xml", `{"access_token":"tok","expires_in":300}`},
		{200, "application/xml", `<JWT><AccessToken>tok</AccessToken><ExpiresIn>300</ExpiresIn></JWT>`},
		{201, "application/json", `{"access_token":"tok","expires_in":300}`},
		{299, "application/json", `{"access_token":"tok","expires_in":300}`},
		{204, "application/json", ``},
		{300, "application/json", `{"access_token":"tok","expires_in":300}`},
		{399, "application/json", `{"access_token":"tok","expires_in":300}`},
	}
	for i, tb := range tokBodies {
		add(kcFlow(fmt.Sprintf("token_%02d", i), kcAns(tb.status, tb.ct, tb.body), kcUsers, kcUser(`[]`), kcPut))
	}
	rawTok := func(name, raw string, more ...vtAnswer) {
		add(kcFlow(name, append([]vtAnswer{vtRaw(raw)}, more...)...))
	}
	okBody := `{"access_token":"tok","expires_in":300}`
	rawTok("token_reason_custom", "HTTP/1.1 401 Nope Nope\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}")
	rawTok("token_reason_none", "HTTP/1.1 401\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}")
	rawTok("token_reason_spaces", "HTTP/1.1  401  x\r\nContent-Length: 0\r\n\r\n")
	rawTok("token_reason_json", "HTTP/1.1 400 Bad\r\nContent-Type: application/json\r\nContent-Length: 21\r\n\r\n{\"error\":\"bad\\u0000\"}")
	rawTok("token_chunked", "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n{\"acc\r\n"+fmt.Sprintf("%x", len(okBody)-5)+"\r\n"+okBody[5:]+"\r\n0\r\n\r\n",
		kcUsers, kcUser(`[]`), kcPut)
	rawTok("token_gzip", "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: "+fmt.Sprint(len(vtGzip(okBody)))+"\r\n\r\n"+vtGzip(okBody),
		kcUsers, kcUser(`[]`), kcPut)
	rawTok("token_http10", "HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n"+okBody)
	add(kcFlow("token_http10_close", vtRawClose("HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n"+okBody), kcUsers, kcUser(`[]`), kcPut))
	rawTok("token_continue", "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "+fmt.Sprint(len(okBody))+"\r\n\r\n"+okBody,
		kcUsers, kcUser(`[]`), kcPut)
	add(kcFlow("token_cut", vtRawClose("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"access_token\"")))
	add(kcFlow("token_eof", vtRawClose("")))
	add(kcFlow("token_garbage", vtRawClose("hello\r\n")))
	add(kcFlow("token_bad_status", vtRawClose("HTTP/1.1 2000 OK\r\n\r\n")))
	add(kcFlow("token_close_header", kcAns(200, "application/json", okBody, "Connection: close"), kcUsers, kcUser(`[]`), kcPut))
	add(kcFlow("token_redirect_no_location", kcAns(302, "application/json", okBody)))
	add(kcFlow("token_redirect_bad_location", kcAns(302, "application/json", okBody, "Location: %zz")))
	add(kcFlow("token_redirect_302", kcAns(302, "", "", "Location: /realms/portcullis/protocol/openid-connect/token2"), kcTok, kcUsers, kcUser(`[]`), kcPut))
	add(kcFlow("token_redirect_307", kcAns(307, "", "", "Location: http://$HOSTPORT/t2"), kcTok, kcUsers, kcUser(`[]`), kcPut))
	add(kcFlow("token_set_cookie", kcAns(200, "application/json", okBody, "Set-Cookie: KC=1; Path=/"), kcUsers, kcUser(`[]`), kcPut))
	add(kcFlow("put_set_cookie", kcTok, kcUsers, kcUser(`[]`), kcAns(204, "", "", "Set-Cookie: KC=1")))
	// Task 9b (M3): an error answer that sets a cookie fails with gocloak's
	// status text on both sides.
	add(kcFlow("token_401_set_cookie", kcAns(401, "application/json", `{"error":"unauthorized_client"}`, "Set-Cookie: KC=1")))
	add(kcFlow("users_403_set_cookie", kcTok, kcAns(403, "application/json", `{"error":"forbidden"}`, "Set-Cookie: KC=1")))

	// The user search.
	users := []string{
		`[]`, `[{"id":"u1","username":"bob"},{"id":"u2","username":"bob"}]`, `[{"username":"bob"}]`,
		`[{"id":null,"username":"bob"}]`, `[{"id":"u1"}]`, `[{"id":"u1","username":null}]`, `[{"id":"u1","username":"Bob"}]`,
		`{}`, `null`, `"x"`, `[1]`, `[[]]`, `[{"id":5,"username":"bob"}]`,
		`[{"id":"u1","username":"bob","createdTimestamp":"x"}]`,
		`[{"id":"u1","username":"bob","createdTimestamp":9223372036854775808}]`,
		`[{"id":"u1","username":"bob","createdTimestamp":1.5}]`,
		`[{"id":"u1","username":"bob","enabled":"yes"}]`,
		`[{"id":"u1","username":"bob","attributes":{"a":"b"}}]`,
		`[{"id":"u1","username":"bob","attributes":{"a":["b"],"c":null}}]`,
		`[{"id":"u1","username":"bob","access":{"x":1}}]`,
		`[{"id":"u1","username":"bob","credentials":[{"counter":3000000000}]}]`,
		`[{"id":"u1","username":"bob","credentials":[{"counter":-2147483648,"digits":2147483647}]}]`,
		`[{"id":"u1","username":"bob","credentials":[{"config":{"loadFactor":1e39}}]}]`,
		`[{"id":"u1","username":"bob","credentials":[{"config":{"loadFactor":0.75,"threshold":12,"empty":false}}]}]`,
		`[{"id":"u1","username":"bob","credentials":"x"}]`,
		`[{"id":"u1","username":"bob","disableableCredentialTypes":[1e400]}]`,
		`[{"id":"u1","username":"bob","disableableCredentialTypes":["x",{"a":[1,1e400]}]}]`,
		`[{"id":"u1","username":"bob","disableableCredentialTypes":["otp",1,true,null]}]`,
		`[{"id":"u1","username":"bob","requiredActions":[5]}]`,
		`[{"id":"u1","username":"bob","realmRoles":{},"groups":[1]}]`,
		`[{"ID":"u1","USERNAME":"bob"}]`,
		`[{"id":"u1","username":"\u0062ob","unknown":{"deep":[1,2,3]}}]`,
		`[{"id":"u1","username":"bob"},null]`,
		`[{"id":"u1","username":"bob","username":"bobby"}]`,
		`[{"id":"u1","username":"bob"}] x`,
		`[{"id":"u1","username":"bob"`,
		`[{"id":"u1","username":"b\u00f6b"}]`,
	}
	for i, u := range users {
		add(kcUsersCase(fmt.Sprintf("users_%02d", i), kcJSON(200, u), kcUser(`[]`), kcPut))
	}
	add(kcUsersCase("users_null_entry", kcJSON(200, `[null]`)))
	add(kcUsersCase("users_403", kcJSON(403, `{"error":"unknown_error"}`)))
	add(kcUsersCase("users_401", vtResp(401, nil, "")))
	add(kcUsersCase("users_500_text", kcAns(500, "text/plain", "boom")))
	add(kcUsersCase("users_text_typed", kcAns(200, "text/plain", `[{"id":"u1","username":"bob"}]`)))
	add(kcUsersCase("users_204", vtResp(204, nil, "")))
	add(kcUsersCase("users_xml", kcAns(200, "application/xml", `<x/>`)))
	add(kcUsersCase("users_gzip", vtRaw("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: "+
		fmt.Sprint(len(vtGzip(`[{"id":"u1","username":"bob"}]`)))+"\r\n\r\n"+vtGzip(`[{"id":"u1","username":"bob"}]`)), kcUser(`[]`), kcPut))
	add(kcUsersCase("users_conn_closed_retry", vtRawClose(""), kcUsers, kcUser(`[]`), kcPut))

	// The user by id: the id goes into the path as Keycloak gave it.
	for i, id := range []string{"a/b", "a?b=c", "a#b", "a b", "%zz", "", "é", "..", "a\x7fb", "a%2Fb", "u1;x", "?", "#"} {
		uj := strings.ReplaceAll(fmt.Sprintf("%q", id), `\x7f`, `\u007f`)
		add(kcUsersCase(fmt.Sprintf("id_%02d", i), kcJSON(200, `[{"id":`+uj+`,"username":"bob"}]`),
			kcJSON(200, `{"id":`+uj+`,"username":"bob","requiredActions":[]}`), kcPut))
	}
	for i, a := range []vtAnswer{
		kcJSON(404, `{"error":"User not found"}`), kcJSON(200, `{"requiredActions":"x"}`), kcJSON(200, `{"requiredActions":[5]}`),
		kcJSON(200, `{`), kcAns(200, "text/plain", `{"requiredActions":["webauthn-register-passwordless"]}`),
		kcJSON(200, `{"id":"other","requiredActions":["webauthn-register-passwordless"]}`), vtResp(204, nil, ""),
		kcJSON(200, `[]`), vtRawClose(""), kcJSON(200, `{"requiredActions":["webauthn-register-passwordless"],"requiredActions":[]}`),
	} {
		add(kcUsersCase(fmt.Sprintf("get_%02d", i), kcUsers, a, kcPut, kcPut))
	}

	// The update.
	for i, a := range []vtAnswer{
		kcJSON(200, `{"ok":true}`), kcJSON(400, `{"errorMessage":"error-user-attribute-read-only"}`), kcAns(500, "", ""),
		vtResp(304, nil, ""), vtRawClose(""), kcJSON(409, `{"error":"conflict"}`), kcAns(200, "application/json", `not json`),
		vtRaw("HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"),
	} {
		add(kcUsersCase(fmt.Sprintf("put_%02d", i), kcUsers, kcUser(`["VERIFY_EMAIL"]`), a))
	}
	// Keep-alive: every request on one connection, unless the server closes.
	// Each answer says "Connection: close" before the server closes: without
	// it a client may send the next request on the pooled connection before
	// it sees the close (Go's own race: its GET is retried on a new
	// connection, the PUT isn't), so neither side could pin the outcome.
	cl := func(raw string) vtAnswer {
		return vtRawClose(strings.Replace(raw, "\r\n\r\n", "\r\nConnection: close\r\n\r\n", 1))
	}
	add(kcFlow("conn_close_each", cl(string(kcTokRaw())), cl(usersRaw()), cl(userRaw()), cl("HTTP/1.1 204 No Content\r\n\r\n")))
	return cs
}

func kcTokRaw() []byte {
	b := `{"access_token":"tok","expires_in":300}`
	return []byte(fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(b), b))
}

func usersRaw() string {
	b := `[{"id":"u1","username":"bob"}]`
	return fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(b), b)
}

func userRaw() string {
	b := `{"id":"u1","username":"bob","requiredActions":[]}`
	return fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(b), b)
}

func generateKeycloakTranscript(t *testing.T) {
	vtClearEnv(t)
	var out []kcOut
	for _, c := range kcCases() {
		out = append(out, kcRun(t, c))
	}
	writeVectors(t, "keycloak_transcript", map[string]any{
		"clock_unix_ns": kcClock0.UnixNano(),
		"cases":         out,
	})
}
