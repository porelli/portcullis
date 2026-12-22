// oracle_vault_test.go: the vault_transcript generator (Task 8, ruling E4).
//
// enroll's own vault/api calls (vaultAuth.newClient, then
// Logical().{Read,List,Write,Delete}WithContext, and vaultAuth's login /
// client / do) against a recording loopback server that answers with
// canned raw bytes. Each case records every request as it reached the
// socket (the head byte for byte, the body), the connections the client
// opened, and what vault/api returned: the secret (normalised: every
// field of api.Secret), the error text and, for a *ResponseError, its
// status. Only loopback sockets; no real Vault.
//
// "calls": one vault.Client per case (enroll makes a new one per
// vaultAuth.client), its ops in order. "auth": vaultAuth itself over the
// AppRole files, a clock and the same server, its log lines included.
package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	vault "github.com/hashicorp/vault/api"
)

// vtSeg is a part of a canned answer, written after its delay.
type vtSeg struct {
	DelayMs int    `json:"delay_ms"`
	Data    string `json:"data"` // hex; "$HOSTPORT" in the bytes = the server's host:port
}

// vtAnswer is one canned answer: its parts, then close the connection or
// keep it for the next request.
type vtAnswer struct {
	Segs  []vtSeg `json:"segments"`
	Close bool    `json:"close"`
}

type vtOp struct {
	Op         string `json:"op"`             // read, list, write, delete
	Path       string `json:"path"`           // hex
	Data       string `json:"data,omitempty"` // write: the map as JSON text (decoded with UseNumber)
	DeadlineMs int    `json:"deadline_ms"`    // 0 = context.Background()
}

type vtCase struct {
	Name    string     `json:"name"`
	Addr    string     `json:"addr"`  // "$HOSTPORT" / "$PORT" = the server's
	Token   string     `json:"token"` // hex
	Ops     []vtOp     `json:"ops"`
	Answers []vtAnswer `json:"answers"`
}

type vtRequest struct {
	Head string `json:"head"` // hex, "$HOSTPORT" substituted
	Body string `json:"body"` // hex
}

type vtResult struct {
	Secret any    `json:"secret"` // vtNorm, nil = no secret
	Err    string `json:"err"`    // hex of err.Error(); "" = no error
	IsErr  bool   `json:"is_err"`
	Status int    `json:"status"` // *ResponseError's StatusCode, else 0
}

type vtOut struct {
	vtCase
	NewClientErr string      `json:"new_client_err"` // hex; "" = NewClient succeeded
	Results      []vtResult  `json:"results"`
	Requests     []vtRequest `json:"requests"`
	Conns        int         `json:"connections"`
}

// vtServer is the recording server: it reads each request's head up to
// the blank line and its Content-Length body, records both, and writes
// the next canned answer (shared by every connection, in order).
type vtServer struct {
	ln       net.Listener
	hostport string
	mu       sync.Mutex
	answers  []vtAnswer
	next     int
	reqs     []vtRequest
	conns    []net.Conn
	problems []string
	wg       sync.WaitGroup
}

func newVTServer(t *testing.T, answers []vtAnswer) *vtServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		preconditionSkip(t, "vault_transcript: listen: %v", err)
	}
	s := &vtServer{ln: ln, hostport: ln.Addr().String(), answers: answers}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.conns = append(s.conns, c)
			s.mu.Unlock()
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				s.serve(c)
			}()
		}
	}()
	return s
}

func (s *vtServer) port() string {
	_, p, _ := net.SplitHostPort(s.hostport)
	return p
}

// scrub puts the placeholders back: host:port first, then the port alone
// after a colon (localhost:<port>).
func (s *vtServer) scrub(b []byte) []byte {
	b = bytes.ReplaceAll(b, []byte(s.hostport), []byte("$HOSTPORT"))
	return bytes.ReplaceAll(b, []byte(":"+s.port()), []byte(":$PORT"))
}

func (s *vtServer) problem(f string, a ...any) {
	s.mu.Lock()
	s.problems = append(s.problems, fmt.Sprintf(f, a...))
	s.mu.Unlock()
}

func (s *vtServer) serve(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	for {
		var head []byte
		for !bytes.HasSuffix(head, []byte("\r\n\r\n")) {
			b, err := br.ReadByte()
			if err != nil {
				if len(head) > 0 {
					s.problem("a request head cut short: %q", head)
				}
				return
			}
			head = append(head, b)
		}
		req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(head)))
		if err != nil {
			s.problem("unreadable request head %q: %v", head, err)
			return
		}
		if len(req.TransferEncoding) > 0 {
			s.problem("a chunked request: %q", head)
			return
		}
		body := make([]byte, req.ContentLength)
		if _, err := io.ReadFull(br, body); err != nil {
			s.problem("a request body cut short: %v", err)
			return
		}
		s.mu.Lock()
		s.reqs = append(s.reqs, vtRequest{
			Head: hex.EncodeToString(s.scrub(head)),
			Body: hex.EncodeToString(body),
		})
		var a *vtAnswer
		if s.next < len(s.answers) {
			a = &s.answers[s.next]
			s.next++
		}
		s.mu.Unlock()
		if a == nil {
			s.problem("a request with no answer left: %q", head)
			return
		}
		for _, sg := range a.Segs {
			time.Sleep(time.Duration(sg.DelayMs) * time.Millisecond)
			b, _ := hex.DecodeString(sg.Data)
			b = bytes.ReplaceAll(b, []byte("$HOSTPORT"), []byte(s.hostport))
			if _, err := c.Write(bytes.ReplaceAll(b, []byte("$PORT"), []byte(s.port()))); err != nil {
				return
			}
		}
		if a.Close {
			return
		}
	}
}

// close stops the server once the client is done: the idle keep-alive
// connections are closed from this side.
func (s *vtServer) close() {
	s.ln.Close()
	s.mu.Lock()
	for _, c := range s.conns {
		c.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
}

// vtNorm is every field of an api.Secret in a form both sides can build:
// strings as hex, the maps / slices / auth as json.Marshal's bytes (hex),
// wrap_info's time as its instant and zone offset.
func vtNorm(s *vault.Secret) any {
	if s == nil {
		return nil
	}
	mh := func(v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			panic(err)
		}
		return hex.EncodeToString(b)
	}
	m := map[string]any{
		"request_id":     hexs(s.RequestID),
		"lease_id":       hexs(s.LeaseID),
		"lease_duration": s.LeaseDuration,
		"renewable":      s.Renewable,
		"data":           mh(s.Data),
		"warnings":       mh(s.Warnings),
		"auth":           mh(s.Auth),
		"mount_type":     hexs(s.MountType),
		"wrap_info":      nil,
	}
	if w := s.WrapInfo; w != nil {
		_, off := w.CreationTime.Zone()
		m["wrap_info"] = map[string]any{
			"token": hexs(w.Token), "accessor": hexs(w.Accessor), "ttl": w.TTL,
			"creation_unix": w.CreationTime.Unix(), "creation_nsec": w.CreationTime.Nanosecond(),
			"creation_offset": off, "creation_path": hexs(w.CreationPath), "wrapped_accessor": hexs(w.WrappedAccessor),
		}
	}
	return m
}

func vtResultOf(s *vault.Secret, err error) vtResult {
	r := vtResult{Secret: vtNorm(s)}
	if err != nil {
		r.IsErr = true
		r.Err = hexs(err.Error())
		var re *vault.ResponseError
		if errors.As(err, &re) {
			r.Status = re.StatusCode
		}
	}
	return r
}

// vtClearEnv: vault/api's DefaultConfig and NewClient read VAULT_* from
// the environment (D13: the Rust port reads none of them); none is set
// while the cases run.
func vtClearEnv(t *testing.T) {
	for _, kv := range os.Environ() {
		if k, _, _ := strings.Cut(kv, "="); strings.HasPrefix(k, "VAULT_") {
			t.Setenv(k, "")
			os.Unsetenv(k)
		}
	}
}

func vtRun(t *testing.T, c vtCase) vtOut {
	t.Helper()
	srv := newVTServer(t, c.Answers)
	_, port, _ := net.SplitHostPort(srv.hostport)
	addr := strings.ReplaceAll(strings.ReplaceAll(c.Addr, "$HOSTPORT", srv.hostport), "$PORT", port)
	out := vtOut{vtCase: c, Results: []vtResult{}, Requests: []vtRequest{}}
	vc, err := newVaultAuth(addr, "approle", "", "").newClient()
	if err != nil {
		out.NewClientErr = hex.EncodeToString(srv.scrub([]byte(err.Error())))
	} else {
		tok, _ := hex.DecodeString(c.Token)
		vc.SetToken(string(tok))
		for _, op := range c.Ops {
			ctx := context.Background()
			cancel := func() {}
			if op.DeadlineMs > 0 {
				ctx, cancel = context.WithTimeout(ctx, time.Duration(op.DeadlineMs)*time.Millisecond)
			}
			p, _ := hex.DecodeString(op.Path)
			var s *vault.Secret
			switch op.Op {
			case "read":
				s, err = vc.Logical().ReadWithContext(ctx, string(p))
			case "list":
				s, err = vc.Logical().ListWithContext(ctx, string(p))
			case "delete":
				s, err = vc.Logical().DeleteWithContext(ctx, string(p))
			case "write":
				var data map[string]any
				dec := json.NewDecoder(strings.NewReader(op.Data))
				dec.UseNumber()
				if err := dec.Decode(&data); err != nil {
					t.Fatalf("%s: data: %v", c.Name, err)
				}
				s, err = vc.Logical().WriteWithContext(ctx, string(p), data)
			default:
				t.Fatalf("%s: op %q", c.Name, op.Op)
			}
			cancel()
			r := vtResultOf(s, err)
			if r.Err != "" {
				e, _ := hex.DecodeString(r.Err)
				r.Err = hex.EncodeToString(srv.scrub(e))
			}
			out.Results = append(out.Results, r)
		}
	}
	// A late answer (past a deadline) may still be on its way.
	time.Sleep(vtSettle(c))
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

// vtSettle: long enough for every delayed segment to have been written.
func vtSettle(c vtCase) time.Duration {
	d := 0
	for _, a := range c.Answers {
		for _, s := range a.Segs {
			d += s.DelayMs
		}
	}
	return time.Duration(d)*time.Millisecond + 20*time.Millisecond
}

// ---- answer builders

func vtRaw(s string) vtAnswer { return vtAnswer{Segs: []vtSeg{{Data: hexs(s)}}} }

func vtRawClose(s string) vtAnswer {
	a := vtRaw(s)
	a.Close = true
	return a
}

// vtResp is a Content-Length answer (Go's server's shape: the status
// text, the headers given, Content-Length).
func vtResp(status int, headers []string, body string) vtAnswer {
	var b strings.Builder
	fmt.Fprintf(&b, "HTTP/1.1 %d %s\r\n", status, http.StatusText(status))
	for _, h := range headers {
		b.WriteString(h + "\r\n")
	}
	fmt.Fprintf(&b, "Content-Length: %d\r\n\r\n%s", len(body), body)
	return vtRaw(b.String())
}

func vtJSON(status int, body string) vtAnswer {
	return vtResp(status, []string{"Content-Type: application/json"}, body)
}

func vtGzip(s string) string {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	w.Write([]byte(s))
	w.Close()
	return b.String()
}

func vtRead(path string) vtOp { return vtOp{Op: "read", Path: hexs(path)} }

func vtList(path string) vtOp { return vtOp{Op: "list", Path: hexs(path)} }

func vtDelete(path string) vtOp { return vtOp{Op: "delete", Path: hexs(path)} }

func vtWrite(path, data string) vtOp { return vtOp{Op: "write", Path: hexs(path), Data: data} }

const vtAddr = "http://$HOSTPORT"

var vtToken = hexs("s.enroll-fixture-token")

// vtParseBodies: bodies for ParseSecret (a 200 read) — enroll's shapes,
// every api.Secret field, the null-secret fallback, type errors,
// duplicates, case-insensitive names, syntax errors, sizes.
func vtParseBodies() []string {
	long := strings.Repeat("a", 5000)
	deep := strings.Repeat("[", 10001) + strings.Repeat("]", 10001)
	return []string{
		"", " ", "\n\t ", "null", "{}", "[]", `"x"`, "1", "true",
		`{"data":{"a":"b"}}`,
		`{"request_id":"r","lease_id":"l","lease_duration":3600,"renewable":true,"data":{"certificate":"c","serial_number":"01:02","n":1.5e3,"arr":[1,"x",null,true],"obj":{"k":{}}},"warnings":["w1","w2"],"auth":null,"mount_type":"pki"}`,
		`{"warnings":[]}`, `{"warnings":null}`, `{"data":{}}`, `{"data":null}`, `{"foo":1}`, `{"foo":null}`, `{"data":null,"x":"y"}`,
		`{"errors":[]}`, `{"errors":["a"]}`, `{"errors":["a","b"],"x":1}`, `{"errors":null,"x":1}`, `{"errors":[1],"x":1}`,
		`{"errors":"s","x":1}`, `{"errors":{},"x":1}`, `{"errors":["a",null],"x":1}`, `{"errors":["<a&b>"],"x":1}`,
		`{"lease_duration":"x"}`, `{"lease_duration":1.5}`, `{"lease_duration":1e3}`, `{"lease_duration":-1}`,
		`{"lease_duration":9223372036854775808}`, `{"lease_duration":null}`, `{"renewable":"true"}`, `{"renewable":1}`,
		`{"renewable":null}`, `{"data":[1]}`, `{"data":"x"}`, `{"warnings":"w"}`, `{"warnings":[1,"a"]}`, `{"warnings":[null]}`,
		`{"request_id":1}`, `{"request_id":1,"lease_duration":"y"}`,
		`{"auth":{"client_token":"t","accessor":"a","policies":["p"],"token_policies":["tp"],"identity_policies":null,"metadata":{"role_name":"r"},"orphan":true,"entity_id":"e","lease_duration":3600,"renewable":true,"mfa_requirement":null}}`,
		`{"auth":{"metadata":{"a":1}}}`, `{"auth":{"metadata":[]}}`, `{"auth":{"metadata":{"a":"x","a":"y"}}}`,
		`{"auth":{"metadata":{"a":null}}}`, `{"auth":{"metadata":{}}}`, `{"auth":"x"}`, `{"auth":[]}`, `{"auth":{}}`,
		`{"auth":{"client_token":5}}`, `{"auth":{"policies":["a"],"policies":["b","c"]}}`, `{"auth":{"policies":["a","b"],"policies":[null]}}`,
		`{"auth":{"mfa_requirement":{"mfa_request_id":"m","mfa_constraints":{"c":{"any":[{"type":"totp","id":"i","uses_passcode":true,"name":"n","self_enrollment_enabled":false},null]}}}}}`,
		`{"auth":{"mfa_requirement":{"mfa_constraints":{"c":null}}}}`, `{"auth":{"mfa_requirement":{"mfa_constraints":{"c":{"any":"x"}}}}}`,
		`{"auth":{"mfa_requirement":{"mfa_constraints":{"c":{"any":[{"uses_passcode":"y"}]}}}}}`,
		`{"auth":{"mfa_requirement":{}}}`, `{"auth":{"mfa_requirement":5}}`,
		`{"wrap_info":{"token":"t","accessor":"a","ttl":300,"creation_time":"2026-12-22T10:00:00.123456789+02:00","creation_path":"p","wrapped_accessor":"w"}}`,
		`{"wrap_info":{"creation_time":"x"}}`, `{"wrap_info":{"creation_time":"2026-12-22T1:00:00Z"}}`,
		`{"wrap_info":{"creation_time":"2026-12-22T10:00:00,5Z"}}`, `{"wrap_info":{"creation_time":"2026-12-22T10:00:00+24:00"}}`,
		`{"wrap_info":{"creation_time":"2026-12-22T10:00:00+23:60"}}`, `{"wrap_info":{"creation_time":5}}`,
		`{"wrap_info":{"creation_time":null}}`, `{"wrap_info":{"creation_time":""}}`, `{"wrap_info":{"creation_time":"2026-13-01T00:00:00Z"}}`,
		`{"wrap_info":{"creation_time":"2026-12-22T10:00:00Z","ttl":"x"}}`, `{"wrap_info":{"creation_time":"2026-12-22T10:00:00Z","creation_time":"x"}}`,
		`{"wrap_info":{"creation_time":"2026-12-22t10:00:00z"}}`, `{"wrap_info":{"creation_time":"\u0032026-12-22T10:00:00Z"}}`,
		`{"wrap_info":null}`, `{"wrap_info":{}}`, `{"mount_type":"x"}`, `{"mount_type":"x","mount_type":5}`,
		`{"Data":{"a":1}}`, `{"DATA":{"a":1}}`, `{"lease_Duration":5}`, `{"leaseduration":5}`, `{"Lease_Duration":"5"}`,
		`{"data":{"a":1},"data":{"b":2}}`, `{"data":{"a":1},"data":null}`, `{"data":{"a":1},"data":{"a":{"x":1}}}`,
		`{"warnings":["a","b"],"warnings":["c"]}`, `{"auth":{"client_token":"t1"},"auth":{"accessor":"a"}}`, `{"auth":{"client_token":"t1"},"auth":null}`,
		`{"data":{"a":"\u00e9\ud800x"}}`, "{\"data\":{\"a\":\"\xff\"}}", "{\"data\":{\"\xff\":\"k\"}}", "{\"request_id\":\"\xfe\"}",
		`{"data":{"a~b/c":1}}`, `{"data":{"n":123456789012345678901234567890,"m":-0,"e":1E400}}`,
		`{`, `{"a"`, `{"a":}`, `{"a":1,}`, `{"a" 1}`, `[1,]`, `nul`, `{"a":1}}`, `{"a":1} x`, `{}{}`, `{"data":{"a":1}}{"x":1}`,
		` {"data":{}}`, "\xef\xbb\xbf{}", "{\"a\":\"\x01\"}", `{"a":01}`, `{"a":1.}`, `{"a":-}`, `{"a":"\q"}`, deep,
		`{"data":{"k":"` + long + `"}}`, `{"data":{"k":"` + strings.Repeat("b", 100) + `"}, x}`,
		`{"lease_duration":"` + strings.Repeat("c", 100) + `"}`, `{"data":{"k":"` + long + `"}, "warnings":[5]}`,
		`{"auth":{"lease_duration":9223372037}}`, `{"x":{"lease_duration":1}}`,
	}
}

func vtCalls() []vtCase {
	var cs []vtCase
	add := func(name, addr, token string, ops []vtOp, answers ...vtAnswer) {
		cs = append(cs, vtCase{Name: name, Addr: addr, Token: token, Ops: ops, Answers: answers})
	}
	one := func(op vtOp) []vtOp { return []vtOp{op} }
	sign := `{"csr":"-----BEGIN CERTIFICATE REQUEST-----\nx\n-----END CERTIFICATE REQUEST-----","common_name":"alice","ttl":"720h","exclude_cn_from_sans":true,"n":1.50,"list":["a","<b>"],"m":{"z":1,"a":null}}`
	signed := `{"request_id":"7","lease_id":"","renewable":false,"lease_duration":0,"data":{"certificate":"-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----","issuing_ca":"ca","ca_chain":["ca"],"serial_number":"01:02","expiration":1798000000},"wrap_info":null,"warnings":null,"auth":null,"mount_type":"pki"}`

	// The call shapes enroll makes (certapi.go, browsercert.go, self.go,
	// main.go, nodes.go, ssh.go).
	add("read_ca", vtAddr, vtToken, one(vtRead("pki_int/cert/ca")), vtJSON(200, `{"data":{"certificate":"-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----"}}`))
	add("read_cert_serial", vtAddr, vtToken, one(vtRead("pki_file/cert/0a:bc:01")), vtJSON(200, `{"data":{"certificate":"c","revocation_time":0,"revocation_time_rfc3339":""}}`))
	add("read_crl_rotate", vtAddr, vtToken, one(vtRead("pki_int/crl/rotate")), vtJSON(200, `{"data":{"success":true}}`))
	add("list_certs", vtAddr, vtToken, one(vtList("pki_int/certs")), vtJSON(200, `{"data":{"keys":["01:02","0a:0b"]}}`))
	add("list_roles", vtAddr, vtToken, one(vtList("ssh-client-signer/roles")), vtJSON(200, `{"data":{"keys":["hg-a","hg-b"],"key_info":{"hg-a":{"key_type":"ca"}}}}`))
	add("write_sign", vtAddr, vtToken, one(vtWrite("pki_int/sign/client-cert", sign)), vtJSON(200, signed))
	add("write_revoke", vtAddr, vtToken, one(vtWrite("pki_int/revoke", `{"serial_number":"01:02"}`)), vtJSON(200, `{"data":{"revocation_time":1798000000,"revocation_time_rfc3339":"2026-12-22T10:00:00Z"}}`))
	add("write_ssh_role", vtAddr, vtToken, one(vtWrite("ssh-client-signer/roles/hg-a", `{"key_type":"ca","allowed_users":"a,b","default_extensions":{"permit-pty":""},"max_ttl":"8h","allow_user_certificates":true}`)), vtResp(204, nil, ""))
	add("delete_ssh_role", vtAddr, vtToken, one(vtDelete("ssh-client-signer/roles/hg-a")), vtResp(204, nil, ""))
	add("write_login", vtAddr, "", one(vtWrite("auth/approle/login", `{"role_id":"role-1","secret_id":"secret-1"}`)), vtJSON(200, `{"auth":{"client_token":"tok-1","lease_duration":3600,"renewable":true}}`))
	add("ssh_write_then_read", vtAddr, vtToken, []vtOp{vtWrite("ssh-host-signer/roles/hg-b", `{"key_type":"ca"}`), vtRead("ssh-host-signer/roles/hg-b")},
		vtResp(204, nil, ""), vtJSON(200, `{"data":{"key_type":"ca","max_ttl":28800}}`))
	add("list_then_reads", vtAddr, vtToken, []vtOp{vtList("pki_file/certs"), vtRead("pki_file/cert/01:02"), vtRead("pki_file/cert/0a:0b")},
		vtJSON(200, `{"data":{"keys":["01:02","0a:0b"]}}`), vtJSON(200, `{"data":{"certificate":"a"}}`), vtJSON(200, `{"data":{"certificate":"b"}}`))
	add("server_closes_between_calls", vtAddr, vtToken, []vtOp{vtList("pki_file/certs"), vtRead("pki_file/cert/01:02")},
		func() vtAnswer { a := vtJSON(200, `{"data":{"keys":["01:02"]}}`); a.Close = true; return a }(), vtJSON(200, `{"data":{"certificate":"a"}}`))
	add("connection_close_header", vtAddr, vtToken, []vtOp{vtRead("a"), vtRead("b")},
		vtResp(200, []string{"Connection: close"}, `{"data":{"a":1}}`), vtJSON(200, `{"data":{"b":1}}`))

	// 404s per op (ParseSecret of the error body, then the op's rules).
	for _, b := range []string{"", " ", "null", "{}", `{"errors":[]}`, `{"errors":["x"]}`, `{"warnings":["w"]}`, `{"data":{"a":1}}`, `{"data":{}}`, "not json", `{"errors":["a"],"x":1}`, "[]"} {
		for _, op := range []vtOp{vtRead("secret/x"), vtList("secret/"), vtWrite("secret/x", `{"a":"b"}`), vtDelete("secret/x")} {
			add("404_"+op.Op+"_"+hexs(b), vtAddr, vtToken, one(op), vtJSON(404, b))
		}
	}
	// Error answers: ResponseError's text (Errors, Raw Message, Namespace).
	errAnswers := []struct {
		name string
		a    vtAnswer
	}{
		{"400_two_errors", vtJSON(400, `{"errors":["a","b"]}`)},
		{"403_denied", vtJSON(403, `{"errors":["permission denied"]}`)},
		{"403_empty", vtResp(403, nil, "")},
		{"500_errors", vtJSON(500, `{"errors":["internal error"]}`)},
		{"500_raw", vtResp(500, []string{"Content-Type: text/plain"}, "raw text\n")},
		{"500_empty", vtResp(500, nil, "")},
		{"502_html", vtResp(502, []string{"Content-Type: text/html"}, "<html>bad gateway</html>")},
		{"503_retry_after", vtResp(503, []string{"Retry-After: 1"}, `{"errors":["Vault is sealed"]}`)},
		{"412", vtJSON(412, `{"errors":["index not satisfied"]}`)},
		{"429", vtResp(429, []string{"Retry-After: 0"}, `{"errors":["rate limited"]}`)},
		{"418", vtJSON(418, `{"errors":[]}`)},
		{"499", vtJSON(499, `{"errors":["x"]}`)},
		{"599", vtJSON(599, `{"errors":["x"]}`)},
		{"501", vtJSON(501, `{"errors":["x"]}`)},
		{"errors_null", vtJSON(400, `{"errors":null}`)},
		{"errors_string", vtJSON(400, `{"errors":"x"}`)},
		{"errors_number_item", vtJSON(400, `{"errors":[1]}`)},
		{"errors_case", vtJSON(400, `{"Errors":["x"]}`)},
		{"errors_trailing", vtJSON(400, `{"errors":["a"]} trailing`)},
		{"errors_invalid_utf8", vtJSON(400, "{\"errors\":[\"\xff\"]}")},
		{"raw_invalid_utf8", vtResp(400, nil, "\xff\xfe raw")},
		{"namespace", vtResp(403, []string{"X-Vault-Namespace: ns1/"}, `{"errors":["denied"]}`)},
		{"namespace_root", vtResp(403, []string{"X-Vault-Namespace: root/"}, `{"errors":["denied"]}`)},
		{"error_chunked", vtRaw("HTTP/1.1 500 Internal Server Error\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n{\"er\r\nb\r\nrors\":[\"c\"]}\r\n0\r\n\r\n")},
		{"error_short_body", vtRawClose("HTTP/1.1 500 Internal Server Error\r\nContent-Length: 50\r\n\r\n{\"errors\":")},
	}
	for _, e := range errAnswers {
		add("err_read_"+e.name, vtAddr, vtToken, one(vtRead("pki_int/cert/ca")), e.a)
	}
	for _, e := range errAnswers[:4] {
		add("err_write_"+e.name, vtAddr, vtToken, one(vtWrite("pki_int/sign/client-cert", `{"csr":"x"}`)), e.a)
		add("err_list_"+e.name, vtAddr, vtToken, one(vtList("pki_int/certs")), e.a)
		add("err_delete_"+e.name, vtAddr, vtToken, one(vtDelete("ssh-client-signer/roles/x")), e.a)
	}
	// Sequences: enroll's Config{Address} leaves MaxRetries 0, so one
	// attempt whatever the status.
	for _, st := range []int{500, 502, 503, 412, 429} {
		add(fmt.Sprintf("seq_%d_then_200", st), vtAddr, vtToken, one(vtRead("pki_int/cert/ca")), vtJSON(st, `{"errors":["e"]}`), vtJSON(200, `{"data":{"a":1}}`))
		add(fmt.Sprintf("seq_write_%d_then_200", st), vtAddr, vtToken, one(vtWrite("pki_int/sign/client-cert", `{"csr":"x"}`)), vtJSON(st, `{"errors":["e"]}`), vtJSON(200, `{"data":{"a":1}}`))
	}
	// Transport failures.
	add("reset_before_answer", vtAddr, vtToken, one(vtRead("pki_int/cert/ca")), vtAnswer{Close: true})
	add("reset_before_answer_write", vtAddr, vtToken, one(vtWrite("pki_int/sign/client-cert", `{"csr":"x"}`)), vtAnswer{Close: true})
	add("reset_then_answer", vtAddr, vtToken, one(vtRead("pki_int/cert/ca")), vtAnswer{Close: true}, vtJSON(200, `{"data":{"a":1}}`))
	add("garbage_answer", vtAddr, vtToken, one(vtRead("pki_int/cert/ca")), vtRawClose("garbage\r\n\r\n"))
	add("bad_status_code", vtAddr, vtToken, one(vtRead("pki_int/cert/ca")), vtRawClose("HTTP/1.1 abc OK\r\n\r\n"))
	add("head_cut_short", vtAddr, vtToken, one(vtRead("pki_int/cert/ca")), vtRawClose("HTTP/1.1 200 OK\r\nContent-Len"))
	add("short_body_200", vtAddr, vtToken, one(vtRead("pki_int/cert/ca")), vtRawClose("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{\"data\":{}}"))
	add("close_delimited_10", vtAddr, vtToken, one(vtRead("pki_int/cert/ca")), vtRawClose("HTTP/1.0 200 OK\r\n\r\n{\"data\":{\"a\":1}}"))
	add("close_delimited_11", vtAddr, vtToken, one(vtRead("pki_int/cert/ca")), vtRawClose("HTTP/1.1 200 OK\r\n\r\n{\"data\":{\"a\":1}}"))
	add("chunked_200", vtAddr, vtToken, one(vtRead("pki_int/cert/ca")), vtRaw("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n{\"dat\r\n6\r\na\":{}}\r\n0\r\n\r\n"))
	add("continue_then_200", vtAddr, vtToken, one(vtWrite("pki_int/sign/client-cert", `{"csr":"x"}`)), vtRaw("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 17\r\n\r\n{\"data\":{\"a\":1}}\n"))
	add("gzip_200", vtAddr, vtToken, one(vtRead("pki_int/cert/ca")), vtResp(200, []string{"Content-Encoding: gzip"}, vtGzip(`{"data":{"a":1}}`)))
	add("gzip_upper_403", vtAddr, vtToken, one(vtRead("pki_int/cert/ca")), vtResp(403, []string{"Content-Encoding: GZIP"}, vtGzip(`{"errors":["denied"]}`)))
	add("deflate_not_decoded", vtAddr, vtToken, one(vtRead("pki_int/cert/ca")), vtResp(200, []string{"Content-Encoding: deflate"}, "\x01\x02"))
	add("no_body_204_read", vtAddr, vtToken, one(vtRead("pki_int/cert/ca")), vtResp(204, nil, ""))
	add("status_300_body", vtAddr, vtToken, one(vtRead("pki_int/cert/ca")), vtJSON(300, `{"data":{"a":1}}`))
	add("status_308_body", vtAddr, vtToken, one(vtRead("pki_int/cert/ca")), vtResp(308, []string{"Location: /v1/elsewhere"}, `{"data":{"a":1}}`))
	add("big_body", vtAddr, vtToken, one(vtRead("pki_int/cert/ca")), vtJSON(200, `{"data":{"certificate":"`+strings.Repeat("A", 70000)+`"}}`))
	add("refused", "http://127.0.0.1:1", vtToken, one(vtRead("pki_int/cert/ca")))
	add("refused_write", "http://127.0.0.1:1", "", one(vtWrite("auth/approle/login", `{"role_id":"r","secret_id":"s"}`)))
	add("refused_list", "http://127.0.0.1:1", vtToken, one(vtList("pki_int/certs")))
	add("refused_delete", "http://127.0.0.1:1", vtToken, one(vtDelete("x")))
	// Deadlines (ctx from certapi's withDeadline).
	add("deadline_slow_head", vtAddr, vtToken, []vtOp{{Op: "read", Path: hexs("pki_int/cert/ca"), DeadlineMs: 200}},
		vtAnswer{Segs: []vtSeg{{DelayMs: 1000, Data: hexs("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")}}})
	add("deadline_slow_body", vtAddr, vtToken, []vtOp{{Op: "read", Path: hexs("pki_int/cert/ca"), DeadlineMs: 200}},
		vtAnswer{Segs: []vtSeg{{Data: hexs("HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n{\"da")}, {DelayMs: 1000, Data: hexs("ta\":{}}  ")}}})
	add("deadline_slow_error_body", vtAddr, vtToken, []vtOp{{Op: "write", Path: hexs("x"), Data: `{}`, DeadlineMs: 200}},
		vtAnswer{Segs: []vtSeg{{Data: hexs("HTTP/1.1 500 Internal Server Error\r\nContent-Length: 12\r\n\r\n{\"er")}, {DelayMs: 1000, Data: hexs("rors\":[]}")}}})
	add("deadline_met", vtAddr, vtToken, []vtOp{{Op: "list", Path: hexs("pki_int/certs"), DeadlineMs: 5000}}, vtJSON(200, `{"data":{"keys":[]}}`))
	// Redirects: one followed (301 / 302 / 307), the request's params
	// replace the Location's query, the Host stays the first.
	add("redirect_307_relative", vtAddr, vtToken, one(vtRead("pki_int/cert/ca")), vtResp(307, []string{"Location: /v1/other/path?q=1"}, ""), vtJSON(200, `{"data":{"a":1}}`))
	add("redirect_302_list_absolute", vtAddr, vtToken, one(vtList("pki_int/certs")), vtResp(302, []string{"Location: http://$HOSTPORT/v1/moved?x=y"}, "moved"), vtJSON(200, `{"data":{"keys":["a"]}}`))
	add("redirect_301_write", vtAddr, vtToken, one(vtWrite("pki_int/sign/client-cert", `{"csr":"x"}`)), vtResp(301, []string{"Location: http://localhost:$PORT/v1/sign2"}, ""), vtJSON(200, `{"data":{"a":1}}`))
	add("redirect_twice", vtAddr, vtToken, one(vtRead("a")), vtResp(307, []string{"Location: /v1/b"}, ""), vtResp(307, []string{"Location: /v1/c"}, `{"data":{"second":1}}`))
	add("redirect_then_403", vtAddr, vtToken, one(vtRead("a")), vtResp(307, []string{"Location: b"}, ""), vtJSON(403, `{"errors":["denied"]}`))
	add("redirect_no_location", vtAddr, vtToken, one(vtRead("a")), vtResp(307, nil, ""))
	add("redirect_bad_location", vtAddr, vtToken, one(vtRead("a")), vtResp(302, []string{"Location: http://[::1"}, ""))
	add("redirect_dotdot", vtAddr, vtToken, one(vtDelete("a/b")), vtResp(307, []string{"Location: ../../z/./y"}, ""), vtResp(204, nil, ""))
	add("redirect_refused", vtAddr, vtToken, one(vtRead("a")), vtResp(307, []string{"Location: http://127.0.0.1:1/v1/a"}, ""))
	// Paths (path.Join, then the request URI's escaping).
	for _, p := range []string{"pki_int/cert/01:02", "a//b", "a/../../b", "./x", "x/", "x y", "ü", "a?b", "a#b", "%41", "a;b", "", "a\\b", "a+b", "a@b", "a=b&c", "\x7f", "a\x00b", "/lead", "a/%2F/b", "\xff"} {
		add("path_"+hexs(p), vtAddr, vtToken, one(vtRead(p)), vtJSON(403, `{"errors":["denied"]}`))
	}
	add("path_list_query", vtAddr, vtToken, one(vtList("a?b=c")), vtJSON(403, `{"errors":["denied"]}`))
	// Tokens: none, printable, non-printable (refused before sending).
	for _, tk := range []string{"", "s.abc", "\x01", "é", "a b", "a\tb", "\u00a0", "\u2028", "x\x7f", "\xff"} {
		add("token_"+hexs(tk), vtAddr, hexs(tk), one(vtRead("a")), vtJSON(403, `{"errors":["denied"]}`))
	}
	// Addresses: NewClient's ParseAddress, the request URL. main() refuses
	// an address that doesn't parse or carries user information before any
	// Vault call (startupURLProblem), so those are not vectors: unreachable.
	reachable := func(a string) bool { return startupURLProblem("VAULT_ADDR", a) == "" }
	for _, a := range []string{"http://$HOSTPORT/", "http://$HOSTPORT/pre", "http://$HOSTPORT/pre/", "http://$HOSTPORT/a%20b/",
		"http://localhost:$PORT", "HTTP://$HOSTPORT", "http://$HOSTPORT?q=1", "http://$HOSTPORT#frag", "http://$HOSTPORT/v1"} {
		add("addr_"+hexs(a), a, vtToken, one(vtRead("pki_int/cert/ca")), vtJSON(403, `{"errors":["denied"]}`))
	}
	for _, a := range []string{"http://[::1", "127.0.0.1:8200", "ftp://$HOSTPORT", "http://", "", "vault:8200", "http://a b", "http://%zz", "http:///v1", " http://x"} {
		if reachable(a) {
			add("addr_bad_"+hexs(a), a, vtToken, one(vtRead("a")))
		}
	}
	// The ParseSecret corpus (a 200 read).
	for i, b := range vtParseBodies() {
		add(fmt.Sprintf("parse_%03d", i), vtAddr, vtToken, one(vtRead("pki_int/cert/ca")), vtJSON(200, b))
	}
	return cs
}

// ---- vaultAuth

type vaStep struct {
	Op      string `json:"op"` // client, client_force, do, advance
	Seconds int64  `json:"seconds,omitempty"`
}

type vaCase struct {
	Name     string     `json:"name"`
	RoleID   *string    `json:"role_id"`   // hex file content; nil = no file
	SecretID *string    `json:"secret_id"` // hex; nil = no file
	Mount    string     `json:"mount"`
	Steps    []vaStep   `json:"steps"`
	Answers  []vtAnswer `json:"answers"`
}

type vaStepOut struct {
	Err   string   `json:"err"` // hex; "" = ok
	IsErr bool     `json:"is_err"`
	Token string   `json:"token"` // hex: the client's token (client steps)
	Logs  []string `json:"logs"`  // log.Printf messages, hex
}

type vaOut struct {
	vaCase
	Results  []vaStepOut `json:"results"`
	Requests []vtRequest `json:"requests"`
	Conns    int         `json:"connections"`
}

func vaCases() []vaCase {
	s := func(v string) *string { h := hexs(v); return &h }
	login := func(tok string, ttl int) vtAnswer {
		tj, _ := json.Marshal(tok)
		return vtJSON(200, fmt.Sprintf(`{"auth":{"client_token":%s,"lease_duration":%d,"renewable":true}}`, tj, ttl))
	}
	ok := vtJSON(200, `{"data":{"certificate":"c"}}`)
	denied := vtJSON(403, `{"errors":["permission denied"]}`)
	c := func(n string) []vaStep { return []vaStep{{Op: n}} }
	return []vaCase{
		{Name: "login_ok", RoleID: s("role-1\n"), SecretID: s("secret-1"), Mount: "approle", Steps: c("client"), Answers: []vtAnswer{login("tok-1", 3600)}},
		{Name: "cached_then_margin", RoleID: s("role-1"), SecretID: s("secret-1"), Mount: "approle",
			Steps:   []vaStep{{Op: "do"}, {Op: "do"}, {Op: "advance", Seconds: 3299}, {Op: "do"}, {Op: "advance", Seconds: 1}, {Op: "do"}, {Op: "do"}},
			Answers: []vtAnswer{login("tok-1", 3600), ok, ok, ok, login("tok-2", 3600), ok, ok}},
		{Name: "ttl_zero_is_an_hour", RoleID: s("r"), SecretID: s("s"), Mount: "approle",
			Steps:   []vaStep{{Op: "client"}, {Op: "advance", Seconds: 3299}, {Op: "client"}, {Op: "advance", Seconds: 1}, {Op: "client"}},
			Answers: []vtAnswer{login("tok-1", 0), login("tok-2", -5)}},
		{Name: "ttl_short_relogs_every_time", RoleID: s("r"), SecretID: s("s"), Mount: "approle",
			Steps: []vaStep{{Op: "client"}, {Op: "client"}}, Answers: []vtAnswer{login("tok-1", 300), login("tok-2", 301)}},
		{Name: "ttl_wraps", RoleID: s("r"), SecretID: s("s"), Mount: "approle",
			Steps: []vaStep{{Op: "client"}, {Op: "advance", Seconds: 3600}, {Op: "client"}}, Answers: []vtAnswer{login("tok-1", 9223372037), login("tok-2", 3600)}},
		{Name: "force", RoleID: s("r"), SecretID: s("s"), Mount: "approle", Steps: []vaStep{{Op: "client"}, {Op: "client_force"}},
			Answers: []vtAnswer{login("tok-1", 3600), login("tok-2", 3600)}},
		{Name: "forbidden_relogs_once", RoleID: s("r"), SecretID: s("s"), Mount: "approle", Steps: []vaStep{{Op: "do"}, {Op: "do"}},
			Answers: []vtAnswer{login("tok-1", 3600), ok, denied, login("tok-2", 3600), ok}},
		{Name: "forbidden_twice", RoleID: s("r"), SecretID: s("s"), Mount: "approle", Steps: c("do"),
			Answers: []vtAnswer{login("tok-1", 3600), denied, login("tok-2", 3600), denied}},
		{Name: "forbidden_relogin_fails", RoleID: s("r"), SecretID: s("s"), Mount: "approle", Steps: []vaStep{{Op: "do"}, {Op: "do"}},
			Answers: []vtAnswer{login("tok-1", 3600), denied, vtJSON(400, `{"errors":["invalid role or secret ID"]}`), login("tok-3", 3600), ok}},
		{Name: "500_no_relogin", RoleID: s("r"), SecretID: s("s"), Mount: "approle", Steps: c("do"),
			Answers: []vtAnswer{login("tok-1", 3600), vtJSON(500, `{"errors":["x"]}`)}},
		{Name: "login_400", RoleID: s("r"), SecretID: s("s"), Mount: "approle", Steps: []vaStep{{Op: "client"}, {Op: "client"}},
			Answers: []vtAnswer{vtJSON(400, `{"errors":["invalid role or secret ID"]}`), login("tok-1", 3600)}},
		{Name: "login_no_auth", RoleID: s("r"), SecretID: s("s"), Mount: "approle", Steps: c("client"), Answers: []vtAnswer{vtJSON(200, `{"data":{}}`)}},
		{Name: "login_empty_token", RoleID: s("r"), SecretID: s("s"), Mount: "approle", Steps: c("client"), Answers: []vtAnswer{login("", 3600)}},
		{Name: "login_204", RoleID: s("r"), SecretID: s("s"), Mount: "approle", Steps: c("client"), Answers: []vtAnswer{vtResp(204, nil, "")}},
		{Name: "login_bad_json", RoleID: s("r"), SecretID: s("s"), Mount: "approle", Steps: c("client"), Answers: []vtAnswer{vtJSON(200, `{"auth":`)}},
		{Name: "login_404", RoleID: s("r"), SecretID: s("s"), Mount: "approle", Steps: c("client"), Answers: []vtAnswer{vtJSON(404, `{"errors":[]}`)}},
		{Name: "login_reset", RoleID: s("r"), SecretID: s("s"), Mount: "approle", Steps: c("client"), Answers: []vtAnswer{{Close: true}}},
		{Name: "login_token_nonprintable", RoleID: s("r"), SecretID: s("s"), Mount: "approle", Steps: c("do"), Answers: []vtAnswer{login("tok\u0001", 3600)}},
		{Name: "login_after_failure_clears", RoleID: s("r"), SecretID: s("s"), Mount: "approle", Steps: []vaStep{{Op: "client"}, {Op: "client_force"}, {Op: "client"}},
			Answers: []vtAnswer{login("tok-1", 3600), vtJSON(500, `{"errors":["x"]}`), login("tok-2", 3600)}},
		{Name: "mount_custom", RoleID: s("r"), SecretID: s("s"), Mount: "approle-enroll", Steps: c("client"), Answers: []vtAnswer{login("tok-1", 3600)}},
		{Name: "mount_odd", RoleID: s("r"), SecretID: s("s"), Mount: "a/../b c", Steps: c("client"), Answers: []vtAnswer{login("tok-1", 3600)}},
		{Name: "files_trimmed_and_bytes", RoleID: s("\u00a0 role\xff\t\n"), SecretID: s("\r\n<secret>&\u2028"), Mount: "approle", Steps: c("client"), Answers: []vtAnswer{login("tok-1", 3600)}},
		{Name: "role_missing", SecretID: s("s"), Mount: "approle", Steps: []vaStep{{Op: "client"}, {Op: "do"}}},
		{Name: "secret_missing", RoleID: s("r"), Mount: "approle", Steps: []vaStep{{Op: "client"}, {Op: "do"}}},
		{Name: "role_empty", RoleID: s(" \n"), SecretID: s("s"), Mount: "approle", Steps: c("client")},
		{Name: "secret_empty", RoleID: s("r"), SecretID: s(""), Mount: "approle", Steps: c("client")},
	}
}

// vaRun runs a vaultAuth case: the files in a temp dir, the clock at
// 1_700_000_000 (advanced by the steps), "do" = rawSign's write.
func vaRun(t *testing.T, c vaCase) vaOut {
	t.Helper()
	srv := newVTServer(t, c.Answers)
	dir := t.TempDir()
	role, secret := filepath.Join(dir, "role-id"), filepath.Join(dir, "secret-id")
	for _, f := range []struct {
		p string
		v *string
	}{{role, c.RoleID}, {secret, c.SecretID}} {
		if f.v == nil {
			continue
		}
		b, _ := hex.DecodeString(*f.v)
		if err := os.WriteFile(f.p, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Unix(1_700_000_000, 0)
	a := newVaultAuth("http://"+srv.hostport, c.Mount, role, secret)
	a.now = func() time.Time { return now }
	out := vaOut{vaCase: c, Results: []vaStepOut{}, Requests: []vtRequest{}}
	sub := func(s string) string {
		return strings.ReplaceAll(strings.ReplaceAll(s, srv.hostport, "$HOSTPORT"), dir, "$DIR")
	}
	var logs bytes.Buffer
	flags, prefix := log.Flags(), log.Prefix()
	log.SetOutput(&logs)
	log.SetFlags(0)
	log.SetPrefix("")
	defer func() {
		log.SetOutput(os.Stderr)
		log.SetFlags(flags)
		log.SetPrefix(prefix)
	}()
	for _, st := range c.Steps {
		logs.Reset()
		var r vaStepOut
		var err error
		switch st.Op {
		case "advance":
			now = now.Add(time.Duration(st.Seconds) * time.Second)
		case "client", "client_force":
			var vc *vault.Client
			vc, err = a.client(st.Op == "client_force")
			if err == nil {
				r.Token = hexs(vc.Token())
			}
		case "do":
			err = a.do(func(vc *vault.Client) error {
				_, err := vc.Logical().Write("pki_int/sign/client-cert", map[string]any{"csr": "csr"})
				return err
			})
		default:
			t.Fatalf("%s: step %q", c.Name, st.Op)
		}
		if err != nil {
			r.IsErr = true
			r.Err = hexs(sub(err.Error()))
		}
		r.Logs = []string{}
		for _, l := range strings.SplitAfter(logs.String(), "\n") {
			if l != "" {
				r.Logs = append(r.Logs, hexs(sub(strings.TrimSuffix(l, "\n"))))
			}
		}
		out.Results = append(out.Results, r)
	}
	time.Sleep(20 * time.Millisecond)
	srv.close()
	srv.mu.Lock()
	defer srv.mu.Unlock()
	for _, p := range srv.problems {
		t.Errorf("%s: %s", c.Name, p)
	}
	if srv.next != len(c.Answers) {
		t.Errorf("%s: %d of %d answers used", c.Name, srv.next, len(c.Answers))
	}
	out.Requests = append(out.Requests, srv.reqs...)
	out.Conns = len(srv.conns)
	return out
}

func generateVaultTranscript(t *testing.T) {
	vtClearEnv(t)
	var calls []vtOut
	for _, c := range vtCalls() {
		calls = append(calls, vtRun(t, c))
	}
	var auth []vaOut
	for _, c := range vaCases() {
		auth = append(auth, vaRun(t, c))
	}
	writeVectors(t, "vault_transcript", map[string]any{
		"calls":                  calls,
		"auth":                   auth,
		"token_refresh_margin_s": strconv.Itoa(int(tokenRefreshMargin / time.Second)),
	})
}
