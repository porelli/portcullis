// oracle_ldap_test.go: the ldap_transcript generator (Task 9, ruling E6).
//
// enroll's LDAP reads (Config.getUser, Config.userGroups and
// Config.existingUser over go-ldap v3.4.15) against a recording loopback
// LDAP server. Each case records every request element as it reached the
// socket (the BER bytes), what the server wrote back after each one, how
// the connection ended, and what enroll got: the User (each field), the
// group names, or the error text (errors.Is errNoUser, the *opError
// status of existingUser).
//
// The server answers in one of two ways:
//   - "directory": an LLDAP-like directory (ldDirectory) answers bind and
//     search the way LLDAP v0.6.4 does (case-insensitive uid matches; a
//     member filter's uid value taken literally, never unescaped, and one
//     holding "=" matching nothing, as the pinned image answers; memberOf
//     on the user's entry, present even when empty, its values unescaped
//     cn=<group>,ou=groups,<base>; the requested attributes in order), so
//     the hostile usernames show the exact filters, DNs and escapes
//     go-ldap sends;
//   - "script": canned raw replies, one step per request (hostile and
//     malformed answers: result codes, controls, referrals, BER edge
//     cases, and seeded mutations of well-formed answers).
//
// Only loopback sockets (and one unix socket in a temp dir); no real LLDAP.
package main

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// ldIdle: the server closes a connection that sends nothing for this long
// (a client that ignored a reply and waits for another).
const ldIdle = time.Second

// ldSettle bounds how long ldServer.settle waits for a connection the
// client made to be accepted (the accept goroutine can lag far behind a
// client that connects and closes on its own; the wait ends as soon as
// it is accepted).
const ldSettle = 10 * time.Second

// ldStep is the server's answer to one request: raw elements written in
// order, then the connection closed or kept.
type ldStep struct {
	Reply []string `json:"reply"` // hex
	Close bool     `json:"close"`
}

type ldCase struct {
	Name      string   `json:"name"`
	Op        string   `json:"op"`   // get_user, user_groups, existing_user
	User      string   `json:"user"` // hex
	URL       string   `json:"url"`  // "$HOSTPORT" = the server, "$SOCK" = its unix socket, "$DEADPORT" = a closed port
	BaseDN    string   `json:"base_dn"`
	BindDN    string   `json:"bind_dn"`
	BindPW    string   `json:"bind_pw"` // hex (a test password)
	Directory bool     `json:"directory"`
	Script    []ldStep `json:"script"`
}

// ldConn is one connection as the server saw it.
type ldConn struct {
	Requests []string `json:"requests"` // hex of each request element
	Replies  []string `json:"replies"`  // hex of what was written after each
	// End: "eof" (the client closed), "close" (the script closed),
	// "idle" (closed after ldIdle without a request), "garbage" (an
	// element the server can't read).
	End string `json:"end"`
}

type ldUser struct {
	Username  string `json:"username"` // hex
	Email     string `json:"email"`
	FirstName string `json:"first_name"`
	LastName  string `json:"last_name"`
	DN        string `json:"dn"`
}

type ldResult struct {
	User   *ldUser  `json:"user"`
	Groups []string `json:"groups"` // hex; nil = not a user_groups success
	Err    string   `json:"err"`    // hex of err.Error()
	IsErr  bool     `json:"is_err"`
	NoUser bool     `json:"no_user"` // errors.Is(err, errNoUser)
	Status int      `json:"status"`  // existingUser's *opError status
}

type ldOut struct {
	ldCase
	Conns  []ldConn `json:"connections"`
	Result ldResult `json:"result"`
}

// ---- BER for the server side (definite lengths; go-ldap sends no other)

type ldElem struct {
	class, tag  int // class 0..3, tag number
	constructed bool
	content     []byte
	children    []ldElem
}

// ldReadElem reads one element from r: its raw bytes. A short read is
// io.ErrUnexpectedEOF, an unreadable header an error.
func ldReadElem(r *bufio.Reader) ([]byte, error) {
	var raw []byte
	b, err := r.ReadByte()
	if err != nil {
		return nil, err
	}
	raw = append(raw, b)
	if b&0x1f == 0x1f {
		for {
			c, err := r.ReadByte()
			if err != nil {
				return nil, io.ErrUnexpectedEOF
			}
			raw = append(raw, c)
			if c&0x80 == 0 {
				break
			}
		}
	}
	l, err := r.ReadByte()
	if err != nil {
		return nil, io.ErrUnexpectedEOF
	}
	raw = append(raw, l)
	n := int(l)
	if l&0x80 != 0 {
		k := int(l & 0x7f)
		if k == 0 || k > 4 {
			return nil, fmt.Errorf("length form %#x", l)
		}
		n = 0
		for i := 0; i < k; i++ {
			c, err := r.ReadByte()
			if err != nil {
				return nil, io.ErrUnexpectedEOF
			}
			raw = append(raw, c)
			n = n<<8 | int(c)
		}
	}
	content := make([]byte, n)
	if _, err := io.ReadFull(r, content); err != nil {
		return nil, io.ErrUnexpectedEOF
	}
	return append(raw, content...), nil
}

// ldParse decodes one element (and its children) from b.
func ldParse(b []byte) (ldElem, []byte, error) {
	if len(b) < 2 {
		return ldElem{}, nil, errors.New("short")
	}
	e := ldElem{class: int(b[0] >> 6), constructed: b[0]&0x20 != 0, tag: int(b[0] & 0x1f)}
	i := 1
	if e.tag == 0x1f {
		e.tag = 0
		for {
			if i >= len(b) {
				return ldElem{}, nil, errors.New("short tag")
			}
			c := b[i]
			i++
			e.tag = e.tag<<7 | int(c&0x7f)
			if c&0x80 == 0 {
				break
			}
		}
	}
	if i >= len(b) {
		return ldElem{}, nil, errors.New("short length")
	}
	n := int(b[i])
	i++
	if n&0x80 != 0 {
		k := n & 0x7f
		n = 0
		for ; k > 0; k-- {
			if i >= len(b) {
				return ldElem{}, nil, errors.New("short length")
			}
			n = n<<8 | int(b[i])
			i++
		}
	}
	if i+n > len(b) {
		return ldElem{}, nil, errors.New("short content")
	}
	e.content = b[i : i+n]
	if e.constructed {
		rest := e.content
		for len(rest) > 0 {
			c, r, err := ldParse(rest)
			if err != nil {
				return ldElem{}, nil, err
			}
			e.children = append(e.children, c)
			rest = r
		}
	}
	return e, b[i+n:], nil
}

// ldTLV encodes one element with a minimal definite length.
func ldTLV(id byte, content ...[]byte) []byte {
	body := bytes.Join(content, nil)
	out := []byte{id}
	switch n := len(body); {
	case n < 0x80:
		out = append(out, byte(n))
	case n < 0x100:
		out = append(out, 0x81, byte(n))
	case n < 0x10000:
		out = append(out, 0x82, byte(n>>8), byte(n))
	default:
		out = append(out, 0x83, byte(n>>16), byte(n>>8), byte(n))
	}
	return append(out, body...)
}

func ldInt(id byte, v int64) []byte {
	var b []byte
	for {
		b = append([]byte{byte(v)}, b...)
		if (v < 0x80 && v >= -0x80) || len(b) == 8 {
			break
		}
		v >>= 8
	}
	return ldTLV(id, b)
}

func ldOct(s string) []byte    { return ldTLV(0x04, []byte(s)) }
func ldSeq(c ...[]byte) []byte { return ldTLV(0x30, c...) }
func ldSet(c ...[]byte) []byte { return ldTLV(0x31, c...) }
func ldMsg(id int64, c ...[]byte) []byte {
	return ldSeq(append([][]byte{ldInt(0x02, id)}, c...)...)
}
func ldResultOp(app byte, code int64, matched, diag string, extra ...[]byte) []byte {
	return ldTLV(0x60|app, append([][]byte{ldInt(0x0a, code), ldOct(matched), ldOct(diag)}, extra...)...)
}
func ldBindResp(id, code int64, diag string, extra ...[]byte) []byte {
	return ldMsg(id, ldResultOp(1, code, "", diag, extra...))
}
func ldDone(id, code int64, matched, diag string, extra ...[]byte) []byte {
	return ldMsg(id, ldResultOp(5, code, matched, diag, extra...))
}
func ldAttr(name string, vals ...string) []byte {
	var vs [][]byte
	for _, v := range vals {
		vs = append(vs, ldOct(v))
	}
	return ldSeq(ldOct(name), ldSet(vs...))
}
func ldEntry(id int64, dn string, attrs ...[]byte) []byte {
	return ldMsg(id, ldTLV(0x64, ldOct(dn), ldSeq(attrs...)))
}
func ldRef(id int64, uris ...string) []byte {
	var us [][]byte
	for _, u := range uris {
		us = append(us, ldOct(u))
	}
	return ldMsg(id, ldTLV(0x73, us...))
}

// ldControls: the envelope's [0] Controls.
func ldControls(c ...[]byte) []byte { return ldTLV(0xa0, c...) }
func ldControl(oid string, rest ...[]byte) []byte {
	return ldSeq(append([][]byte{ldOct(oid)}, rest...)...)
}

// ---- the LLDAP-like directory

type ldPerson struct {
	uid, mail, givenName, sn string
}

var ldPeople = []ldPerson{
	{"bob", "bob@example.com", "Bob", "Builder"},
	{"alice", "alice@example.com", "Alice", "Liddell"},
	{"admin", "admin@example.com", "", ""},
	{"carol", "", "", ""},
	{"*", "star@example.com", "Star", ""},
	{"(", "", "", ""},
	{")", "", "", ""},
	{"\\", "", "", ""},
	{"a\x00b", "", "", ""},
	{",", "", "", ""},
	{"+", "", "", ""},
	{"=", "", "", ""},
	{"é", "e@example.com", "É", "Ü"},
	{"ad,min", "", "", ""},
	{"ad+min", "", "", ""},
	{"#bob", "", "", ""},
	{" bob", "", "", ""},
	{"x\"y<z>;", "", "", ""},
	{"a=b", "", "", ""},
	{"a,b", "", "", ""},
	{"a+b", "", "", ""},
	{"a\\b", "", "", ""},
	{"#a", "", "", ""},
	{"a\"b", "", "", ""},
	{"a;b", "", "", ""},
}

var ldGroups = []struct {
	cn      string
	members []string
}{
	{"lldap_admin", []string{"admin", "ad,min", "a=b", "a,b", "a+b", "a\\b", "#a", "a\"b", "a;b"}},
	{"staff", []string{"bob", "alice", "*", "(", ")", "\\", "a\x00b", ",", "+", "=", "é", "ad+min", "#bob", " bob", "x\"y<z>;"}},
	{"devs", []string{"bob", "*"}},
	{"lldap_password_manager", []string{"ad+min"}},
}

// ldAnswer is the directory's reply to one request element.
func ldAnswer(raw []byte, bindDN, bindPW, base string) []byte {
	m, _, err := ldParse(raw)
	if err != nil || len(m.children) < 2 {
		return nil
	}
	idv := m.children[0].content
	var id int64
	for _, c := range idv {
		id = id<<8 | int64(c)
	}
	op := m.children[1]
	switch {
	case op.class == 1 && op.tag == 0 && len(op.children) == 3: // bind
		dn := string(op.children[1].content)
		pw := string(op.children[2].content)
		if strings.EqualFold(dn, bindDN) && pw == bindPW {
			return ldBindResp(id, 0, "")
		}
		return ldBindResp(id, 49, "Invalid credentials")
	case op.class == 1 && op.tag == 2: // unbind
		return nil
	case op.class == 1 && op.tag == 3 && len(op.children) == 8: // search
		sbase := string(op.children[0].content)
		f := op.children[6]
		var attrs []string
		for _, a := range op.children[7].children {
			attrs = append(attrs, string(a.content))
		}
		if f.class != 2 || f.tag != 3 || len(f.children) != 2 {
			return ldDone(id, 53, "", "unsupported filter")
		}
		fattr, fval := string(f.children[0].content), string(f.children[1].content)
		var out []byte
		switch {
		case strings.EqualFold(sbase, "ou=people,"+base) && strings.EqualFold(fattr, "uid"):
			for _, p := range ldPeople {
				if !strings.EqualFold(p.uid, fval) {
					continue
				}
				var as [][]byte
				for _, a := range attrs {
					if strings.EqualFold(a, "memberOf") {
						var of []string
						for _, g := range ldGroups {
							for _, mb := range g.members {
								if strings.EqualFold(mb, p.uid) {
									of = append(of, "cn="+g.cn+",ou=groups,"+base)
								}
							}
						}
						as = append(as, ldAttr(a, of...))
						continue
					}
					var v string
					switch strings.ToLower(a) {
					case "uid":
						v = p.uid
					case "mail":
						v = p.mail
					case "givenname":
						v = p.givenName
					case "sn":
						v = p.sn
					}
					if v != "" {
						as = append(as, ldAttr(a, v))
					}
				}
				out = append(out, ldEntry(id, "uid="+p.uid+",ou=people,"+base, as...)...)
			}
		case strings.EqualFold(sbase, "ou=groups,"+base) && strings.EqualFold(fattr, "member"):
			suffix := ",ou=people," + base
			uid := ""
			ok := len(fval) > len(suffix)+4 && strings.EqualFold(fval[:4], "uid=") &&
				strings.EqualFold(fval[len(fval)-len(suffix):], suffix)
			if ok {
				// LLDAP v0.6.4: the value as written, never unescaped; one
				// holding "=" matches nothing (both seen on the pinned
				// image: the member search of a DN-special uid is empty).
				uid = fval[4 : len(fval)-len(suffix)]
				ok = !strings.Contains(uid, "=")
			}
			for _, g := range ldGroups {
				member := false
				for _, mb := range g.members {
					if ok && strings.EqualFold(mb, uid) {
						member = true
					}
				}
				if member {
					out = append(out, ldEntry(id, "cn="+g.cn+",ou=groups,"+base, ldAttr("cn", g.cn))...)
				}
			}
		default:
			return ldDone(id, 32, "", "No such object")
		}
		return append(out, ldDone(id, 0, "", "")...)
	}
	return nil
}

// ---- the recording server

type ldServer struct {
	ln      net.Listener
	addr    string
	mu      sync.Mutex
	conns   []*ldConn
	clients []string // the client ends' host:port, for scrubbing
	wg      sync.WaitGroup
	// accepted gets one token per accepted connection (settle).
	accepted chan struct{}
}

func newLDServer(t *testing.T, network, addr string, c ldCase) *ldServer {
	t.Helper()
	ln, err := net.Listen(network, addr)
	if err != nil {
		preconditionSkip(t, "ldap_transcript: listen: %v", err)
	}
	s := &ldServer{ln: ln, addr: ln.Addr().String(), accepted: make(chan struct{}, 64)}
	pw, _ := hex.DecodeString(c.BindPW)
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			rec := &ldConn{Requests: []string{}, Replies: []string{}}
			s.mu.Lock()
			s.conns = append(s.conns, rec)
			s.clients = append(s.clients, conn.RemoteAddr().String())
			s.mu.Unlock()
			select {
			case s.accepted <- struct{}{}:
			default:
			}
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				s.serve(conn, rec, c, string(pw))
			}()
		}
	}()
	return s
}

func (s *ldServer) serve(conn net.Conn, rec *ldConn, c ldCase, pw string) {
	defer conn.Close()
	br := bufio.NewReader(conn)
	end := func(e string) {
		s.mu.Lock()
		rec.End = e
		s.mu.Unlock()
	}
	for i := 0; ; i++ {
		conn.SetReadDeadline(time.Now().Add(ldIdle))
		raw, err := ldReadElem(br)
		if err != nil {
			var ne net.Error
			switch {
			case errors.As(err, &ne) && ne.Timeout():
				end("idle")
			case err == io.EOF:
				end("eof")
			default:
				end("garbage")
			}
			return
		}
		var reply []byte
		closeAfter := false
		if c.Directory {
			reply = ldAnswer(raw, c.BindDN, pw, c.BaseDN)
		} else if i < len(c.Script) {
			for _, h := range c.Script[i].Reply {
				b, _ := hex.DecodeString(h)
				reply = append(reply, b...)
			}
			closeAfter = c.Script[i].Close
		} else {
			closeAfter = true
		}
		s.mu.Lock()
		rec.Requests = append(rec.Requests, hex.EncodeToString(raw))
		rec.Replies = append(rec.Replies, hex.EncodeToString(reply))
		s.mu.Unlock()
		if len(reply) > 0 {
			if _, err := conn.Write(reply); err != nil {
				end("garbage")
				return
			}
		}
		if closeAfter {
			end("close")
			return
		}
	}
}

// settle waits until want connections were accepted. A client that
// connects and closes without a request (Bind's empty-password refusal:
// dir_empty_password) never waits for the server, so without it close()
// could shut the listener while that connection still sat in the accept
// queue and record no connection at all: the transcript then depended on
// how soon the accept goroutine ran (CI run 51156106277). want comes from
// what the client did, not from what the server saw (ldWantConns).
func (s *ldServer) settle(t *testing.T, name string, want int) {
	t.Helper()
	deadline := time.NewTimer(ldSettle)
	defer deadline.Stop()
	for n := 0; n < want; n++ {
		select {
		case <-s.accepted:
		case <-deadline.C:
			t.Fatalf("ldap_transcript: %s: %d of the client's %d connection(s) accepted after %v", name, n, want, ldSettle)
		}
	}
}

func (s *ldServer) close() []ldConn {
	s.ln.Close()
	s.wg.Wait()
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []ldConn{}
	for _, c := range s.conns {
		out = append(out, *c)
	}
	return out
}

// scrub puts the placeholders back into an error text.
func (s *ldServer) scrub(b []byte, sock string) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.clients {
		if c != "" && c != "@" {
			b = bytes.ReplaceAll(b, []byte(c), []byte("$CLIENT"))
		}
	}
	if sock != "" {
		b = bytes.ReplaceAll(b, []byte(sock), []byte("$SOCK"))
	}
	return bytes.ReplaceAll(b, []byte(s.addr), []byte("$HOSTPORT"))
}

// ldDeadPort: a loopback port nothing listens on.
func ldDeadPort(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		preconditionSkip(t, "ldap_transcript: listen: %v", err)
	}
	a := ln.Addr().String()
	ln.Close()
	return a
}

func ldRun(t *testing.T, c ldCase) ldOut {
	t.Helper()
	var srv *ldServer
	sock, dead := "", ""
	url := c.URL
	switch {
	case strings.Contains(url, "$SOCK"):
		dir, err := os.MkdirTemp("", "ldt")
		if err != nil {
			preconditionSkip(t, "ldap_transcript: temp dir: %v", err)
		}
		defer os.RemoveAll(dir)
		sock = filepath.Join(dir, "s")
		srv = newLDServer(t, "unix", sock, c)
		url = strings.ReplaceAll(url, "$SOCK", strings.ReplaceAll(sock, "/", "%2F"))
	case strings.Contains(url, "$NOSOCK"):
		dir, err := os.MkdirTemp("", "ldt")
		if err != nil {
			preconditionSkip(t, "ldap_transcript: temp dir: %v", err)
		}
		defer os.RemoveAll(dir)
		sock = filepath.Join(dir, "s")
		srv = newLDServer(t, "tcp", "127.0.0.1:0", c)
		url = strings.ReplaceAll(url, "$NOSOCK", strings.ReplaceAll(sock, "/", "%2F"))
	default:
		srv = newLDServer(t, "tcp", "127.0.0.1:0", c)
		if strings.Contains(url, "$DEADPORT") {
			dead = ldDeadPort(t)
			url = strings.ReplaceAll(url, "$DEADPORT", dead)
		}
		url = strings.ReplaceAll(url, "$HOSTPORT", srv.addr)
	}
	pw, _ := hex.DecodeString(c.BindPW)
	user, _ := hex.DecodeString(c.User)
	cfg := Config{LDAPUrl: url, LDAPBaseDN: c.BaseDN, LDAPBindDN: c.BindDN, LDAPBindPass: string(pw)}
	var r ldResult
	setErr := func(err error) {
		r.IsErr = true
		r.Err = hex.EncodeToString([]byte(err.Error()))
		r.NoUser = errors.Is(err, errNoUser)
		var oe *opError
		if errors.As(err, &oe) {
			r.Status = oe.status
		}
	}
	userOf := func(u *User) *ldUser {
		return &ldUser{Username: hexs(u.Username), Email: hexs(u.Email), FirstName: hexs(u.FirstName),
			LastName: hexs(u.LastName), DN: hexs(u.DN)}
	}
	switch c.Op {
	case "get_user":
		u, err := cfg.getUser(string(user))
		if err != nil {
			setErr(err)
		} else {
			r.User = userOf(u)
		}
	case "existing_user":
		u, err := cfg.existingUser(string(user))
		if err != nil {
			setErr(err)
		} else {
			r.User = userOf(u)
		}
	case "user_groups":
		g, err := cfg.userGroups(string(user))
		if err != nil {
			setErr(err)
		} else {
			r.Groups = []string{}
			for _, x := range g {
				r.Groups = append(r.Groups, hexs(x))
			}
		}
	default:
		t.Fatalf("%s: op %q", c.Name, c.Op)
	}
	srv.settle(t, c.Name, ldWantConns(c, r))
	conns := srv.close()
	if r.Err != "" {
		e, _ := hex.DecodeString(r.Err)
		e = srv.scrub(e, sock)
		if dead != "" {
			// The dead port's address is in the dial error, and a udp
			// socket's own address in cldap's read error.
			e = []byte(scrubDead(string(e), dead))
		}
		r.Err = hex.EncodeToString(e)
	}
	return ldOut{ldCase: c, Conns: conns, Result: r}
}

// ldWantConns: how many connections the client opened to the case's
// server: one when the URL names it ($HOSTPORT or $SOCK; enroll dials once
// per call and go-ldap never redials) and the call got past the dial
// (ldapConn's "ldap dial: " prefix), else none.
func ldWantConns(c ldCase, r ldResult) int {
	if !strings.Contains(c.URL, "$HOSTPORT") && !strings.Contains(c.URL, "$SOCK") {
		return 0
	}
	if r.IsErr {
		e, _ := hex.DecodeString(r.Err)
		if strings.HasPrefix(string(e), "ldap dial: ") {
			return 0
		}
	}
	return 1
}

// scrubDead replaces the dead port's address with $DEADPORT and any other
// 127.0.0.1:<port> (a udp client socket) with $CLIENT.
func scrubDead(s, dead string) string {
	const p = "127.0.0.1:"
	var out strings.Builder
	for {
		i := strings.Index(s, p)
		if i < 0 {
			out.WriteString(s)
			return out.String()
		}
		j := i + len(p)
		for j < len(s) && s[j] >= '0' && s[j] <= '9' {
			j++
		}
		out.WriteString(s[:i])
		if s[i:j] == dead {
			out.WriteString("$DEADPORT")
		} else {
			out.WriteString("$CLIENT")
		}
		s = s[j:]
	}
}

// ---- the cases

const (
	ldBase   = "dc=portcullis,dc=local"
	ldBindDN = "uid=admin,ou=people,dc=portcullis,dc=local"
	ldBindPW = "fake-bind-password-for-vectors"
)

// ldHostile: the usernames the brief pins, and their neighbours.
var ldHostile = []string{
	"bob", "BOB", "Bob", "alice", "carol", "nobody", "admin",
	"*", "(", ")", "\\", "\x00", "a\x00b", ",", "+", "=",
	"é", "É", "İ", "ß", "😀", "x\ufffdy",
	"*)(uid=*", "*)(|(uid=*", "admin)(uid=*", "bob)(cn=*", "\\2a", "\\00", "a\\",
	" bob", "bob ", " ", "  ", "#bob", "b#ob", "\"bob\"", "<bob>", "bob;x", "x\"y<z>;",
	"uid=bob,ou=people", "ad,min", "ad+min", "a\nb", "a\rb", "",
	strings.Repeat("a", 300),
	// Task 9b: the protected-group fail-open names (each in lldap_admin,
	// found only through memberOf) and an invalid UTF-8 name (EscapeDN's
	// U+FFFD). Appended so the earlier cases keep their names.
	"a=b", "a,b", "a+b", "a\\b", "#a", "a\"b", "a;b", "a\xffb",
}

func ldDirCase(name, op, user string) ldCase {
	return ldCase{Name: name, Op: op, User: hexs(user), URL: "ldap://$HOSTPORT", BaseDN: ldBase,
		BindDN: ldBindDN, BindPW: hexs(ldBindPW), Directory: true, Script: []ldStep{}}
}

func ldScriptCase(name, op, user string, steps ...ldStep) ldCase {
	if steps == nil {
		steps = []ldStep{}
	}
	return ldCase{Name: name, Op: op, User: hexs(user), URL: "ldap://$HOSTPORT", BaseDN: ldBase,
		BindDN: ldBindDN, BindPW: hexs(ldBindPW), Script: steps}
}

func step(close bool, replies ...[]byte) ldStep {
	s := ldStep{Reply: []string{}, Close: close}
	for _, r := range replies {
		s.Reply = append(s.Reply, hex.EncodeToString(r))
	}
	return s
}

var (
	ldBindOK = ldBindResp(1, 0, "")
	ldBobDN  = "uid=bob,ou=people," + ldBase
	ldBob    = ldEntry(2, ldBobDN, ldAttr("uid", "bob"), ldAttr("mail", "bob@example.com"),
		ldAttr("givenName", "Bob"), ldAttr("sn", "Builder"))
	ldDone0 = ldDone(2, 0, "", "")
)

// ldSearchCase: bind OK, then the search answered with replies (closed).
func ldSearchCase(name, op string, replies ...[]byte) ldCase {
	return ldScriptCase(name, op, "bob", step(false, ldBindOK), step(true, replies...))
}

// ldBindCase: the bind answered with replies; a search (if the bind
// passes) gets bob and the done.
func ldBindCase(name string, close bool, replies ...[]byte) ldCase {
	return ldScriptCase(name, "get_user", "bob", step(close, replies...), step(true, ldBob, ldDone0))
}

// ldGroupsCase: userGroups's two searches. Bind OK; the member search
// answered with replies (the connection closed after them when close);
// then the user's own entry (message 3) with memberOf, given by of (nil =
// bob in staff).
func ldGroupsCase(name string, close bool, of [][]byte, replies ...[]byte) ldCase {
	if of == nil {
		of = [][]byte{ldEntry(3, ldBobDN, ldAttr("memberOf", "cn=staff,ou=groups,"+ldBase)), ldDone(3, 0, "", "")}
	}
	return ldScriptCase(name, "user_groups", "bob", step(false, ldBindOK), step(close, replies...), step(true, of...))
}

func ldCases(rnd *rand.Rand) []ldCase {
	var cs []ldCase
	for i, u := range ldHostile {
		for _, op := range []string{"get_user", "user_groups", "existing_user"} {
			cs = append(cs, ldDirCase(fmt.Sprintf("dir_%s_%02d", op, i), op, u))
		}
	}
	// Directory variants: configuration shapes.
	for i, b := range []string{"dc=Portcullis,dc=LOCAL", "o=a(b)*\\,dc=x", "dc=é,dc=local", "dc=x,dc=" + strings.Repeat("y", 200), "dc=portcullis, dc=local"} {
		for _, op := range []string{"get_user", "user_groups"} {
			c := ldDirCase(fmt.Sprintf("dir_base_%s_%d", op, i), op, "bob")
			c.BaseDN = b
			c.BindDN = "uid=admin,ou=people," + b
			cs = append(cs, c)
		}
	}
	wrongPW := ldDirCase("dir_wrong_password", "get_user", "bob")
	wrongPW.BindPW = hexs("not-the-password")
	cs = append(cs, wrongPW)
	emptyPW := ldDirCase("dir_empty_password", "get_user", "bob")
	emptyPW.BindPW = ""
	cs = append(cs, emptyPW)
	upperDN := ldDirCase("dir_bind_dn_case", "user_groups", "bob")
	upperDN.BindDN = "UID=Admin,OU=People,DC=portcullis,DC=local"
	cs = append(cs, upperDN)
	for i, u := range []string{"ldap://$HOSTPORT/", "ldap://$HOSTPORT/ou=x?uid", "LDAP://$HOSTPORT", "ldap://$DEADPORT",
		"ldaps://$DEADPORT", "cldap://$DEADPORT", "foo://$HOSTPORT", "ldapi://$SOCK", "ldapi://$NOSOCK",
		"ldap://127.0.0.1", "$HOSTPORT", "ldap:///x"} {
		c := ldDirCase(fmt.Sprintf("dir_url_%d", i), "get_user", "bob")
		c.URL = u
		cs = append(cs, c)
	}

	// Bind replies.
	cs = append(cs,
		ldBindCase("bind_invalid_credentials", false, ldBindResp(1, 49, "invalid credentials")),
		ldBindCase("bind_unknown_code", false, ldBindResp(1, 99, "x")),
		ldBindCase("bind_code_4096", false, ldBindResp(1, 4096, "")),
		ldBindCase("bind_code_out_of_range", false, ldBindResp(1, 70000, "")),
		ldBindCase("bind_code_negative", false, ldBindResp(1, -1, "")),
		ldBindCase("bind_code_huge", false, ldMsg(1, ldTLV(0x61, ldTLV(0x0a, bytes.Repeat([]byte{1}, 9)), ldOct(""), ldOct("")))),
		ldBindCase("bind_code_as_integer", false, ldMsg(1, ldTLV(0x61, ldInt(0x02, 0), ldOct(""), ldOct("")))),
		ldBindCase("bind_code_as_octet", false, ldMsg(1, ldTLV(0x61, ldOct("0"), ldOct(""), ldOct("")))),
		ldBindCase("bind_code_high_tag_258", false, ldMsg(1, ldTLV(0x61, []byte{0x1f, 0x82, 0x02, 0x01, 0x00}, ldOct(""), ldOct("")))),
		ldBindCase("bind_code_context_10", false, ldMsg(1, ldTLV(0x61, ldInt(0x8a, 49), ldOct(""), ldOct("x")))),
		ldBindCase("bind_matched_context4", false, ldMsg(1, ldTLV(0x61, ldInt(0x0a, 49), ldTLV(0x84, []byte("m")), ldOct("d")))),
		ldBindCase("bind_diag_context4", false, ldMsg(1, ldTLV(0x61, ldInt(0x0a, 49), ldOct("m"), ldTLV(0x84, []byte("d"))))),
		ldBindCase("bind_diag_high_tag_260", false, ldMsg(1, ldTLV(0x61, ldInt(0x0a, 49), ldOct("m"), []byte{0x1f, 0x82, 0x04, 0x01, 0x64}))),
		ldBindCase("bind_diag_integer", false, ldMsg(1, ldTLV(0x61, ldInt(0x0a, 49), ldOct("m"), ldInt(0x02, 5)))),
		ldBindCase("bind_two_children", false, ldMsg(1, ldTLV(0x61, ldInt(0x0a, 0), ldOct("")))),
		ldBindCase("bind_primitive_op", false, ldMsg(1, ldTLV(0x41, []byte{0}))),
		ldBindCase("bind_no_op", false, ldSeq(ldInt(0x02, 1))),
		ldBindCase("bind_answered_by_done", false, ldDone(1, 0, "", "")),
		ldBindCase("bind_answered_by_entry", false, ldEntry(1, "x")),
		ldBindCase("bind_context_class_op", false, ldMsg(1, ldTLV(0xa1, ldInt(0x0a, 0), ldOct(""), ldOct("")))),
		ldBindCase("bind_four_children", false, ldMsg(1, ldTLV(0x61, ldInt(0x0a, 0), ldOct(""), ldOct(""), ldTLV(0x87, []byte("x"))))),
		ldBindCase("bind_wrong_msgid_then_close", true, ldBindResp(7, 0, "")),
		ldBindCase("bind_wrong_msgid_then_right", false, ldBindResp(7, 49, "no"), ldBindResp(1, 0, "")),
		ldBindCase("bind_msgid_zero_then_close", true, ldMsg(0, ldTLV(0x78, ldInt(0x0a, 52), ldOct(""), ldOct("bye"), ldTLV(0x8a, []byte("1.3.6.1.4.1.1466.20036"))))),
		ldBindCase("bind_msgid_enumerated", false, ldSeq(ldInt(0x0a, 1), ldResultOp(1, 0, "", ""))),
		ldBindCase("bind_msgid_octet_then_close", true, ldSeq(ldOct("1"), ldResultOp(1, 0, "", ""))),
		ldBindCase("bind_msgid_9_bytes_then_close", true, ldSeq(ldTLV(0x02, []byte{0, 0, 0, 0, 0, 0, 0, 0, 1}), ldResultOp(1, 0, "", ""))),
		ldBindCase("bind_msgid_257_then_close", true, ldSeq(ldInt(0x02, 257), ldResultOp(1, 0, "", ""))),
		ldBindCase("bind_eof", true),
		ldBindCase("bind_partial_then_close", true, ldBindOK[:5]),
		ldBindCase("bind_trailing_bytes", false, ldBindOK, []byte{0x30}),
		ldBindCase("bind_not_a_sequence", false, ldTLV(0x31, ldInt(0x02, 1), ldResultOp(1, 0, "", ""))),
		ldBindCase("bind_app_envelope", false, ldTLV(0x70, ldInt(0x02, 1), ldResultOp(1, 0, "", ""))),
		ldBindCase("bind_primitive_envelope_then_close", true, ldTLV(0x10, []byte{2, 1, 1})),
		ldBindCase("bind_length_ff_then_close", true, []byte{0x30, 0xff}),
		ldBindCase("bind_length_long_9_then_close", true, []byte{0x30, 0x89, 0, 0, 0, 0, 0, 0, 0, 0, 1}),
		ldBindCase("bind_length_long_8_huge_then_close", true, []byte{0x30, 0x88, 0x80, 0, 0, 0, 0, 0, 0, 0}),
		ldBindCase("bind_length_over_max_then_close", true, []byte{0x30, 0x84, 0x80, 0, 0, 0}),
		ldBindCase("bind_high_tag_zero_then_close", true, []byte{0x3f, 0x80, 0x01, 0x00}),
		ldBindCase("bind_high_tag_overflow_then_close", true, []byte{0x3f, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x01, 0x00}),
		ldBindCase("bind_indefinite", false, append(append([]byte{0x30, 0x80}, ldInt(0x02, 1)...), append(ldResultOp(1, 0, "", ""), 0, 0)...)),
		ldBindCase("bind_indefinite_primitive_then_close", true, []byte{0x04, 0x80, 0, 0}),
		ldBindCase("bind_eoc_in_definite_then_close", true, ldSeq(ldInt(0x02, 1), []byte{0, 0}, ldResultOp(1, 0, "", ""))),
		ldBindCase("bind_child_overrun_then_close", true, append([]byte{0x30, 0x03}, append(ldInt(0x02, 1), ldResultOp(1, 0, "", "")...)...)),
		ldBindCase("bind_nesting_999", false, ldNest(999, ldBindOK)),
		ldBindCase("bind_nesting_1000_then_close", true, ldNest(1000, ldBindOK)),
		ldBindCase("bind_utf8_invalid_then_close", true, ldBindResp(1, 49, "", ldTLV(0x0c, []byte{0xff}))),
		ldBindCase("bind_utf8_valid_extra", false, ldBindResp(1, 0, "", ldTLV(0x0c, []byte("ok")))),
	)
	// Bind replies with controls.
	ctl := func(name string, c ...[]byte) ldCase {
		return ldBindCase("bind_ctl_"+name, false, ldMsg(1, ldResultOp(1, 0, "", ""), ldControls(c...)))
	}
	paging := func(size int64, cookie string) []byte { return ldOct(string(ldSeq(ldInt(0x02, size), ldOct(cookie)))) }
	cs = append(cs,
		ctl("none"),
		ctl("unknown_type", ldControl("1.2.3.4")),
		ctl("unknown_with_value", ldControl("1.2.3.4", ldOct("v"))),
		ctl("unknown_with_crit_value", ldControl("1.2.3.4", ldTLV(0x01, []byte{0xff}), ldOct("v"))),
		ctl("unknown_value_integer", ldControl("1.2.3.4", ldInt(0x02, 3))),
		ctl("unknown_value_context", ldControl("1.2.3.4", ldTLV(0x80, []byte("raw")))),
		ctl("unknown_value_constructed", ldControl("1.2.3.4", ldSeq(ldOct("a")))),
		ctl("crit_integer", ldControl("1.2.3.4", ldInt(0x02, 1), ldOct("v"))),
		ctl("crit_bool_alone", ldControl("1.2.3.4", ldTLV(0x01, []byte{0}))),
		ctl("crit_bool_empty", ldControl("1.2.3.4", ldTLV(0x01, nil))),
		ctl("four_children", ldControl("1.2.3.4", ldTLV(0x01, []byte{0}), ldOct("a"), ldOct("b"))),
		ctl("empty_control", ldSeq()),
		ctl("type_integer", ldSeq(ldInt(0x02, 5))),
		ctl("type_context", ldSeq(ldTLV(0x80, []byte("1.2.840.113556.1.4.319")))),
		ctl("type_context_constructed", ldSeq(ldTLV(0xa0))),
		ctl("type_oid", ldSeq(ldTLV(0x06, []byte{0x2a, 0x03}))),
		ctl("paging_ok", ldControl("1.2.840.113556.1.4.319", paging(5, "ck"))),
		ctl("paging_missing_value", ldControl("1.2.840.113556.1.4.319")),
		ctl("paging_bad_ber", ldControl("1.2.840.113556.1.4.319", ldOct("\x30\x05\x02"))),
		ctl("paging_empty_seq", ldControl("1.2.840.113556.1.4.319", ldOct(string(ldSeq())))),
		ctl("paging_size_octet", ldControl("1.2.840.113556.1.4.319", ldOct(string(ldSeq(ldOct("5"), ldOct("c")))))),
		ctl("paging_one_child", ldControl("1.2.840.113556.1.4.319", ldOct(string(ldSeq(ldInt(0x02, 5)))))),
		ctl("paging_constructed_value", ldControl("1.2.840.113556.1.4.319", ldSeq(ldSeq(ldInt(0x02, 5), ldOct("c"))))),
		ctl("paging_context_value", ldControl("1.2.840.113556.1.4.319", ldTLV(0x80, ldSeq(ldInt(0x02, 5), ldOct("c"))))),
		ctl("paging_crit", ldControl("1.2.840.113556.1.4.319", ldTLV(0x01, []byte{0xff}), paging(1, ""))),
		ctl("paging_twice", ldControl("1.2.840.113556.1.4.319", paging(1, "a")), ldControl("1.2.840.113556.1.4.319", paging(2, "b"))),
		ctl("behera_ok", ldControl("1.3.6.1.4.1.42.2.27.8.5.1", ldOct(string(ldSeq(ldTLV(0xa0, ldTLV(0x80, []byte{1, 0})), ldTLV(0x81, []byte{2})))))),
		ctl("behera_grace", ldControl("1.3.6.1.4.1.42.2.27.8.5.1", ldOct(string(ldSeq(ldTLV(0xa0, ldTLV(0x81, []byte{3}))))))),
		ctl("behera_error_9", ldControl("1.3.6.1.4.1.42.2.27.8.5.1", ldOct(string(ldSeq(ldTLV(0x81, []byte{9})))))),
		ctl("behera_error_two_bytes", ldControl("1.3.6.1.4.1.42.2.27.8.5.1", ldOct(string(ldSeq(ldTLV(0x81, []byte{0, 1})))))),
		ctl("behera_warning_empty", ldControl("1.3.6.1.4.1.42.2.27.8.5.1", ldOct(string(ldSeq(ldTLV(0xa0)))))),
		ctl("behera_warning_big", ldControl("1.3.6.1.4.1.42.2.27.8.5.1", ldOct(string(ldSeq(ldTLV(0xa0, ldTLV(0x80, bytes.Repeat([]byte{1}, 9)))))))),
		ctl("behera_missing", ldControl("1.3.6.1.4.1.42.2.27.8.5.1")),
		ctl("behera_bad_ber", ldControl("1.3.6.1.4.1.42.2.27.8.5.1", ldOct("\xff"))),
		ctl("behera_not_seq", ldControl("1.3.6.1.4.1.42.2.27.8.5.1", ldOct(string(ldInt(0x02, 1))))),
		ctl("behera_empty_value", ldControl("1.3.6.1.4.1.42.2.27.8.5.1", ldOct(""))),
		ctl("vchu_must_change", ldControl("2.16.840.1.113730.3.4.4")),
		ctl("vchu_warning_ok", ldControl("2.16.840.1.113730.3.4.5", ldOct("300"))),
		ctl("vchu_warning_bad", ldControl("2.16.840.1.113730.3.4.5", ldOct("3x"))),
		ctl("vchu_warning_missing", ldControl("2.16.840.1.113730.3.4.5")),
		ctl("vchu_warning_empty", ldControl("2.16.840.1.113730.3.4.5", ldOct(""))),
		ctl("manage_dsa_it", ldControl("2.16.840.1.113730.3.4.2", ldTLV(0x01, []byte{1}))),
		ctl("ms_notification", ldControl("1.2.840.113556.1.4.528")),
		ctl("ms_show_deleted", ldControl("1.2.840.113556.1.4.417")),
		ctl("ms_server_link_ttl", ldControl("1.2.840.113556.1.4.2309")),
		ctl("subtree_delete", ldControl("1.2.840.113556.1.4.805")),
		ctl("sort_ok", ldControl("1.2.840.113556.1.4.473", ldOct(string(ldSeq(ldSeq(ldOct("cn"), ldTLV(0x80, []byte("r")), ldTLV(0x81, []byte{1}))))))),
		ctl("sort_missing", ldControl("1.2.840.113556.1.4.473")),
		ctl("sort_empty", ldControl("1.2.840.113556.1.4.473", ldOct(string(ldSeq())))),
		ctl("sort_no_attr", ldControl("1.2.840.113556.1.4.473", ldOct(string(ldSeq(ldSeq(ldTLV(0x80, []byte("r")))))))),
		ctl("sort_bad_ber", ldControl("1.2.840.113556.1.4.473", ldOct("\x30"))),
		ctl("sort_four", ldControl("1.2.840.113556.1.4.473", ldOct(string(ldSeq(ldSeq(ldOct("a"), ldOct("b"), ldOct("c"), ldOct("d"))))))),
		ctl("sort_result_ok", ldControl("1.2.840.113556.1.4.474", ldSeq(ldTLV(0x0a, []byte{0})))),
		ctl("sort_result_bad_code", ldControl("1.2.840.113556.1.4.474", ldSeq(ldTLV(0x0a, []byte{7})))),
		ctl("sort_result_missing", ldControl("1.2.840.113556.1.4.474")),
		ctl("sort_result_octet", ldControl("1.2.840.113556.1.4.474", ldOct("\x0a\x01\x00"))),
		ctl("sort_result_big", ldControl("1.2.840.113556.1.4.474", ldSeq(ldTLV(0x0a, bytes.Repeat([]byte{1}, 9))))),
		ctl("dirsync_ok", ldControl("1.2.840.113556.1.4.841", ldOct(string(ldSeq(ldInt(0x02, 1), ldInt(0x02, 0), ldOct("c")))))),
		ctl("dirsync_two", ldControl("1.2.840.113556.1.4.841", ldOct(string(ldSeq(ldInt(0x02, 1), ldInt(0x02, 0)))))),
		ctl("dirsync_flags_octet", ldControl("1.2.840.113556.1.4.841", ldOct(string(ldSeq(ldOct("1"), ldInt(0x02, 0), ldOct("c")))))),
		ctl("dirsync_missing", ldControl("1.2.840.113556.1.4.841")),
		ctl("dirsync_constructed", ldControl("1.2.840.113556.1.4.841", ldSeq(ldSeq(ldInt(0x02, 1), ldInt(0x02, 0), ldOct("c"))))),
		ctl("sync_state_ok", ldControl("1.3.6.1.4.1.4203.1.9.1.2", ldOct(string(ldSeq(ldTLV(0x0a, []byte{1}), ldOct(strings.Repeat("u", 16)), ldOct("ck")))))),
		ctl("sync_state_bad_uuid", ldControl("1.3.6.1.4.1.4203.1.9.1.2", ldOct(string(ldSeq(ldTLV(0x0a, []byte{1}), ldOct("short")))))),
		ctl("sync_state_no_uuid", ldControl("1.3.6.1.4.1.4203.1.9.1.2", ldOct(string(ldSeq(ldTLV(0x0a, []byte{1})))))),
		ctl("sync_state_missing", ldControl("1.3.6.1.4.1.4203.1.9.1.2")),
		ctl("sync_state_bad_ber", ldControl("1.3.6.1.4.1.4203.1.9.1.2", ldOct("\x30\x01"))),
		ctl("sync_done_ok", ldControl("1.3.6.1.4.1.4203.1.9.1.3", ldOct(string(ldSeq(ldOct("ck"), ldTLV(0x01, []byte{1})))))),
		ctl("sync_done_missing", ldControl("1.3.6.1.4.1.4203.1.9.1.3")),
		ctl("sync_info_cookie", ldControl("1.3.6.1.4.1.4203.1.9.1.4", ldOct(string(ldTLV(0x80, []byte("ck")))))),
		ctl("sync_info_refresh_delete", ldControl("1.3.6.1.4.1.4203.1.9.1.4", ldOct(string(ldTLV(0xa1, ldOct("c")))))),
		ctl("sync_info_refresh_present", ldControl("1.3.6.1.4.1.4203.1.9.1.4", ldOct(string(ldTLV(0xa2, ldTLV(0x01, []byte{0})))))),
		ctl("sync_info_id_set", ldControl("1.3.6.1.4.1.4203.1.9.1.4", ldOct(string(ldTLV(0xa3, ldSet(ldOct(strings.Repeat("u", 16)))))))),
		ctl("sync_info_id_set_bad", ldControl("1.3.6.1.4.1.4203.1.9.1.4", ldOct(string(ldTLV(0xa3, ldSet(ldOct("u"))))))),
		ctl("sync_info_unknown", ldControl("1.3.6.1.4.1.4203.1.9.1.4", ldOct(string(ldTLV(0x85, []byte("x")))))),
		ctl("sync_info_missing", ldControl("1.3.6.1.4.1.4203.1.9.1.4")),
		ldBindCase("bind_ctl_primitive_controls", false, ldMsg(1, ldResultOp(1, 0, "", ""), ldTLV(0x80, []byte("x")))),
		ldBindCase("bind_ctl_on_failure", false, ldMsg(1, ldResultOp(1, 49, "", "no"), ldControls(ldSeq()))),
		ldBindCase("bind_ctl_fourth_child", false, ldMsg(1, ldResultOp(1, 0, "", ""), ldControls(), ldOct("x"))),
	)

	// Search replies (bind OK; the search reply then close).
	cs = append(cs,
		ldSearchCase("search_ok", "get_user", ldBob, ldDone0),
		ldSearchCase("search_ok_existing", "existing_user", ldBob, ldDone0),
		ldSearchCase("search_none", "get_user", ldDone0),
		ldSearchCase("search_none_existing", "existing_user", ldDone0),
		ldSearchCase("search_two_entries", "get_user", ldEntry(2, "uid=x", ldAttr("uid", "x")), ldBob, ldDone0),
		ldSearchCase("search_two_entries_existing", "existing_user", ldEntry(2, "uid=x", ldAttr("uid", "x")), ldBob, ldDone0),
		ldSearchCase("search_upper_uid_existing", "existing_user", ldEntry(2, "uid=Bob", ldAttr("uid", "Bob")), ldDone0),
		ldSearchCase("search_no_uid", "get_user", ldEntry(2, ldBobDN, ldAttr("mail", "m")), ldDone0),
		ldSearchCase("search_no_uid_existing", "existing_user", ldEntry(2, ldBobDN, ldAttr("mail", "m")), ldDone0),
		ldSearchCase("search_uid_attr_case", "get_user", ldEntry(2, ldBobDN, ldAttr("UID", "bob")), ldDone0),
		ldSearchCase("search_uid_twice", "get_user", ldEntry(2, ldBobDN, ldAttr("uid", "x"), ldAttr("uid", "bob")), ldDone0),
		ldSearchCase("search_uid_two_values", "get_user", ldEntry(2, ldBobDN, ldAttr("uid", "bob", "x")), ldDone0),
		ldSearchCase("search_uid_no_values", "get_user", ldEntry(2, ldBobDN, ldAttr("uid")), ldDone0),
		ldSearchCase("search_uid_empty_value", "existing_user", ldEntry(2, ldBobDN, ldAttr("uid", "")), ldDone0),
		ldSearchCase("search_no_attrs", "get_user", ldEntry(2, ldBobDN, nil), ldDone0),
		ldSearchCase("search_missing_attrs", "get_user", ldMsg(2, ldTLV(0x64, ldOct(ldBobDN))), ldDone0),
		ldSearchCase("search_attrs_primitive", "get_user", ldMsg(2, ldTLV(0x64, ldOct(ldBobDN), ldOct("x"))), ldDone0),
		ldSearchCase("search_dn_integer", "get_user", ldMsg(2, ldTLV(0x64, ldInt(0x02, 1), ldSeq())), ldDone0),
		ldSearchCase("search_dn_utf8", "get_user", ldMsg(2, ldTLV(0x64, ldTLV(0x0c, []byte("uid=bob")), ldSeq(ldAttr("uid", "bob")))), ldDone0),
		ldSearchCase("search_attr_one_child", "get_user", ldMsg(2, ldTLV(0x64, ldOct(ldBobDN), ldSeq(ldSeq(ldOct("uid"))))), ldDone0),
		ldSearchCase("search_attr_empty", "get_user", ldMsg(2, ldTLV(0x64, ldOct(ldBobDN), ldSeq(ldSeq()))), ldDone0),
		ldSearchCase("search_attr_name_integer", "get_user", ldMsg(2, ldTLV(0x64, ldOct(ldBobDN), ldSeq(ldSeq(ldInt(0x02, 1), ldSet(ldOct("b")))))), ldDone0),
		ldSearchCase("search_attr_value_integer", "get_user", ldMsg(2, ldTLV(0x64, ldOct(ldBobDN), ldSeq(ldSeq(ldOct("uid"), ldSet(ldInt(0x02, 7)))))), ldDone0),
		ldSearchCase("search_attr_value_bool", "get_user", ldMsg(2, ldTLV(0x64, ldOct(ldBobDN), ldSeq(ldSeq(ldOct("uid"), ldSet(ldTLV(0x01, []byte{1})))))), ldDone0),
		ldSearchCase("search_attr_value_context", "get_user", ldMsg(2, ldTLV(0x64, ldOct(ldBobDN), ldSeq(ldSeq(ldOct("uid"), ldSet(ldTLV(0x80, []byte("bob"))))))), ldDone0),
		ldSearchCase("search_attr_value_constructed", "get_user", ldMsg(2, ldTLV(0x64, ldOct(ldBobDN), ldSeq(ldSeq(ldOct("uid"), ldSet(ldTLV(0x24, ldOct("bob"))))))), ldDone0),
		ldSearchCase("search_attr_value_oid", "get_user", ldMsg(2, ldTLV(0x64, ldOct(ldBobDN), ldSeq(ldSeq(ldOct("uid"), ldSet(ldTLV(0x06, []byte{0x2a, 0x86, 0x48})))))), ldDone0),
		ldSearchCase("search_attr_value_oid_bad", "get_user", ldMsg(2, ldTLV(0x64, ldOct(ldBobDN), ldSeq(ldSeq(ldOct("uid"), ldSet(ldTLV(0x06, []byte{0x80, 0x01})))))), ldDone0),
		ldSearchCase("search_attr_value_reloid", "get_user", ldMsg(2, ldTLV(0x64, ldOct(ldBobDN), ldSeq(ldSeq(ldOct("uid"), ldSet(ldTLV(0x0d, []byte{0x01, 0x02})))))), ldDone0),
		ldSearchCase("search_attr_value_utf8", "existing_user", ldMsg(2, ldTLV(0x64, ldOct(ldBobDN), ldSeq(ldSeq(ldOct("uid"), ldSet(ldTLV(0x0c, []byte("bob"))))))), ldDone0),
		ldSearchCase("search_attr_value_utf8_bad", "get_user", ldMsg(2, ldTLV(0x64, ldOct(ldBobDN), ldSeq(ldSeq(ldOct("uid"), ldSet(ldTLV(0x0c, []byte{0xc3, 0x28})))))), ldDone0),
		ldSearchCase("search_attr_value_printable", "get_user", ldMsg(2, ldTLV(0x64, ldOct(ldBobDN), ldSeq(ldSeq(ldOct("uid"), ldSet(ldTLV(0x13, []byte("bob"))))))), ldDone0),
		ldSearchCase("search_attr_value_printable_bad", "get_user", ldMsg(2, ldTLV(0x64, ldOct(ldBobDN), ldSeq(ldSeq(ldOct("uid"), ldSet(ldTLV(0x13, []byte("b_b"))))))), ldDone0),
		ldSearchCase("search_attr_value_ia5", "get_user", ldMsg(2, ldTLV(0x64, ldOct(ldBobDN), ldSeq(ldSeq(ldOct("uid"), ldSet(ldTLV(0x16, []byte("bob"))))))), ldDone0),
		ldSearchCase("search_attr_value_ia5_bad", "get_user", ldMsg(2, ldTLV(0x64, ldOct(ldBobDN), ldSeq(ldSeq(ldOct("uid"), ldSet(ldTLV(0x16, []byte("b\x7fé"))))))), ldDone0),
		ldSearchCase("search_attr_value_bitstring", "get_user", ldMsg(2, ldTLV(0x64, ldOct(ldBobDN), ldSeq(ldSeq(ldOct("uid"), ldSet(ldTLV(0x03, []byte{0, 1})))))), ldDone0),
		ldSearchCase("search_attr_value_null", "get_user", ldMsg(2, ldTLV(0x64, ldOct(ldBobDN), ldSeq(ldSeq(ldOct("uid"), ldSet(ldTLV(0x05, nil)))))), ldDone0),
		ldSearchCase("search_attr_values_seq", "get_user", ldMsg(2, ldTLV(0x64, ldOct(ldBobDN), ldSeq(ldSeq(ldOct("uid"), ldSeq(ldOct("bob")))))), ldDone0),
		ldSearchCase("search_attr_values_primitive", "get_user", ldMsg(2, ldTLV(0x64, ldOct(ldBobDN), ldSeq(ldSeq(ldOct("uid"), ldOct("bob"))))), ldDone0),
		ldSearchCase("search_entry_controls", "get_user", ldMsg(2, ldTLV(0x64, ldOct(ldBobDN), ldSeq(ldAttr("uid", "bob"))), ldControls(ldSeq(ldInt(0x02, 1)))), ldDone0),
		ldSearchCase("search_entry_paging_control", "get_user", ldMsg(2, ldTLV(0x64, ldOct(ldBobDN), ldSeq(ldAttr("uid", "bob"))), ldControls(ldControl("1.2.840.113556.1.4.319", paging(1, "c")))), ldDone0),
		ldSearchCase("search_referral_only", "get_user", ldRef(2, "ldap://elsewhere/"), ldDone0),
		ldSearchCase("search_referral_then_entry", "get_user", ldRef(2, "ldap://a/", "ldap://b/"), ldBob, ldDone0),
		ldSearchCase("search_referral_empty", "get_user", ldMsg(2, ldTLV(0x73)), ldDone0),
		ldSearchCase("search_referral_integer", "get_user", ldMsg(2, ldTLV(0x73, ldInt(0x02, 1))), ldDone0),
		ldSearchCase("search_done_32", "get_user", ldDone(2, 32, "dc=local", "No such object")),
		ldSearchCase("search_done_32_existing", "existing_user", ldDone(2, 32, "", "No such object")),
		ldSearchCase("search_done_4_with_entry", "get_user", ldBob, ldDone(2, 4, "", "size limit")),
		ldSearchCase("search_done_10_referral", "get_user", ldDone(2, 10, "", "see", ldTLV(0xa3, ldOct("ldap://x/")))),
		ldSearchCase("search_done_success_diag", "get_user", ldBob, ldDone(2, 0, "", "warning text")),
		ldSearchCase("search_done_two_children", "get_user", ldBob, ldMsg(2, ldTLV(0x65, ldInt(0x0a, 0), ldOct("")))),
		ldSearchCase("search_done_five_children", "get_user", ldBob, ldMsg(2, ldTLV(0x65, ldInt(0x0a, 0), ldOct(""), ldOct(""), ldOct(""), ldOct("")))),
		ldSearchCase("search_done_code_octet", "get_user", ldBob, ldMsg(2, ldTLV(0x65, ldOct("0"), ldOct(""), ldOct("")))),
		ldSearchCase("search_done_code_range", "get_user", ldBob, ldDone(2, 65536, "", "")),
		ldSearchCase("search_done_matched_int", "get_user", ldBob, ldMsg(2, ldTLV(0x65, ldInt(0x0a, 0), ldInt(0x02, 1), ldOct("")))),
		ldSearchCase("search_done_diag_context", "get_user", ldBob, ldMsg(2, ldTLV(0x65, ldInt(0x0a, 32), ldOct(""), ldTLV(0x84, []byte("x"))))),
		ldSearchCase("search_done_primitive", "get_user", ldBob, ldMsg(2, ldTLV(0x45, []byte{0}))),
		ldSearchCase("search_done_controls_ok", "get_user", ldBob, ldMsg(2, ldResultOp(5, 0, "", ""), ldControls(ldControl("1.2.3.4")))),
		ldSearchCase("search_done_controls_bad", "get_user", ldBob, ldMsg(2, ldResultOp(5, 0, "", ""), ldControls(ldSeq()))),
		ldSearchCase("search_done_controls_paging", "get_user", ldBob, ldMsg(2, ldResultOp(5, 0, "", ""), ldControls(ldControl("1.2.840.113556.1.4.319", paging(0, ""))))),
		ldSearchCase("search_done_controls_paging_bad", "get_user", ldBob, ldMsg(2, ldResultOp(5, 0, "", ""), ldControls(ldControl("1.2.840.113556.1.4.319", ldOct("x"))))),
		ldSearchCase("search_done_controls_primitive", "get_user", ldBob, ldMsg(2, ldResultOp(5, 0, "", ""), ldOct("x"))),
		ldSearchCase("search_done_error_and_bad_controls", "get_user", ldBob, ldMsg(2, ldResultOp(5, 32, "", "x"), ldControls(ldSeq()))),
		ldSearchCase("search_unknown_tag_ignored", "get_user", ldMsg(2, ldTLV(0x67, ldOct("x"))), ldBob, ldDone0),
		ldSearchCase("search_intermediate_ignored", "get_user", ldMsg(2, ldTLV(0x79, ldTLV(0x80, []byte("1.2")))), ldBob, ldDone0),
		ldSearchCase("search_tag_260_ignored", "get_user", ldMsg(2, []byte{0x7f, 0x82, 0x04, 0x00}), ldBob, ldDone0),
		ldSearchCase("search_tag_261_ignored", "get_user", ldMsg(2, []byte{0x7f, 0x82, 0x05, 0x09, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00}), ldBob, ldDone0),
		ldSearchCase("search_context_class_entry", "get_user", ldMsg(2, ldTLV(0xa4, ldOct(ldBobDN), ldSeq(ldAttr("uid", "bob")))), ldDone0),
		ldSearchCase("search_universal_tag5", "get_user", ldMsg(2, ldTLV(0x25, ldInt(0x0a, 0), ldOct(""), ldOct("")))),
		ldSearchCase("search_no_op", "get_user", ldSeq(ldInt(0x02, 2))),
		ldSearchCase("search_other_msgid_then_close", "get_user", ldEntry(1, ldBobDN, ldAttr("uid", "bob")), ldDone(1, 0, "", "")),
		ldSearchCase("search_eof_mid_entries", "get_user", ldBob),
		ldSearchCase("search_partial_done", "get_user", ldBob, ldDone0[:4]),
		ldSearchCase("search_trailing_garbage", "get_user", ldBob, ldDone0, []byte{0xff, 0xff}),
		ldSearchCase("search_garbage_first", "get_user", []byte{0x30, 0xff}, ldBob, ldDone0),
		ldSearchCase("search_eof", "get_user"),
		ldSearchCase("search_time_value", "get_user", ldEntry(2, ldBobDN, ldSeq(ldOct("uid"), ldSet(ldTLV(0x18, []byte("20240102030405Z"))))), ldDone0),
		ldSearchCase("search_real_value", "get_user", ldEntry(2, ldBobDN, ldSeq(ldOct("uid"), ldSet(ldTLV(0x09, []byte{0x40})))), ldDone0),
		ldGroupsCase("search_big_entry", false, nil, ldEntry(2, "cn=g", ldAttr("cn", strings.Repeat("g", 70000))), ldDone0),
		ldSearchCase("search_indefinite_entry", "get_user", append(append([]byte{0x30, 0x80}, ldInt(0x02, 2)...), append(ldTLV(0x64, ldOct(ldBobDN), ldSeq(ldAttr("uid", "bob"))), 0, 0)...), ldDone0),
		ldSearchCase("search_indefinite_attrs", "get_user", ldMsg(2, ldTLV(0x64, ldOct(ldBobDN), append(append([]byte{0x30, 0x80}, ldAttr("uid", "bob")...), 0, 0))), ldDone0),
		ldSearchCase("search_long_form_lengths", "get_user", ldLongForm(ldBob), ldDone0),
	)
	// userGroups replies.
	g := func(cn string) []byte { return ldEntry(2, "cn="+cn+",ou=groups,"+ldBase, ldAttr("cn", cn)) }
	cs = append(cs,
		ldGroupsCase("groups_none", false, nil, ldDone0),
		ldGroupsCase("groups_two", false, nil, g("staff"), g("lldap_admin"), ldDone0),
		ldGroupsCase("groups_no_cn", false, nil, ldEntry(2, "cn=x", ldAttr("description", "d")), g("staff"), ldDone0),
		ldGroupsCase("groups_cn_two_values", false, nil, ldEntry(2, "cn=x", ldAttr("cn", "a", "lldap_admin")), ldDone0),
		ldGroupsCase("groups_cn_case", false, nil, ldEntry(2, "cn=x", ldAttr("CN", "lldap_admin")), ldDone0),
		ldGroupsCase("groups_referral", false, nil, ldRef(2, "ldap://x/"), g("staff"), ldDone0),
		ldGroupsCase("groups_error_after_entries", false, nil, g("staff"), ldDone(2, 51, "", "busy")),
		ldGroupsCase("groups_eof_after_entries", true, nil, g("staff"), g("lldap_admin")),
		ldGroupsCase("groups_bad_attr", false, nil, g("staff"), ldMsg(2, ldTLV(0x64, ldOct("cn=y"), ldSeq(ldSeq(ldOct("cn"), ldSet(ldInt(0x02, 1)))))), ldDone0),
		ldGroupsCase("groups_bad_done", false, nil, g("staff"), ldMsg(2, ldTLV(0x65, ldInt(0x0a, 0)))),
		ldGroupsCase("groups_many", false, nil, ldMany(g, 50), ldDone0),
	)
	// The memberOf source (Task 9b): the user's own entry, message 3.
	of := func(attrs ...[]byte) [][]byte {
		return [][]byte{ldEntry(3, ldBobDN, attrs...), ldDone(3, 0, "", "")}
	}
	mo := func(vals ...string) []byte { return ldAttr("memberOf", vals...) }
	grp := func(cn string) string { return "cn=" + cn + ",ou=groups," + ldBase }
	cs = append(cs,
		ldGroupsCase("memberof_protected_only", false, of(mo(grp("staff"), grp("lldap_admin"))), g("staff"), ldDone0),
		ldGroupsCase("memberof_only_source", false, of(mo(grp("lldap_password_manager"))), ldDone0),
		ldGroupsCase("memberof_empty", false, of(mo()), g("staff"), ldDone0),
		ldGroupsCase("memberof_missing", false, of(ldAttr("uid", "bob")), g("staff"), ldDone0),
		ldGroupsCase("memberof_no_attrs", false, of(), ldDone0),
		ldGroupsCase("memberof_no_entry", false, [][]byte{ldDone(3, 0, "", "")}, g("staff"), ldDone0),
		ldGroupsCase("memberof_two_entries", false, [][]byte{ldEntry(3, ldBobDN, mo()), ldEntry(3, "uid=x", mo()), ldDone(3, 0, "", "")}, ldDone0),
		ldGroupsCase("memberof_search_error", false, [][]byte{ldDone(3, 51, "", "busy")}, g("staff"), ldDone0),
		ldGroupsCase("memberof_size_limit", false, [][]byte{ldEntry(3, ldBobDN, mo()), ldDone(3, 4, "", "")}, ldDone0),
		ldGroupsCase("memberof_eof", false, [][]byte{ldEntry(3, ldBobDN, mo(grp("lldap_admin")))}, g("staff"), ldDone0),
		ldGroupsCase("memberof_attr_case", false, of(ldAttr("MEMBEROF", grp("lldap_admin"))), ldDone0),
		ldGroupsCase("memberof_attr_twice", false, of(mo(grp("staff")), mo(grp("lldap_admin"))), ldDone0),
		ldGroupsCase("memberof_prefix_case", false, of(mo("CN=lldap_admin,OU=Groups,DC=Portcullis,DC=local")), ldDone0),
		ldGroupsCase("memberof_unescaped_comma", false, of(mo(grp("ops, team"))), ldDone0),
		ldGroupsCase("memberof_duplicate", false, of(mo(grp("staff"))), g("staff"), ldDone0),
		ldGroupsCase("memberof_other_base", false, of(mo("cn=lldap_admin,ou=groups,dc=other")), ldDone0),
		ldGroupsCase("memberof_people_dn", false, of(mo("uid=lldap_admin,ou=people,"+ldBase)), ldDone0),
		ldGroupsCase("memberof_empty_name", false, of(mo("cn=,ou=groups,"+ldBase)), ldDone0),
		ldGroupsCase("memberof_bad_then_good", false, of(mo("x", grp("lldap_admin"))), ldDone0),
		ldGroupsCase("memberof_value_integer", false, of(ldSeq(ldOct("memberOf"), ldSet(ldInt(0x02, 1)))), ldDone0),
		ldGroupsCase("memberof_invalid_utf8", false, of(mo("cn=a\xffb,ou=groups,"+ldBase)), ldDone0),
		ldGroupsCase("memberof_trailing_rune", false, of(mo("cn=x,ou=groups,dc=portcullis,dc=local\u212a")), ldDone0),
	)
	// BER content types inside a done's diagnostic (read errors and values).
	for i, v := range [][]byte{
		ldTLV(0x18, []byte("2024010203Z")), ldTLV(0x18, []byte("202401020304Z")), ldTLV(0x18, []byte("20240102030405Z")),
		ldTLV(0x18, []byte("20240102030405.5Z")), ldTLV(0x18, []byte("20240102030405,25+0130")), ldTLV(0x18, []byte("2024010203.5Z")),
		ldTLV(0x18, []byte("202401020304.25-01")), ldTLV(0x18, []byte("20241302030405Z")), ldTLV(0x18, []byte("20240230030405Z")),
		ldTLV(0x18, []byte("2024010203040Z")), ldTLV(0x18, []byte("20240102030405")), ldTLV(0x18, []byte("20240102030405+01")),
		ldTLV(0x18, []byte("20240102030405+0160")), ldTLV(0x18, []byte("20240102030405+2500")), ldTLV(0x18, []byte("20240102030405Zx")),
		ldTLV(0x18, []byte("2024010203.Z")), ldTLV(0x18, []byte("2024010203.5e3Z")), ldTLV(0x18, []byte("2024010203.5_0Z")),
		ldTLV(0x18, []byte("2024010203.x5Z")), ldTLV(0x18, []byte("20240102030460Z")), ldTLV(0x18, []byte("20240102036005Z")),
		ldTLV(0x18, []byte("20240102240405Z")), ldTLV(0x18, []byte("Z")), ldTLV(0x18, nil), ldTLV(0x18, []byte("2024010203Z+0100")),
		ldTLV(0x18, []byte("20240102030405.Z")), ldTLV(0x18, []byte("20240102030405.123456789123Z")), ldTLV(0x18, []byte("2024a10203Z")),
		ldTLV(0x18, []byte("20240102030405-0000")), ldTLV(0x18, []byte("2024010203.5+01")), ldTLV(0x18, []byte("20240102030405,5Z")),
		ldTLV(0x18, []byte("2024010203,5Z")), ldTLV(0x18, []byte("20240102030405.5.5Z")), ldTLV(0x18, []byte("2024010203.1e400Z")),
		ldTLV(0x18, []byte("20240229030405Z")), ldTLV(0x18, []byte("21000229030405Z")), ldTLV(0x18, []byte("00000101000000Z")),
		ldTLV(0x09, nil), ldTLV(0x09, []byte{0x40}), ldTLV(0x09, []byte{0x41}), ldTLV(0x09, []byte{0x42}), ldTLV(0x09, []byte{0x43}),
		ldTLV(0x09, []byte{0x44}), ldTLV(0x09, []byte{0x40, 0}), ldTLV(0x09, []byte{0x01, '1', '2'}), ldTLV(0x09, []byte{0x01, ' ', '-', '3'}),
		ldTLV(0x09, []byte{0x01, '0'}), ldTLV(0x09, []byte{0x01, '-', '0'}), ldTLV(0x09, []byte{0x01, 'x'}), ldTLV(0x09, []byte{0x02, '1', ',', '5'}),
		ldTLV(0x09, []byte{0x03, '1', 'E', '5'}), ldTLV(0x09, []byte{0x03, '-', '0', '.', '0'}), ldTLV(0x09, []byte{0x02, '0', '.', '0'}),
		ldTLV(0x09, []byte("\x02inf")), ldTLV(0x09, []byte("\x02-Infinity")), ldTLV(0x09, []byte("\x02nan")), ldTLV(0x09, []byte("\x02+nan")),
		ldTLV(0x09, []byte("\x020x1p-2")), ldTLV(0x09, []byte("\x020x1.8")), ldTLV(0x09, []byte("\x021_000")), ldTLV(0x09, []byte("\x020x_1p0")),
		ldTLV(0x09, []byte("\x021e400")), ldTLV(0x09, []byte("\x02-1e-400")), ldTLV(0x09, []byte("\x021e-400")), ldTLV(0x09, []byte("\x020x1p2000")),
		ldTLV(0x09, []byte("\x020x1p-2000")), ldTLV(0x09, []byte("\x02-0x1p-2000")), ldTLV(0x09, []byte("\x04 1")), ldTLV(0x09, []byte{0x80, 0x00, 0x01}),
		ldTLV(0x09, []byte{0x80, 0x00, 0x00}), ldTLV(0x09, []byte{0xc0, 0x00, 0x00}), ldTLV(0x09, []byte{0x90, 0x01, 0x03}), ldTLV(0x09, []byte{0xa0, 0xff, 0x03}),
		ldTLV(0x09, []byte{0xb0, 0x00, 0x01}), ldTLV(0x09, []byte{0x83, 0x01}), ldTLV(0x09, []byte{0x83, 0x09, 0, 0}), ldTLV(0x09, []byte{0x83, 0x05, 1}),
		ldTLV(0x09, []byte{0x81, 0x80, 0x00, 0x01}), ldTLV(0x09, append([]byte{0x80, 0x00}, bytes.Repeat([]byte{1}, 9)...)), ldTLV(0x09, []byte{0x8c, 0x7f, 0x01}),
		ldTLV(0x09, []byte{0x80, 0x88, 0x01}), ldTLV(0x09, []byte{0x83, 0x08, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01}),
		ldTLV(0x09, []byte{0x83, 0x08, 0x80, 0, 0, 0, 0, 0, 0, 0, 0x01}), ldTLV(0x09, []byte{0xc3, 0x08, 0x80, 0, 0, 0, 0, 0, 0, 0, 0x00}),
		ldTLV(0x09, []byte{0x81, 0xfb, 0xce, 0x01}), ldTLV(0x09, []byte{0x81, 0xfb, 0xcd, 0x01}), ldTLV(0x09, []byte{0xc1, 0xfb, 0xcd, 0x01}),
		ldTLV(0x09, []byte{0x80, 0x00, 0x80, 0, 0, 0, 0, 0, 0, 0}), ldTLV(0x09, []byte{0x8c, 0x00, 0x40, 0, 0, 0, 0, 0, 0, 0}),
		ldTLV(0x16, []byte("ok")), ldTLV(0x16, []byte{0x80}), ldTLV(0x13, []byte("a b'()+,-./:=?")), ldTLV(0x13, []byte("a*")),
		ldTLV(0x0c, []byte{0xe2, 0x82}), ldTLV(0x06, nil), ldTLV(0x06, []byte{0x88, 0x80, 0x80, 0x80, 0x80, 0x01}), ldTLV(0x0d, nil),
		ldTLV(0x01, nil), ldTLV(0x01, bytes.Repeat([]byte{0}, 9)), ldTLV(0x02, nil), ldTLV(0x02, bytes.Repeat([]byte{0xff}, 9)),
		ldTLV(0x01, []byte{1}), ldTLV(0x01, []byte{0}), ldTLV(0x0a, []byte{5}), ldTLV(0x0a, []byte{0x80}), ldTLV(0x02, []byte{0x80}),
		ldTLV(0x05, nil), ldTLV(0x03, []byte{0, 1}), ldTLV(0x80, []byte("ctx")), ldTLV(0x30, ldOct("a")), ldTLV(0x24, ldOct("a")),
		ldTLV(0x09, []byte("\x021.5")), ldTLV(0x09, []byte("\x031.5E300")), ldTLV(0x09, []byte("\x02123456789012345678901234")),
		ldTLV(0x09, []byte("\x020.000001")), ldTLV(0x09, []byte("\x020.00001")), ldTLV(0x09, []byte("\x02100000000000000000000")),
		ldTLV(0x09, []byte("\x021000000000000000000000")), ldTLV(0x09, []byte("\x02-2.5e-310")), ldTLV(0x09, []byte("\x020x1.fffffffffffff8p1023")),
		ldTLV(0x09, []byte("\x020x1.fffffffffffff7p1023")), ldTLV(0x09, []byte("\x020x1p-1075")), ldTLV(0x09, []byte("\x020x1.8p-1074")),
		ldTLV(0x09, []byte("\x020X_1_0P+0_1")), ldTLV(0x09, []byte("\x020x.8p1")), ldTLV(0x09, []byte("\x020x1")), ldTLV(0x09, []byte("\x02+Inf")),
		ldTLV(0x09, []byte("\x02-INFINITY")), ldTLV(0x09, []byte("\x02infinit")), ldTLV(0x09, []byte("\x021e")), ldTLV(0x09, []byte("\x02.e1")),
		ldTLV(0x09, []byte("\x021.5e+5")), ldTLV(0x09, []byte("\x02 ,5")), ldTLV(0x09, []byte("\x029007199254740993")),
		ldTLV(0x09, []byte("\x0217976931348623158e292")), ldTLV(0x09, []byte("\x0217976931348623159e292")), ldTLV(0x09, []byte("\x01 +7")),
		ldTLV(0x09, []byte("\x01 9223372036854775808")), ldTLV(0x09, []byte("\x01-9223372036854775808")), ldTLV(0x09, []byte("\x01 1_0")),
		ldTLV(0x09, []byte{0x80, 0x01, 0x03}), ldTLV(0x09, []byte{0x80, 0xfe, 0x03}), ldTLV(0x09, []byte{0x88, 0x00, 0x01}), ldTLV(0x09, []byte{0x94, 0x02, 0x03}),
		ldTLV(0x09, []byte{0x80, 0x00, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}), ldTLV(0x09, []byte{0x83, 0x02, 0x04, 0x00, 0x01}),
		ldTLV(0x18, []byte("20240102030405.25Z")), ldTLV(0x18, []byte("2024010203.75+0130")), ldTLV(0x18, []byte("202401020304,5-0930")),
		ldTLV(0x18, []byte("20240102030405.000000001Z")), ldTLV(0x18, []byte("20240102030405+0000")), ldTLV(0x18, []byte("99991231235959.9999999999Z")),
	} {
		cs = append(cs, ldSearchCase(fmt.Sprintf("ber_value_%03d", i), "get_user", ldBob,
			ldMsg(2, ldTLV(0x65, ldInt(0x0a, 32), ldOct(""), ldOct(""), v))))
		// The same value as a bind's diagnosticMessage: err's %v of it.
		cs = append(cs, ldBindCase(fmt.Sprintf("ber_diag_%03d", i), false,
			ldMsg(1, ldTLV(0x61, ldInt(0x0a, 49), ldOct(""), v))))
		// And as a bind's matchedDN and resultCode.
		cs = append(cs, ldBindCase(fmt.Sprintf("ber_matched_%03d", i), false,
			ldMsg(1, ldTLV(0x61, ldInt(0x0a, 49), v, ldOct("d")))))
		cs = append(cs, ldBindCase(fmt.Sprintf("ber_code_%03d", i), false,
			ldMsg(1, ldTLV(0x61, v, ldOct(""), ldOct("d")))))
	}

	// Seeded mutations of well-formed answers.
	bases := [][]byte{
		bytes.Join([][]byte{ldBob, ldDone0}, nil),
		bytes.Join([][]byte{ldEntry(2, "uid=x", ldAttr("uid", "x"), ldAttr("mail", "y")), ldRef(2, "ldap://r/"), ldDone(2, 32, "m", "d")}, nil),
		bytes.Join([][]byte{ldMsg(2, ldResultOp(5, 0, "", ""), ldControls(ldControl("1.2.840.113556.1.4.319", paging(5, "ck"))))}, nil),
		bytes.Join([][]byte{ldMsg(2, ldResultOp(5, 0, "", ""), ldControls(ldControl("1.3.6.1.4.1.42.2.27.8.5.1", ldOct(string(ldSeq(ldTLV(0xa0, ldTLV(0x80, []byte{1, 0})), ldTLV(0x81, []byte{2})))))))}, nil),
	}
	groupBase := bytes.Join([][]byte{g("staff"), g("lldap_admin"), ldDone0}, nil)
	for i := 0; i < 700; i++ {
		var base []byte
		op := "get_user"
		switch i % 5 {
		case 4:
			base, op = groupBase, "user_groups"
		default:
			base = bases[i%4]
		}
		m := ldMutate(rnd, base)
		if op == "user_groups" {
			cs = append(cs, ldGroupsCase(fmt.Sprintf("fuzz_search_%03d", i), false, nil, m))
			continue
		}
		cs = append(cs, ldSearchCase(fmt.Sprintf("fuzz_search_%03d", i), op, m))
	}
	for i := 0; i < 120; i++ {
		b := ldBindOK
		if i%3 == 1 {
			b = ldBindResp(1, 49, "invalid credentials")
		} else if i%3 == 2 {
			b = ldMsg(1, ldResultOp(1, 0, "", ""), ldControls(ldControl("1.2.840.113556.1.4.319", paging(5, "ck"))))
		}
		cs = append(cs, ldBindCase(fmt.Sprintf("fuzz_bind_%03d", i), false, ldMutate(rnd, b)))
	}
	return cs
}

// ldNest wraps inner in n SEQUENCEs inside the envelope's protocolOp slot:
// SEQUENCE{ INTEGER 1, SEQ{SEQ{...{bindResponse}}} }.
func ldNest(n int, msg []byte) []byte {
	m, _, _ := ldParse(msg)
	op := msg[len(msg)-len(m.children[1].content)-2:]
	_ = op
	inner := ldResultOp(1, 0, "", "")
	for i := 0; i < n; i++ {
		inner = ldSeq(inner)
	}
	return ldMsg(1, ldResultOp(1, 0, "", ""), inner)
}

// ldLongForm re-encodes every length of b in a 4-byte long form.
func ldLongForm(b []byte) []byte {
	e, _, err := ldParse(b)
	if err != nil {
		return b
	}
	var enc func(e ldElem) []byte
	enc = func(e ldElem) []byte {
		id := byte(e.class<<6) | byte(e.tag)
		if e.constructed {
			id |= 0x20
		}
		body := e.content
		if e.constructed {
			var parts [][]byte
			for _, c := range e.children {
				parts = append(parts, enc(c))
			}
			body = bytes.Join(parts, nil)
		}
		n := len(body)
		return append([]byte{id, 0x84, byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}, body...)
	}
	return enc(e)
}

func ldMany(g func(string) []byte, n int) []byte {
	var out []byte
	for i := 0; i < n; i++ {
		out = append(out, g(fmt.Sprintf("group%02d", i))...)
	}
	return out
}

// ldMutate: one to three random edits of b (replace, insert, delete a byte,
// truncate, or bump a length byte).
func ldMutate(rnd *rand.Rand, b []byte) []byte {
	out := append([]byte(nil), b...)
	n := 1 + rnd.IntN(3)
	for k := 0; k < n && len(out) > 0; k++ {
		i := rnd.IntN(len(out))
		switch rnd.IntN(6) {
		case 0:
			out[i] = byte(rnd.IntN(256))
		case 1:
			out = append(out[:i], append([]byte{byte(rnd.IntN(256))}, out[i:]...)...)
		case 2:
			out = append(out[:i], out[i+1:]...)
		case 3:
			out = out[:i]
		case 4:
			out[i] ^= byte(1 << rnd.IntN(8))
		case 5:
			if out[i] < 0x80 {
				out[i] = byte(int(out[i]) + rnd.IntN(5) - 2)
			}
		}
	}
	return out
}

func generateLDAPTranscript(t *testing.T) {
	rnd := oracleRand("ldap_transcript")
	cases := ldCases(rnd)
	outs := make([]ldOut, 0, len(cases))
	for _, c := range cases {
		outs = append(outs, ldRun(t, c))
	}
	writeVectors(t, "ldap_transcript", map[string]any{
		"idle_ms": ldIdle.Milliseconds(),
		"cases":   outs,
	})
}
