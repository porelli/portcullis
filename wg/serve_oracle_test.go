package main

// serve's status.json (main.go `serve` and its `build` closure): each case
// runs Go's real serve(ctx, cfg) on a scratch directory with clockNow
// pinned, then reads the status file after each step. A step changes the
// files (vpn.json, the keys, link.json), frees a blocked edge port, or
// nothing (the start). Written to tests/vectors/serve_status.json and
// replayed by tests/serve.rs::build_matches_go_status_json through
// serve::start_state + serve::serve_with.
//
// The status file is read after the first write that follows the step by
// more than svSettle (the watchers poll every 2 s, status.Run writes every
// 10 s), so each step's document is the one build saw.
//
// Normalised (D3) so a CHECK is deterministic and the Rust side compares
// bytes:
//   - the people and link UDP ports (picked free at run time) are written
//     as $PEOPLE_PORT / $LINK_PORT, in "port" fields and in error texts;
//   - with both link listeners failing, Go names a random one of the two
//     (map range); the vector keeps the smallest key's ("control"), which
//     is the one Rust names.
//
// File contents may hold $PEOPLE_PUB (the people key's public key) and
// $DIR (the case's directory); env values $DIR, $PEOPLE_PORT and
// $LINK_PORT. Every key here is a fixed test key, not a secret.

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/portcullis/wg/internal/oracle"
	"github.com/portcullis/wg/internal/tunnel"
	"github.com/portcullis/wg/internal/vpndoc"
)

// svT0: the pinned clock of every case.
const svT0 = "2026-12-23T10:00:00Z"

// svSettle: how long after a step the status write must come.
const svSettle = 3 * time.Second

// The fixed test keys (base64 of sha256("wg-serve-oracle-<name>")).
const (
	svPeopleKey = "4PEHlsJAljtRrh4dhgh585Hiv9z121/6yNBMiiBBmJk="
	svLinkKey   = "uflJeszAlCiTPITp9/d8UDXjl9/hd+lpWMl8NFuOVD0="
	svWorkerPub = "if2aJrGPPLIzL2Y0KuxrL336dkJW0VRPgNlMlNlnjW8="
	svPeerPub   = "d7+5Sds4RejfQbZUrRwhjDK43qta2imu/7GG+pfu5+k="
	svOtherPub  = "QfrwQbuh/6pUcu+KlsMYEnnD4wI9fgJ+paJHown6mzU="
)

type svStep struct {
	// Files written ("" removes the file) before the step's status.
	Files map[string]string `json:"files,omitempty"`
	// Unblock: the blocked edge ports are freed.
	Unblock bool `json:"unblock,omitempty"`
	// Status: status.json after the step (normalised).
	Status string `json:"status"`
}

type svCase struct {
	Name string            `json:"name"`
	Env  map[string]string `json:"env"`
	// Block: edge ports held on 127.0.0.1 from the start (until a step
	// unblocks them).
	Block []int `json:"block,omitempty"`
	// HoldPeople: the people UDP port is held (udp4) for the whole run.
	HoldPeople bool     `json:"hold_people,omitempty"`
	Steps      []svStep `json:"steps"`
}

// svDoc: a vpn.json valid at svT0 (the people server key $PEOPLE_PUB,
// one hook provider "hs" on edgePort, builtin peers as given).
func svDoc(edgePort int, validUntil string, peers string) string {
	return fmt.Sprintf(`{"version":2,"valid_until":%q,
 "builtin":{"subnet":"10.213.0.0/22","server_public_key":"$PEOPLE_PUB","domains":["team-b.test"],
  "peers":[%s]},
 "providers":[{"id":"builtin","source":"builtin","ranges":["10.213.0.0/22"],"edge_port":0,"gateway_ip":"","stale":false},
  {"id":"hs","source":"hook","label":"t","ranges":["100.64.0.0/10"],"edge_port":%d,"gateway_ip":"127.0.0.9",
   "refreshed_at":"2026-12-23T09:59:00Z","stale_after":"2026-12-23T10:03:00Z","stale":false}],
 "devices":[{"ip":"100.64.0.7","provider":"hs","user":"alice","device_id":"hs:1","name":"a","expires":null},
  {"ip":"10.213.0.5","provider":"builtin","user":"bob","device_id":"d1","name":"p","expires":null}]}`,
		validUntil, peers, edgePort)
}

const svOnePeer = `{"ip":"10.213.0.5","public_key":"` + svPeerPub + `","device_id":"d1","expires":null}`

const svExpiredPeer = `{"ip":"10.213.0.6","public_key":"` + svOtherPub + `","device_id":"d2","expires":"2026-12-23T09:00:00Z"}`

const svLinkDoc = `{"version":1,"written_at":"2026-12-23T09:00:00Z","subnet":"10.214.0.0/24","peers":[{"id":"w1","public_key":"` +
	svWorkerPub + `","ip":"10.214.0.10","state":"ready"}],"relays":[]}`

// svCases: the corpus (edge ports distinct per case: they run at once).
func svCases() []svCase {
	base := func(extra map[string]string) map[string]string {
		env := map[string]string{
			"WG_VPN_FILE": "$DIR/vpn.json", "WG_STATUS_FILE": "$DIR/status.json",
			"WG_PEOPLE_KEY": "$DIR/people.key", "WG_PORT": "$PEOPLE_PORT",
			"WG_VPN_ADDR": "127.0.0.1", "WG_EDGE_ADDR": "127.0.0.2", "WG_TRAEFIK": "127.0.0.1:1",
			"WG_DNS_UPSTREAM": "127.0.0.1:1", "WG_DOMAIN": "example.org", "WG_METRICS": "off",
		}
		for k, v := range extra {
			env[k] = v
		}
		return env
	}
	link := func(extra map[string]string) map[string]string {
		env := map[string]string{
			"WG_LINK": "on", "WG_LINK_KEY": "$DIR/link.key", "WG_LINK_FILE": "$DIR/link.json",
			"WG_LINK_PORT": "$LINK_PORT", "WG_LINK_CONTROL_ADDR": "192.0.2.1:3128",
			"WG_LINK_DATA_ADDR": "192.0.2.2:3129",
		}
		for k, v := range extra {
			env[k] = v
		}
		return base(env)
	}
	valid := "2026-12-23T11:00:00Z"
	people := map[string]string{"WG_PEOPLE": "on"}
	return []svCase{
		{Name: "no_doc", Env: base(map[string]string{"WG_MODE": "admin"}), Steps: []svStep{{}}},
		{Name: "malformed_doc", Env: base(nil), Steps: []svStep{{Files: map[string]string{"vpn.json": "{"}}}},
		{Name: "invalid_doc", Env: base(nil), Steps: []svStep{{Files: map[string]string{"vpn.json": `{"version":1}`}}}},
		{Name: "valid_doc", Env: base(map[string]string{"WG_MODE": "server"}),
			Steps: []svStep{{Files: map[string]string{"vpn.json": svDoc(9003, valid, svOnePeer)}}}},
		{Name: "expired_doc", Env: base(nil),
			Steps: []svStep{{Files: map[string]string{"vpn.json": svDoc(9004, "2026-12-23T09:59:00Z", svOnePeer)}}}},
		{Name: "listener_retry", Env: base(nil), Block: []int{9005},
			Steps: []svStep{{Files: map[string]string{"vpn.json": svDoc(9005, valid, svOnePeer)}}, {Unblock: true}}},
		{Name: "doc_then_gone", Env: base(nil), Steps: []svStep{
			{Files: map[string]string{"vpn.json": svDoc(9006, valid, svOnePeer)}},
			{Files: map[string]string{"vpn.json": ""}},
		}},
		{Name: "people_empty_key", Env: base(people),
			Steps: []svStep{{Files: map[string]string{"people.key": "\n", "vpn.json": svDoc(9007, valid, svOnePeer)}}}},
		{Name: "people_bad_key", Env: base(people),
			Steps: []svStep{{Files: map[string]string{"people.key": "nope\n", "vpn.json": svDoc(9008, valid, svOnePeer)}}}},
		{Name: "people_missing_key", Env: base(people),
			Steps: []svStep{{Files: map[string]string{"vpn.json": svDoc(9009, valid, svOnePeer)}}}},
		{Name: "people_ok", Env: base(people), Steps: []svStep{
			{Files: map[string]string{"people.key": svPeopleKey + "\n", "vpn.json": svDoc(9010, valid, svOnePeer+","+svExpiredPeer)}},
			{Files: map[string]string{"vpn.json": svDoc(9010, valid, "")}},
			{Files: map[string]string{"vpn.json": ""}},
		}},
		{Name: "people_key_mismatch", Env: base(people), Steps: []svStep{{Files: map[string]string{
			"people.key": svPeopleKey + "\n",
			"vpn.json":   strings.Replace(svDoc(9011, valid, svOnePeer), "$PEOPLE_PUB", svOtherPub, 1),
		}}}},
		{Name: "people_port_busy", Env: base(people), HoldPeople: true, Steps: []svStep{{Files: map[string]string{
			"people.key": svPeopleKey + "\n", "vpn.json": svDoc(9012, valid, svOnePeer),
		}}}},
		{Name: "link_missing_key", Env: link(nil), Steps: []svStep{{Files: map[string]string{"vpn.json": svDoc(9013, valid, svOnePeer)}}}},
		{Name: "link_empty_key", Env: link(nil), Steps: []svStep{{Files: map[string]string{
			"link.key": " \n", "vpn.json": svDoc(9014, valid, svOnePeer),
		}}}},
		{Name: "link_bad_key", Env: link(nil), Steps: []svStep{{Files: map[string]string{
			"link.key": "nope\n", "vpn.json": svDoc(9015, valid, svOnePeer),
		}}}},
		{Name: "link_no_doc", Env: link(nil), Steps: []svStep{{Files: map[string]string{
			"link.key": svLinkKey + "\n", "vpn.json": svDoc(9016, valid, svOnePeer),
		}}}},
		{Name: "link_doc_listen_fails", Env: link(nil), Steps: []svStep{
			{Files: map[string]string{"link.key": svLinkKey + "\n", "vpn.json": svDoc(9017, valid, svOnePeer), "link.json": svLinkDoc}},
			{Files: map[string]string{"link.json": "{"}},
		}},
		{Name: "all_roles", Env: link(map[string]string{"WG_PEOPLE": "on", "WG_MODE": "server"}), Steps: []svStep{{Files: map[string]string{
			"people.key": svPeopleKey + "\n", "link.key": svLinkKey + "\n",
			"vpn.json": svDoc(9018, valid, svOnePeer), "link.json": svLinkDoc,
		}}}},
	}
}

// svFreeUDP: a UDP port free on udp4 and udp6 right now.
func svFreeUDP(t *testing.T) int {
	t.Helper()
	svPortsMu.Lock()
	defer svPortsMu.Unlock()
	for i := 0; i < 50; i++ {
		c, err := net.ListenPacket("udp4", ":0")
		if err != nil {
			t.Fatal(err)
		}
		p := c.LocalAddr().(*net.UDPAddr).Port
		c.Close()
		if svPorts[p] {
			continue
		}
		svPorts[p] = true
		return p
	}
	t.Fatal("no free UDP port")
	return 0
}

// svPorts: the ports handed out in this run (the cases run at once).
var (
	svPortsMu sync.Mutex
	svPorts   = map[int]bool{}
)

func svExpand(s string, vars map[string]string) string {
	for k, v := range vars {
		s = strings.ReplaceAll(s, k, v)
	}
	return s
}

// svNormalise: the D3 rewrites of the module comment.
func svNormalise(b []byte, peoplePort, linkPort int) string {
	s := string(b)
	for _, r := range []struct {
		port int
		name string
	}{{peoplePort, "$PEOPLE_PORT"}, {linkPort, "$LINK_PORT"}} {
		n := strconv.Itoa(r.port)
		s = strings.ReplaceAll(s, `"port":`+n+`,`, `"port":"`+r.name+`",`)
		s = strings.ReplaceAll(s, ":"+n+":", ":"+r.name+":")
	}
	return strings.ReplaceAll(s, "link: listening on the data address failed", "link: listening on the control address failed")
}

func svIno(path string) uint64 {
	fi, err := os.Stat(path)
	if err != nil {
		return 0
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return st.Ino
	}
	return 0
}

// svWaitWrite: the status file's content after its first write past
// `after` (a rename: a new inode, other than the one there at `after`).
func svWaitWrite(t *testing.T, path string, after time.Time) []byte {
	t.Helper()
	time.Sleep(time.Until(after))
	prev := svIno(path)
	deadline := time.Now().Add(40 * time.Second)
	for time.Now().Before(deadline) {
		if ino := svIno(path); ino != 0 && ino != prev {
			b, err := os.ReadFile(path)
			if err == nil && svIno(path) == ino {
				return b
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Errorf("serve_status: no status write in %s", path)
	return nil
}

func svRun(t *testing.T, c *svCase) {
	dir := t.TempDir()
	peoplePort, linkPort := svFreeUDP(t), svFreeUDP(t)
	for linkPort == peoplePort {
		linkPort = svFreeUDP(t)
	}
	k, err := vpndoc.ParseKey(svPeopleKey)
	if err != nil {
		t.Fatal(err)
	}
	vars := map[string]string{
		"$DIR": dir, "$PEOPLE_PORT": strconv.Itoa(peoplePort), "$LINK_PORT": strconv.Itoa(linkPort),
		"$PEOPLE_PUB": tunnel.KeyString(tunnel.PublicKeyOf(k)),
	}
	var held []io.Closer
	for _, p := range c.Block {
		ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", p))
		if err != nil {
			t.Fatalf("%s: block %d: %v", c.Name, p, err)
		}
		held = append(held, ln)
	}
	if c.HoldPeople {
		pc, err := net.ListenPacket("udp4", fmt.Sprintf(":%d", peoplePort))
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()
	}
	apply := func(files map[string]string) {
		names := make([]string, 0, len(files))
		for n := range files {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			p := filepath.Join(dir, n)
			if files[n] == "" {
				os.Remove(p)
				continue
			}
			if err := os.WriteFile(p, []byte(svExpand(files[n], vars)), 0o640); err != nil {
				t.Fatal(err)
			}
		}
	}
	// The first step's files are there before the start.
	apply(c.Steps[0].Files)
	env := map[string]string{}
	for k, v := range c.Env {
		env[k] = svExpand(v, vars)
	}
	cfg, err := loadConfig(func(k string) string { return env[k] })
	if err != nil {
		t.Fatalf("%s: %v", c.Name, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { serve(ctx, cfg); close(done) }()
	defer func() {
		cancel()
		<-done
		for _, h := range held {
			h.Close()
		}
	}()
	statusFile := filepath.Join(dir, "status.json")
	for i := range c.Steps {
		s := &c.Steps[i]
		if i > 0 {
			apply(s.Files)
			if s.Unblock {
				for _, h := range held {
					h.Close()
				}
				held = nil
			}
		}
		b := svWaitWrite(t, statusFile, time.Now().Add(svSettle))
		if b == nil {
			return
		}
		s.Status = svNormalise(b, peoplePort, linkPort)
	}
}

func generateServeStatus(t *testing.T, ctx *oracle.Context) {
	t0, err := time.Parse(time.RFC3339, svT0)
	if err != nil {
		t.Fatal(err)
	}
	oldNow := clockNow
	clockNow = func() time.Time { return t0 }
	defer func() { clockNow = oldNow }()
	log.SetOutput(io.Discard)
	defer log.SetOutput(os.Stderr)
	cases := svCases()
	var wg sync.WaitGroup
	for i := range cases {
		wg.Add(1)
		go func(c *svCase) {
			defer wg.Done()
			svRun(t, c)
		}(&cases[i])
	}
	wg.Wait()
	if t.Failed() {
		return
	}
	ctx.WriteVectors(t, "serve_status", map[string]any{
		"t0":         svT0,
		"people_key": svPeopleKey,
		"cases":      cases,
	})
}
