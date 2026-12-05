package main

// HA follow-ups 3, item B: a new site's first node without a forwarded
// endpoint (a 1:1-NAT cloud server) is verified, not trusted: its observed
// source address, probed on UDP 51830 from a node at another site with a
// keyed challenge only the joiner can answer.

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
)

// fakeProber answers MeshProbe calls: per prober id an answer function
// (nil: unreachable); every call is recorded as id:target.
type fakeProber struct {
	answer map[string]func(target, challenge string) (string, error)
	calls  []string
}

func (f *fakeAgents) MeshProbe(_ context.Context, id, meshIP string, q MeshProbe) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.prober == nil {
		return "", errors.New("nodeagent " + id + " /v1/mesh/probe: unreachable")
	}
	f.prober.calls = append(f.prober.calls, id+":"+q.Target)
	fn := f.prober.answer[id]
	if fn == nil || f.down[id] {
		return "", errors.New("nodeagent " + id + " /v1/mesh/probe answered 504")
	}
	return fn(q.Target, q.Challenge)
}

func probeMAC(key []byte, challenge string) string {
	c, _ := base64.RawURLEncoding.DecodeString(challenge)
	m := hmac.New(sha256.New, key)
	m.Write([]byte(probeLabel))
	m.Write(c)
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

var probeKey = []byte("0123456789abcdef0123456789abcdef")

// right: the joiner's answer (its key); wrong: another key's.
func right(target, ch string) (string, error) { return probeMAC(probeKey, ch), nil }
func wrong(target, ch string) (string, error) {
	return probeMAC([]byte("ffffffffffffffffffffffffffffffff"), ch), nil
}

func (h *harness) issueProbe(t testing.TB, id, site, mesh string) *joiner {
	pub := "198.51.100.1:51830"
	req := CodeReq{ServerID: id, Role: "agent", Class: "cloud", Site: site, MeshIP: mesh, Ingress: true, ProbePublic: true,
		Mesh: MeshPlan{Peers: []MeshPeer{{ID: "n1", Pub: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=", Endpoint: &pub,
			AllowedIPs: []string{"10.215.0.1/32"}}}}}
	w := h.internal(clientHub, "POST", "/v1/codes", req)
	if w.Code != 201 {
		t.Fatalf("codes: %d %s", w.Code, w.Body)
	}
	var ans struct{ Code string }
	json.Unmarshal(w.Body.Bytes(), &ans)
	j := h.issueJoiner(t, id, ans.Code)
	return j
}

// enrolFrom: the enrolment as the edge router forwards it (X-Forwarded-For
// = src), with the probe key key ("" = none).
func (h *harness) enrolFrom(t testing.TB, j *joiner, src, key string) *httptest.ResponseRecorder {
	nonce := h.nonce(t, j.id)
	body, _ := json.Marshal(enrolReq{ServerID: j.id, Nonce: nonce, Proof: j.proof(nonce), CSR: j.csrPEM, ProbeKey: key,
		Mesh: MeshReport{Pub: "BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ="}})
	return h.public("POST", "/node/v1/enrol", body, map[string]string{"X-Forwarded-For": src})
}

var keyB64 = base64.RawURLEncoding.EncodeToString(probeKey)

const refusalPrefix = "site edge has no node reachable on UDP 51830: add its first node with --public-endpoint <public ipv4>:<port>"

func TestEnrolProbeVerified(t *testing.T) {
	h := newHarness(t)
	h.agents.prober = &fakeProber{answer: map[string]func(string, string) (string, error){"n1": right, "n2": right, "n3": right}}
	j := h.issueProbe(t, "n4", "edge", "10.215.0.4")
	if c := h.state(t).Codes["n4"]; !c.ProbePublic || c.Forward != "" {
		t.Fatalf("the code record: probe %v forward %q", c.ProbePublic, c.Forward)
	}
	w := h.enrolFrom(t, j, "10.0.0.1, 203.0.113.50", keyB64)
	if w.Code != 200 {
		t.Fatalf("enrol: %d %s", w.Code, w.Body)
	}
	if got := h.state(t).Nodes["n4"].Forward; got != "203.0.113.50:51830" {
		t.Fatalf("the verified forward: %q", got)
	}
	calls := h.agents.prober.calls
	if len(calls) != 1 || !strings.HasSuffix(calls[0], ":203.0.113.50:51830") || strings.HasPrefix(calls[0], "n4:") {
		t.Fatalf("probe calls %v (one, from a node at another site, to the observed address on 51830)", calls)
	}
	// The Hub plans it from the snapshot's enrolling entry.
	snap, err := h.s.snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var fwd string
	for _, e := range snap.Enrolling {
		if e.ID == "n4" {
			fwd = e.Forward
		}
	}
	if fwd != "203.0.113.50:51830" {
		t.Fatalf("the snapshot's enrolling forward %q", fwd)
	}
}

// refused: 409 with today's text, the code kept (a retry once the port is
// open), no node record, nothing signed.
func refused(t *testing.T, h *harness, w *httptest.ResponseRecorder, why string) {
	t.Helper()
	if w.Code != 409 || !strings.Contains(w.Body.String(), refusalPrefix) || !strings.Contains(w.Body.String(), why) {
		t.Fatalf("want 409 %q … %q: %d %s", refusalPrefix, why, w.Code, w.Body)
	}
	st := h.state(t)
	if c := st.Codes["n4"]; c == nil || c.Used || c.KeySHA256 == "" {
		t.Fatal("a refused check burnt the code")
	}
	if st.Nodes["n4"] != nil {
		t.Fatal("a refused check left a node record")
	}
	if len(h.enroll.signed) != 0 {
		t.Fatal("a refused check signed a certificate")
	}
}

func TestEnrolProbeWrongMAC(t *testing.T) {
	h := newHarness(t)
	h.agents.prober = &fakeProber{answer: map[string]func(string, string) (string, error){"n1": wrong, "n2": wrong, "n3": wrong}}
	j := h.issueProbe(t, "n4", "edge", "10.215.0.4")
	refused(t, h, h.enrolFrom(t, j, "203.0.113.50", keyB64), "didn't answer")
}

func TestEnrolProbeSilentThenAnother(t *testing.T) {
	h := newHarness(t)
	h.agents.prober = &fakeProber{answer: map[string]func(string, string) (string, error){"n2": right}}
	j := h.issueProbe(t, "n4", "edge", "10.215.0.4")
	if w := h.enrolFrom(t, j, "203.0.113.50", keyB64); w.Code != 200 {
		t.Fatalf("a second prober's right answer: %d %s", w.Code, w.Body)
	}
	if c := h.agents.prober.calls; len(c) != 2 {
		t.Fatalf("calls %v (n1 silent, then n2)", c)
	}
}

func TestEnrolProbeAllSilent(t *testing.T) {
	h := newHarness(t)
	h.agents.prober = &fakeProber{answer: map[string]func(string, string) (string, error){}}
	j := h.issueProbe(t, "n4", "edge", "10.215.0.4")
	refused(t, h, h.enrolFrom(t, j, "203.0.113.50", keyB64), "didn't answer")
	if c := h.agents.prober.calls; len(c) > maxProbers {
		t.Fatalf("%d probers asked (at most %d)", len(c), maxProbers)
	}
}

func TestEnrolProbeNoProberElsewhere(t *testing.T) {
	// Every other node is at the joiner's own site: no check from outside.
	h := newHarness(t, nodeSpec{"n1", "server", "home", "edge", "10.215.0.1", nil, []string{"198.51.100.1"}, true, false},
		nodeSpec{"n2", "server", "home", "main", "10.215.0.2", nil, nil, false, false})
	h.agents.prober = &fakeProber{answer: map[string]func(string, string) (string, error){"n1": right, "n2": right}}
	j := h.issueProbe(t, "n4", "edge", "10.215.0.4")
	refused(t, h, h.enrolFrom(t, j, "203.0.113.50", keyB64), "no Ready node at another site")
	if len(h.agents.prober.calls) != 0 {
		t.Fatalf("probed from %v", h.agents.prober.calls)
	}
}

func TestEnrolProbeNoKeyOrBadSource(t *testing.T) {
	h := newHarness(t)
	h.agents.prober = &fakeProber{answer: map[string]func(string, string) (string, error){"n1": right}}
	j := h.issueProbe(t, "n4", "edge", "10.215.0.4")
	refused(t, h, h.enrolFrom(t, j, "203.0.113.50", ""), "no probe key")
	refused(t, h, h.enrolFrom(t, j, "203.0.113.50", "c2hvcnQ"), "no probe key")
	refused(t, h, h.enrolFrom(t, j, "10.1.2.3", keyB64), "isn't a public IPv4 address")
	refused(t, h, h.enrolFrom(t, j, "2001:4860::1", keyB64), "isn't a public IPv4 address")
	if len(h.agents.prober.calls) != 0 {
		t.Fatalf("probed %v", h.agents.prober.calls)
	}
}

func TestEnrolProbeForwardTaken(t *testing.T) {
	h := newHarness(t)
	h.agents.prober = &fakeProber{answer: map[string]func(string, string) (string, error){"n1": right}}
	h.putState(t, func(st *nodeadmState) {
		st.Nodes["n9"] = &nodeRecord{Role: "agent", Site: "edge", MeshIP: "10.215.0.9", Forward: "203.0.113.50:51830", Serial: "01"}
	})
	j := h.issueProbe(t, "n4", "edge", "10.215.0.4")
	if w := h.enrolFrom(t, j, "203.0.113.50", keyB64); w.Code != 409 || !strings.Contains(w.Body.String(), "already node n9's") {
		t.Fatalf("a taken endpoint: %d %s", w.Code, w.Body)
	}
}

func TestCodeProbeAndForwardExclusive(t *testing.T) {
	h := newHarness(t)
	req := CodeReq{ServerID: "n4", Role: "agent", Class: "cloud", Site: "edge", MeshIP: "10.215.0.4", ProbePublic: true,
		PublicEndpoint: "203.0.113.50:51830", Mesh: MeshPlan{Peers: []MeshPeer{}}}
	if w := h.internal(clientHub, "POST", "/v1/codes", req); w.Code != 400 {
		t.Fatalf("probe_public with public_endpoint: %d %s", w.Code, w.Body)
	}
}

// Without probe_public nothing is probed and no probe key is needed (a
// forwarded endpoint, a node at a site with a gateway).
func TestEnrolNoProbeWithoutTheFlag(t *testing.T) {
	h := newHarness(t)
	h.agents.prober = &fakeProber{answer: map[string]func(string, string) (string, error){"n1": right}}
	j := h.issue(t, "n4", "agent", "cloud", "main", "10.215.0.4")
	if w := h.enrolFrom(t, j, "203.0.113.50", ""); w.Code != 200 {
		t.Fatalf("enrol: %d %s", w.Code, w.Body)
	}
	if len(h.agents.prober.calls) != 0 || h.state(t).Nodes["n4"].Forward != "" {
		t.Fatalf("probed %v, forward %q", h.agents.prober.calls, h.state(t).Nodes["n4"].Forward)
	}
}
