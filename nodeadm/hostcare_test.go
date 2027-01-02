package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/runtime"
	k8stesting "k8s.io/client-go/testing"
)

// Host care on Kubernetes (contract §20.2 "NEW (host care)", §21): nodeadm's
// copies of the §21 readers (held equal to the hostcare crate and the Hub
// by the shared vectors in testdata/hostcare/, byte copies of core
// hostcare/testdata/contract/), the persisted host-care state, the five
// hub.control routes and the portcullis_host_* metrics.

// ── fixtures ──

type hcDocCase struct {
	Name       string          `json:"name"`
	Supersedes string          `json:"supersedes"`
	Doc        json.RawMessage `json:"doc"`
	Valid      bool            `json:"valid"`
	Why        *string         `json:"why"`
	Now        string          `json:"now"`
	LastSeq    *uint64         `json:"last_seq"`
}

// hcReadCases reads one vector file's cases; a missing file is nil.
func hcReadCases(t testing.TB, path string) []hcDocCase {
	t.Helper()
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var root struct {
		V     int         `json:"v"`
		Cases []hcDocCase `json:"cases"`
	}
	if err := json.Unmarshal(b, &root); err != nil {
		t.Fatal(err)
	}
	if root.V != 1 || len(root.Cases) == 0 {
		t.Fatalf("%s: no cases", path)
	}
	return root.Cases
}

// hcDocCases: a document's v1 cases (the vectors README): the released
// <doc>/v1/<doc>_vectors.json without the cases compat_vectors.json
// supersedes, then every compat case (§21.18; a superseding case takes
// the released case's document and now).
func hcDocCases(t testing.TB, doc string) []hcDocCase {
	t.Helper()
	dir := "testdata/hostcare/" + doc + "/v1/"
	base := hcReadCases(t, dir+doc+"_vectors.json")
	compat := hcReadCases(t, dir+"compat_vectors.json")
	if compat == nil {
		t.Fatalf("%scompat_vectors.json is missing", dir)
	}
	byName := map[string]hcDocCase{}
	for _, c := range base {
		byName[c.Name] = c
	}
	gone := map[string]bool{}
	var fresh []hcDocCase
	for _, c := range compat {
		if c.Supersedes == "" {
			if _, dup := byName[c.Name]; dup {
				t.Fatalf("%s: compat case %q reuses a released name", doc, c.Name)
			}
			fresh = append(fresh, c)
			continue
		}
		old, ok := byName[c.Supersedes]
		if !ok || gone[c.Supersedes] || c.Doc != nil {
			t.Fatalf("%s: compat case %q: bad supersedes %q", doc, c.Name, c.Supersedes)
		}
		gone[c.Supersedes] = true
		c.Doc = old.Doc
		if c.Now == "" {
			c.Now = old.Now
		}
		if c.LastSeq == nil {
			c.LastSeq = old.LastSeq
		}
		fresh = append(fresh, c)
	}
	var out []hcDocCase
	for _, c := range base {
		if !gone[c.Name] {
			out = append(out, c)
		}
	}
	return append(out, fresh...)
}

// hcDocBytes: the case's exact bytes ({"raw_b64": …}) or its JSON value,
// compacted (the file's pretty-printing isn't part of the document).
func hcDocBytes(t testing.TB, doc json.RawMessage) []byte {
	t.Helper()
	var raw map[string]json.RawMessage
	if json.Unmarshal(doc, &raw) == nil && len(raw) == 1 && raw["raw_b64"] != nil {
		var s string
		if err := json.Unmarshal(raw["raw_b64"], &s); err != nil {
			t.Fatal(err)
		}
		b, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	var buf bytes.Buffer
	if err := json.Compact(&buf, doc); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func hcTime(t testing.TB, s string) time.Time {
	t.Helper()
	tm, err := time.Parse(time.RFC3339, s)
	if err != nil {
		t.Fatal(err)
	}
	return tm.UTC()
}

func hcKind(err error) string {
	if err == nil {
		return ""
	}
	if de, ok := err.(*hcDocError); ok {
		return de.ID
	}
	if ae, ok := err.(*apiError); ok {
		return ae.Kind
	}
	return "other: " + err.Error()
}

// hcStatusDoc: the vectors' kubernetes status, as node's own, in zone tz.
func hcStatusDoc(t testing.TB, node, tz string) []byte {
	t.Helper()
	var doc json.RawMessage
	for _, c := range hcDocCases(t, "status") {
		if c.Name == "full: kubernetes, with maintenance" {
			doc = c.Doc
		}
	}
	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		t.Fatal(err)
	}
	m["server"], m["tz"] = node, tz
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func hcSettingsDoc(seq uint64, mode string) map[string]any {
	return map[string]any{"v": 1, "seq": seq, "mode": mode,
		"window":     map[string]any{"days": []string{"sun"}, "start": "03:00", "minutes": 120},
		"grace_days": 14, "updates": "security", "written_at": "2026-11-18T09:59:00Z", "actor": "alice"}
}

func hcPut(h *harness, body any) *httptest.ResponseRecorder {
	return h.internal(clientHub, "PUT", "/v1/hostcare", body)
}

func hcOff(h *harness, node, actor string) *httptest.ResponseRecorder {
	return h.internal(clientHub, "POST", "/v1/hostcare/off", map[string]any{"node": node, "actor": actor})
}

func hcGet(t *testing.T, h *harness) hcGetAnswer {
	t.Helper()
	w := h.internal(clientHub, "GET", "/v1/hostcare", nil)
	if w.Code != 200 {
		t.Fatalf("GET /v1/hostcare: %d %s", w.Code, w.Body)
	}
	var a hcGetAnswer
	if err := json.Unmarshal(w.Body.Bytes(), &a); err != nil {
		t.Fatal(err)
	}
	return a
}

func hcNodeOf(t *testing.T, a hcGetAnswer, node string) hcNodeView {
	t.Helper()
	for _, n := range a.Nodes {
		if n.Node == node {
			return n
		}
	}
	t.Fatalf("GET /v1/hostcare lists no %s", node)
	return hcNodeView{}
}

// report stores node's report, as POST /node/v1/hostcare/status does.
func report(t *testing.T, h *harness, node, tz string) {
	t.Helper()
	if err := h.s.recordHostStatus(context.Background(), node, hcStatusDoc(t, node, tz)); err != nil {
		t.Fatalf("report %s: %v", node, err)
	}
}

func wantErr(t *testing.T, w *httptest.ResponseRecorder, status int, kind string) {
	t.Helper()
	if w.Code != status {
		t.Fatalf("status %d, want %d: %s", w.Code, status, w.Body)
	}
	var e map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &e); err != nil {
		t.Fatalf("answer isn't JSON: %s", w.Body)
	}
	if e["kind"] != kind || e["error"] == "" || len(e) != 2 {
		t.Fatalf("answer %s, want {error, kind: %s}", w.Body, kind)
	}
}

// ── the vectors ──

// TestHostCareVectors: nodeadm's copies of the §21 readers on the shared
// document vectors, and the hub.control route cases of
// nodeadm_vectors.json replayed on a harness (the node routes' cases are
// Task 2's, the window vectors with the window computation).
func TestHostCareVectors(t *testing.T) {
	t.Run("settings", func(t *testing.T) {
		for _, c := range hcDocCases(t, "settings") {
			t.Run(c.Name, func(t *testing.T) {
				s, err := decodeSettings(hcDocBytes(t, c.Doc))
				got := hcKind(err)
				if err == nil && c.LastSeq != nil && s.Seq <= *c.LastSeq {
					got = "seq_not_newer" // nodeadm: a stored seq ≥ the new one (P4)
				}
				checkWhy(t, c, got)
			})
		}
	})
	t.Run("request", func(t *testing.T) {
		for _, c := range hcDocCases(t, "request") {
			t.Run(c.Name, func(t *testing.T) {
				_, err := decodeRequest(hcDocBytes(t, c.Doc), hcTime(t, c.Now))
				checkWhy(t, c, hcKind(err))
			})
		}
	})
	t.Run("running_ops", func(t *testing.T) {
		for _, c := range hcDocCases(t, "running_ops") {
			t.Run(c.Name, func(t *testing.T) {
				_, err := decodeRunningOps(hcDocBytes(t, c.Doc), hcTime(t, c.Now))
				checkWhy(t, c, hcKind(err))
			})
		}
	})
	// The status is stored raw (the Hub decodes it strictly): nodeadm's
	// envelope check passes every valid case and, on an invalid one, either
	// passes (a fault the Hub refuses) or names the vector's own id.
	t.Run("status envelope", func(t *testing.T) {
		refused := map[string]bool{}
		for _, c := range hcDocCases(t, "status") {
			t.Run(c.Name, func(t *testing.T) {
				raw := hcDocBytes(t, c.Doc)
				var head struct {
					Server any `json:"server"`
				}
				json.Unmarshal(raw, &head)
				node, _ := head.Server.(string)
				_, err := checkStatusEnvelope(raw, node)
				got := hcKind(err)
				switch {
				case c.Valid && err != nil:
					t.Fatalf("valid status refused: %s", got)
				// The envelope knows only v, server and tz, so a crit
				// name it can't resolve is left to the Hub: a later
				// fault of those keys is what it refuses then.
				case !c.Valid && *c.Why == "unknown_critical" && (got == "bad_tz" || got == "bad_server"):
					refused[got] = true
				case !c.Valid && err != nil && got != *c.Why:
					t.Fatalf("refused as %s, want %s (or passed to the Hub)", got, *c.Why)
				case err != nil:
					refused[got] = true
				}
			})
		}
		for _, id := range []string{"too_large", "bad_utf8", "trailing_data", "duplicate_key", "bad_version", "bad_tz"} {
			if !refused[id] {
				t.Errorf("no status case refused as %s by the envelope check", id)
			}
		}
	})
	t.Run("routes", func(t *testing.T) {
		for _, c := range hcRouteCases(t) {
			if !strings.Contains(c.Route, " /v1/") {
				continue // the node's routes (Task 2)
			}
			t.Run(c.Name, func(t *testing.T) { replayHostCare(t, c) })
		}
	})
}

func checkWhy(t *testing.T, c hcDocCase, got string) {
	t.Helper()
	want := ""
	if c.Why != nil {
		want = *c.Why
	}
	if c.Valid != (want == "") {
		t.Fatalf("case: valid %v with why %q", c.Valid, want)
	}
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

// hcRouteCase is one case of nodeadm_vectors.json (the vectors README).
type hcRouteCase struct {
	Name   string                     `json:"name"`
	Route  string                     `json:"route"`
	Node   *string                    `json:"node"`
	State  map[string]json.RawMessage `json:"state"`
	Body   json.RawMessage            `json:"body"`
	Status int                        `json:"status"`
	Answer json.RawMessage            `json:"answer"`
	After  map[string]json.RawMessage `json:"after"`
}

func hcRouteCases(t testing.TB) []hcRouteCase {
	t.Helper()
	b, err := os.ReadFile("testdata/hostcare/nodeadm/v1/nodeadm_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var root struct {
		Cases []hcRouteCase `json:"cases"`
	}
	if err := json.Unmarshal(b, &root); err != nil {
		t.Fatal(err)
	}
	return root.Cases
}

// hcSetup builds a harness holding the case's state (the vectors README's
// keys), with the case's clock and random ids.
func hcSetup(t *testing.T, c hcRouteCase) *harness {
	t.Helper()
	var vs struct {
		Now   string `json:"now"`
		Nodes []struct {
			Name  string `json:"name"`
			Role  string `json:"role"`
			Ready bool   `json:"ready"`
		} `json:"nodes"`
		Settings *Settings `json:"settings"`
		Reports  map[string]struct {
			ReportedAt string          `json:"reported_at"`
			Status     json.RawMessage `json:"status"`
		} `json:"reports"`
		Zones map[string]string `json:"zones"`
		Offs  map[string]struct {
			ID    string `json:"id"`
			Actor string `json:"actor"`
			At    string `json:"at"`
			Read  bool   `json:"read"`
		} `json:"offs"`
		LastOff    map[string]offRecord `json:"last_off"`
		RunningOps *struct {
			ReceivedAt string          `json:"received_at"`
			Doc        json.RawMessage `json:"doc"`
		} `json:"running_ops"`
		Requests map[string]Request `json:"requests"`
		Windows  map[string]struct {
			Since string `json:"since"`
			Until string `json:"until"`
			By    string `json:"by"`
		} `json:"windows"`
		WindowLog    []windowEntry        `json:"window_log"`
		LastWindowAt map[string]time.Time `json:"last_window_at"`
		OpLockHeld   bool                 `json:"op_lock_held"`
		DBHold       bool                 `json:"db_hold"`
		Removing     *string              `json:"removing"`
		IDs          []string             `json:"ids"`
	}
	b, _ := json.Marshal(c.State)
	if err := json.Unmarshal(b, &vs); err != nil {
		t.Fatal(err)
	}
	var specs []nodeSpec
	for i, n := range vs.Nodes {
		specs = append(specs, nodeSpec{n.Name, n.Role, "home", "main", fmt.Sprintf("10.215.0.%d", i+1), nil, nil, n.Ready, false})
	}
	h := newHarness(t, specs...)
	now := hcTime(t, vs.Now)
	h.setNow(now)
	var ids []byte
	for _, id := range vs.IDs {
		b, err := hex.DecodeString(id)
		if err != nil || len(b) != 8 {
			t.Fatalf("id %q", id)
		}
		ids = append(ids, b...)
	}
	h.s.rand = &replayRand{b: ids}
	h.putState(t, func(st *nodeadmState) {
		hc := st.hostCare()
		hc.Settings = vs.Settings
		for n, z := range vs.Zones {
			hc.PinnedTZ[n] = z
		}
		for n, o := range vs.Offs {
			hc.Offs[n] = offOrder{ID: o.ID, Actor: o.Actor, At: hcTime(t, o.At), Delivered: o.Read}
		}
		for n, o := range vs.LastOff {
			hc.LastOff[n] = o
		}
		hc.WindowLog = append(hc.WindowLog, vs.WindowLog...)
		for n, at := range vs.LastWindowAt {
			hc.LastWindowAt[n] = at
		}
		for n, w := range vs.Windows {
			st.Windows[n] = &maintWindow{Since: hcTime(t, w.Since), Until: hcTime(t, w.Until), Opener: w.By}
			st.Maintenance[n] = true
		}
		if vs.DBHold {
			st.DBHold = &dbHold{Since: now.Add(-time.Minute), Until: now.Add(time.Hour)}
		}
		if vs.Removing != nil {
			st.Nodes[*vs.Removing] = &nodeRecord{Role: "server", Removed: true}
		}
	})
	h.s.hcMu.Lock()
	for n, r := range vs.Reports {
		h.s.hcStatus[n] = nodeStatus{At: hcTime(t, r.ReportedAt), Raw: hcDocBytes(t, r.Status)}
	}
	for n, r := range vs.Requests {
		h.s.hcRequests[n] = r
	}
	if vs.RunningOps != nil {
		// The copy as the case holds it, decoded at its own written_at: a
		// copy that reads stale or ahead at the case's now (the clock moved
		// since the PUT) is the state the case tests.
		var head struct {
			WrittenAt string `json:"written_at"`
		}
		json.Unmarshal(vs.RunningOps.Doc, &head)
		o, err := decodeRunningOps(hcDocBytes(t, vs.RunningOps.Doc), hcTime(t, head.WrittenAt))
		if err != nil {
			t.Fatalf("the case's running ops: %v", err)
		}
		h.s.hcOps, h.s.hcOpsAt = &o, hcTime(t, vs.RunningOps.ReceivedAt)
	}
	h.s.hcMu.Unlock()
	if vs.OpLockHeld {
		h.s.opMu.Lock()
		t.Cleanup(h.s.opMu.Unlock)
	}
	return h
}

// hcView is nodeadm's host-care state in the vectors' shape (the keys a
// case's after may list).
func hcView(t *testing.T, h *harness) map[string]any {
	t.Helper()
	st := h.state(t)
	hc := st.hostCare()
	out := map[string]any{}
	out["settings"] = hc.Settings
	h.s.hcMu.Lock()
	reports := map[string]any{}
	for n, r := range h.s.hcStatus {
		reports[n] = map[string]any{"reported_at": rfc3339(r.At), "status": json.RawMessage(r.Raw)}
	}
	requests := map[string]any{}
	for n, r := range h.s.hcRequests {
		requests[n] = r
	}
	out["reports"], out["requests"] = reports, requests
	h.s.hcMu.Unlock()
	out["zones"] = hc.PinnedTZ
	offs := map[string]any{}
	for n, o := range hc.Offs {
		offs[n] = map[string]any{"id": o.ID, "actor": o.Actor, "at": rfc3339(o.At), "read": o.Delivered}
	}
	out["offs"] = offs
	out["last_off"] = hc.LastOff
	windows := map[string]any{}
	for n, w := range st.Windows {
		windows[n] = map[string]any{"since": rfc3339(w.Since), "until": rfc3339(w.Until), "by": w.Opener}
	}
	out["windows"] = windows
	out["window_log"] = hc.WindowLog
	out["last_window_at"] = hc.LastWindowAt
	b, _ := json.Marshal(out)
	var v map[string]any
	json.Unmarshal(b, &v)
	return v
}

func replayHostCare(t *testing.T, c hcRouteCase) {
	h := hcSetup(t, c)
	before := hcView(t, h)
	method, path, _ := strings.Cut(c.Route, " ")
	var body []byte
	if len(c.Body) > 0 && string(c.Body) != "null" {
		body = c.Body
	}
	w := h.do(h.s.InternalHandler(), clientHub, method, path, body, nil)
	if w.Code != c.Status {
		t.Fatalf("status %d, want %d: %s", w.Code, c.Status, w.Body)
	}
	want := []byte(c.Answer)
	if string(c.Answer) == "null" || len(c.Answer) == 0 {
		want = nil
	}
	if (want == nil) != (w.Body.Len() == 0) || (want != nil && !jsonEqual(w.Body.Bytes(), want)) {
		t.Fatalf("answer\n got %s\nwant %s", w.Body, c.Answer)
	}
	after := hcView(t, h)
	expect := map[string]any{}
	for k, v := range before {
		expect[k] = v
	}
	for k, raw := range c.After {
		var v any
		if err := json.Unmarshal(raw, &v); err != nil {
			t.Fatal(err)
		}
		if _, known := before[k]; !known {
			t.Fatalf("after key %s isn't one this replay reads", k)
		}
		expect[k] = v
	}
	if !reflect.DeepEqual(after, expect) {
		g, _ := json.Marshal(after)
		e, _ := json.Marshal(expect)
		t.Fatalf("state after\n got %s\nwant %s", g, e)
	}
}

// ── PUT /v1/hostcare ──

func TestHostCarePutSettingsOnly(t *testing.T) {
	h := newHarness(t)
	for _, key := range []string{"enabled", "nodes_off"} {
		w := hcPut(h, map[string]any{key: true, "settings": hcSettingsDoc(1, "C")})
		wantErr(t, w, 400, "unknown_key")
		if !strings.Contains(w.Body.String(), "unknown key "+key) {
			t.Fatalf("answer %s", w.Body)
		}
	}
	if st := h.state(t); st.HostCare != nil && st.HostCare.Settings != nil {
		t.Fatal("refused settings stored")
	}
	if w := hcPut(h, map[string]any{"settings": hcSettingsDoc(1, "C")}); w.Code != 204 || w.Body.Len() != 0 {
		t.Fatalf("PUT: %d %s", w.Code, w.Body)
	}
}

func TestHostCarePutPersists(t *testing.T) {
	h := newHarness(t)
	if w := hcPut(h, map[string]any{"settings": hcSettingsDoc(4, "A")}); w.Code != 204 {
		t.Fatalf("PUT: %d %s", w.Code, w.Body)
	}
	// Reloaded the way the Secret store reloads it (strict decode).
	st, _, _ := h.store.Load(context.Background())
	b, _ := json.Marshal(st)
	if !strings.Contains(string(b), `"hostcare":{`) {
		t.Fatalf("no hostcare key in the state: %s", b)
	}
	re, err := decodeState(b)
	if err != nil {
		t.Fatal(err)
	}
	s := re.HostCare.Settings
	if s == nil || s.Seq != 4 || s.Mode != "A" || s.Window.Start != "03:00" || s.Actor != "alice" || rfc3339(s.WrittenAt) != "2026-11-18T09:59:00Z" {
		t.Fatalf("reloaded settings %+v", s)
	}
	// A restarted nodeadm answers them.
	a := hcGet(t, h)
	if a.Settings == nil || a.Settings.Seq != 4 {
		t.Fatalf("GET settings %+v", a.Settings)
	}
}

func TestHostCarePutSeqNotNewer409(t *testing.T) {
	h := newHarness(t)
	if w := hcPut(h, map[string]any{"settings": hcSettingsDoc(5, "A")}); w.Code != 204 {
		t.Fatalf("PUT: %d %s", w.Code, w.Body)
	}
	for _, seq := range []uint64{5, 4} {
		w := hcPut(h, map[string]any{"settings": hcSettingsDoc(seq, "C")})
		wantErr(t, w, 409, "seq_not_newer")
		if !strings.Contains(w.Body.String(), fmt.Sprintf("seq %d is not newer than the stored seq 5", seq)) {
			t.Fatalf("answer %s", w.Body)
		}
	}
	if s := h.state(t).HostCare.Settings; s.Seq != 5 || s.Mode != "A" {
		t.Fatalf("stored %+v", s)
	}
	if w := hcPut(h, map[string]any{"settings": hcSettingsDoc(6, "C")}); w.Code != 204 {
		t.Fatalf("PUT seq 6: %d %s", w.Code, w.Body)
	}
}

func TestHostCarePutInvalid400ReaderID(t *testing.T) {
	h := newHarness(t)
	bad := func(f func(m map[string]any)) map[string]any {
		m := hcSettingsDoc(1, "C")
		f(m)
		return map[string]any{"settings": m}
	}
	for kind, body := range map[string]any{
		"bad_minutes":      bad(func(m map[string]any) { m["window"].(map[string]any)["minutes"] = 30 }),
		"bad_mode":         bad(func(m map[string]any) { m["mode"] = "D" }),
		"duplicate_day":    bad(func(m map[string]any) { m["window"].(map[string]any)["days"] = []string{"sun", "sun"} }),
		"bad_grace":        bad(func(m map[string]any) { m["grace_days"] = 0 }),
		"bad_time":         bad(func(m map[string]any) { m["written_at"] = "2026-11-18T09:59:00+00:00" }),
		"bad_actor":        bad(func(m map[string]any) { m["actor"] = "Alice" }),
		"bad_crit":         bad(func(m map[string]any) { m["crit"] = []string{} }),
		"unknown_critical": bad(func(m map[string]any) { m["crit"] = []string{"enabled"} }),
		"missing_key":      bad(func(m map[string]any) { delete(m, "updates") }),
		"null_key":         bad(func(m map[string]any) { m["updates"] = nil }),
		"bad_version":      bad(func(m map[string]any) { m["v"] = 2 }),
	} {
		w := hcPut(h, body)
		wantErr(t, w, 400, kind)
	}
	for kind, raw := range map[string]string{
		"missing_key": `{}`,
		"null_key":    `{"settings":null}`,
		"bad_json":    `{"settings":`,
	} {
		w := h.do(h.s.InternalHandler(), clientHub, "PUT", "/v1/hostcare", []byte(raw), nil)
		wantErr(t, w, 400, kind)
	}
	w := hcPut(h, bad(func(m map[string]any) { m["window"].(map[string]any)["minutes"] = 30 }))
	if !strings.Contains(w.Body.String(), "settings: window.minutes must be 60-360") {
		t.Fatalf("answer %s", w.Body)
	}
	if st := h.state(t); st.HostCare != nil && st.HostCare.Settings != nil {
		t.Fatal("an invalid document was stored")
	}
}

// ── POST /v1/hostcare/off ──

func TestHostCareOffOneNode(t *testing.T) {
	h := newHarness(t)
	report(t, h, "n1", "Europe/Rome")
	report(t, h, "n2", "Europe/Rome")
	h.s.hcMu.Lock()
	h.s.hcRequests["n1"] = Request{V: 1, ID: "1a2b3c4d5e6f7a8b", Kind: "reboot_now", At: vecNow, Actor: "alice"}
	h.s.hcMu.Unlock()
	if got := scrape(t, h.s.metrics); got[`portcullis_host_run_ok{server="n1"}`] != 1 || got[`portcullis_host_run_ok{server="n2"}`] != 1 {
		t.Fatalf("no host metrics before the off: %v", got)
	}
	h.s.rand = &replayRand{b: []byte{0xc0, 0xff, 0xee, 0, 0, 0, 0, 1}}
	if w := hcOff(h, "n1", "alice"); w.Code != 204 || w.Body.Len() != 0 {
		t.Fatalf("off: %d %s", w.Code, w.Body)
	}
	hc := h.state(t).HostCare
	if o := hc.Offs["n1"]; o.ID != "c0ffee0000000001" || o.Actor != "alice" || !o.At.Equal(vecNow) || o.Delivered {
		t.Fatalf("order %+v", o)
	}
	if lo := hc.LastOff["n1"]; lo.Actor != "alice" || !lo.At.Equal(vecNow) {
		t.Fatalf("last off %+v", lo)
	}
	if _, ok := hc.PinnedTZ["n1"]; ok || hc.PinnedTZ["n2"] != "Europe/Rome" {
		t.Fatalf("pinned zones %v", hc.PinnedTZ)
	}
	if _, ok := hc.Offs["n2"]; ok {
		t.Fatal("n2 got an order")
	}
	h.s.hcMu.Lock()
	_, rep := h.s.hcStatus["n1"]
	_, req := h.s.hcRequests["n1"]
	_, rep2 := h.s.hcStatus["n2"]
	h.s.hcMu.Unlock()
	if rep || req || !rep2 {
		t.Fatalf("after the off: n1 report %v request %v, n2 report %v", rep, req, rep2)
	}
	got := scrape(t, h.s.metrics)
	for k := range got {
		if strings.HasPrefix(k, "portcullis_host_") && strings.Contains(k, `server="n1"`) {
			t.Fatalf("n1's host metrics still exported: %s", k)
		}
	}
	if got[`portcullis_host_run_ok{server="n2"}`] != 1 {
		t.Fatal("n2's host metrics gone")
	}
	a := hcGet(t, h)
	n1 := hcNodeOf(t, a, "n1")
	if n1.Enabled || n1.ReportedAt != nil || string(n1.Status) != "null" || n1.Zone != nil || n1.LastOff == nil || n1.LastOff.Actor != "alice" {
		t.Fatalf("GET n1 %+v", n1)
	}
	if w := h.internal(clientHub, "POST", "/v1/hostcare/off", map[string]any{"node": "n1", "actor": "Bad Actor"}); w.Code != 400 {
		t.Fatalf("a bad actor: %d %s", w.Code, w.Body)
	}
}

func TestHostCareOffLeavesOpenWindow(t *testing.T) {
	h := newHarness(t)
	report(t, h, "n1", "UTC")
	since := vecNow.Add(-10 * time.Minute)
	h.putState(t, func(st *nodeadmState) {
		st.Windows["n1"] = &maintWindow{Since: since, Until: since.Add(maintMax), Opener: "hostcare"}
		st.Maintenance["n1"] = true
		appendWindowLog(st.hostCare(), windowEntry{Node: "n1", OnAt: since, Why: "window"})
	})
	if w := hcOff(h, "n1", "alice"); w.Code != 204 {
		t.Fatalf("off: %d %s", w.Code, w.Body)
	}
	st := h.state(t)
	if w := st.Windows["n1"]; w == nil || w.Opener != "hostcare" || !st.Maintenance["n1"] {
		t.Fatalf("the host-care window ended with the off: %+v", w)
	}
	if l := st.HostCare.WindowLog; len(l) != 1 || l[0].OffAt != nil {
		t.Fatalf("window log %+v", l)
	}
}

func TestHostCareOffKeepsLastWindowAt(t *testing.T) {
	h := newHarness(t)
	report(t, h, "n1", "UTC")
	granted := vecNow.Add(-3 * time.Hour)
	h.putState(t, func(st *nodeadmState) { st.hostCare().LastWindowAt["n1"] = granted })
	if w := hcOff(h, "n1", "alice"); w.Code != 204 {
		t.Fatalf("off: %d %s", w.Code, w.Body)
	}
	// The node reads its order, then is turned on again on the node.
	h.putState(t, func(st *nodeadmState) {
		o := st.hostCare().Offs["n1"]
		o.Delivered = true
		st.hostCare().Offs["n1"] = o
	})
	report(t, h, "n1", "UTC")
	hc := h.state(t).HostCare
	if !hc.LastWindowAt["n1"].Equal(granted) {
		t.Fatalf("last_window_at %v", hc.LastWindowAt)
	}
	if !hcCapped(hc, "n1", vecNow) {
		t.Fatal("the 24 h cap forgot the grant before the off")
	}
	if hcCapped(hc, "n1", granted.Add(24*time.Hour)) || hcCapped(hc, "n2", vecNow) {
		t.Fatal("capped past 24 h, or a node without a grant")
	}
	if !hcNodeOf(t, hcGet(t, h), "n1").Enabled {
		t.Fatal("n1 isn't on after its new report")
	}
}

func TestHostCareNodeOnNeedsReportAndNoUnreadOrder(t *testing.T) {
	h := newHarness(t)
	if hcNodeOf(t, hcGet(t, h), "n1").Enabled {
		t.Fatal("on without a report")
	}
	report(t, h, "n1", "UTC")
	if !hcNodeOf(t, hcGet(t, h), "n1").Enabled {
		t.Fatal("off with a report")
	}
	// A stored report and an unread order: off.
	h.putState(t, func(st *nodeadmState) {
		st.hostCare().Offs["n1"] = offOrder{ID: "5a5a5a5a5a5a5a5a", Actor: "alice", At: vecNow.Add(-time.Minute)}
	})
	n1 := hcNodeOf(t, hcGet(t, h), "n1")
	if n1.Enabled || n1.Status == nil {
		t.Fatalf("a report with an unread order: %+v", n1)
	}
	// A new report is refused while the order is unread.
	err := h.s.recordHostStatus(context.Background(), "n1", hcStatusDoc(t, "n1", "UTC"))
	if hcKind(err) != "hostcare_off" {
		t.Fatalf("report with an unread order: %v", err)
	}
	// The order read: on again.
	h.putState(t, func(st *nodeadmState) {
		o := st.hostCare().Offs["n1"]
		o.Delivered = true
		st.hostCare().Offs["n1"] = o
	})
	if !hcNodeOf(t, hcGet(t, h), "n1").Enabled {
		t.Fatal("off once its order was read")
	}
	// An order 7 days old is no longer unread.
	h.putState(t, func(st *nodeadmState) {
		st.hostCare().Offs["n1"] = offOrder{ID: "5a5a5a5a5a5a5a5a", Actor: "alice", At: vecNow.Add(-7 * 24 * time.Hour)}
	})
	if !hcNodeOf(t, hcGet(t, h), "n1").Enabled {
		t.Fatal("an expired order still counts")
	}
}

func TestHostCareOffStarAllNodes(t *testing.T) {
	h := newHarness(t)
	for _, n := range []string{"n1", "n2", "n3"} {
		report(t, h, n, "UTC")
	}
	h.s.rand = &replayRand{b: []byte{1, 1, 1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 3, 3, 3, 3, 3, 3, 3, 3}}
	if w := hcOff(h, "*", "cli:pc"); w.Code != 204 {
		t.Fatalf("off *: %d %s", w.Code, w.Body)
	}
	hc := h.state(t).HostCare
	for i, n := range []string{"n1", "n2", "n3"} {
		want := strings.Repeat(fmt.Sprintf("%02x", i+1), 8)
		if o := hc.Offs[n]; o.ID != want || o.Actor != "cli:pc" || hc.LastOff[n].Actor != "cli:pc" {
			t.Fatalf("%s: order %+v, last off %+v", n, o, hc.LastOff[n])
		}
	}
	if len(hc.PinnedTZ) != 0 {
		t.Fatalf("zones %v", hc.PinnedTZ)
	}
	h.s.hcMu.Lock()
	defer h.s.hcMu.Unlock()
	if len(h.s.hcStatus) != 0 {
		t.Fatal("reports kept")
	}
}

func TestHostCareOffUnknownNode404(t *testing.T) {
	h := newHarness(t)
	for _, n := range []string{"n9", "N1", strings.Repeat("x", 100)} {
		w := hcOff(h, n, "alice")
		wantErr(t, w, 404, "unknown_node")
	}
	if w := hcOff(h, "n9", "alice"); !strings.Contains(w.Body.String(), "unknown node n9") {
		t.Fatalf("answer %s", w.Body)
	}
	if st := h.state(t); st.HostCare != nil && len(st.HostCare.Offs)+len(st.HostCare.LastOff) != 0 {
		t.Fatal("an unknown node's off changed the state")
	}
}

// R45 M6: a name whose record goes (a removal finishing) between the
// cluster list and the mutation, or is marked removed, gets no off order
// and no last off; the others do. A single named node gone so is 404.
func TestHostCareOffSkipsRemovedNodes(t *testing.T) {
	h := newHarness(t)
	for _, n := range []string{"n1", "n2", "n3"} {
		report(t, h, n, "UTC")
	}
	h.putState(t, func(st *nodeadmState) {
		st.Nodes["n2"] = &nodeRecord{Role: "server"}
		st.Nodes["n3"] = &nodeRecord{Role: "server", Removed: true}
	})
	var once sync.Once
	h.kube.PrependReactor("list", "nodes", func(a k8stesting.Action) (bool, runtime.Object, error) {
		once.Do(func() { h.putState(t, func(st *nodeadmState) { delete(st.Nodes, "n2") }) })
		return false, nil, nil
	})
	if w := hcOff(h, "*", "cli:pc"); w.Code != 204 {
		t.Fatalf("off *: %d %s", w.Code, w.Body)
	}
	hc := h.state(t).HostCare
	for _, n := range []string{"n2", "n3"} {
		if _, ok := hc.Offs[n]; ok {
			t.Fatalf("%s: an off order for a removed node", n)
		}
		if _, ok := hc.LastOff[n]; ok {
			t.Fatalf("%s: a last off for a removed node", n)
		}
	}
	if hc.Offs["n1"].Actor != "cli:pc" || hc.LastOff["n1"].Actor != "cli:pc" {
		t.Fatalf("n1: order %+v, last off %+v", hc.Offs["n1"], hc.LastOff["n1"])
	}
	// A single named node marked removed: 404, nothing written.
	wantErr(t, hcOff(h, "n3", "alice"), 404, "unknown_node")
	if _, ok := h.state(t).HostCare.Offs["n3"]; ok {
		t.Fatal("n3: an off order after the 404")
	}
}

func TestHostCareOffOrdersPrunedAfter7Days(t *testing.T) {
	h := newHarness(t)
	h.putState(t, func(st *nodeadmState) {
		hc := st.hostCare()
		hc.Offs["n2"] = offOrder{ID: "2222222222222222", Actor: "alice", At: vecNow.Add(-7 * 24 * time.Hour)}
		hc.Offs["n3"] = offOrder{ID: "3333333333333333", Actor: "alice", At: vecNow.Add(-7*24*time.Hour + time.Second)}
		hc.LastOff["n2"] = offRecord{Actor: "alice", At: vecNow.Add(-7 * 24 * time.Hour)}
	})
	if w := hcOff(h, "n1", "alice"); w.Code != 204 {
		t.Fatalf("off: %d %s", w.Code, w.Body)
	}
	hc := h.state(t).HostCare
	if _, ok := hc.Offs["n2"]; ok {
		t.Fatal("a 7-day-old order kept")
	}
	if _, ok := hc.Offs["n3"]; !ok {
		t.Fatal("an order under 7 days pruned")
	}
	if _, ok := hc.Offs["n1"]; !ok {
		t.Fatal("the new order missing")
	}
	if hc.LastOff["n2"].Actor != "alice" {
		t.Fatal("the last off went with its order")
	}
}

// ── GET /v1/hostcare ──

func TestHostCareGetShowsLastOffAndWindowLog(t *testing.T) {
	h := newHarness(t)
	report(t, h, "n1", "Europe/Rome")
	on, off := vecNow.Add(-2*time.Hour), vecNow.Add(-90*time.Minute)
	h.putState(t, func(st *nodeadmState) {
		hc := st.hostCare()
		appendWindowLog(hc, windowEntry{Node: "n3", OnAt: on, OffAt: &off, Why: "window"})
		appendWindowLog(hc, windowEntry{Node: "n1", OnAt: vecNow.Add(-time.Minute), Why: "request"})
	})
	if w := hcOff(h, "n2", "bob"); w.Code != 204 {
		t.Fatal(w.Body)
	}
	w := h.internal(clientHub, "GET", "/v1/hostcare", nil)
	var raw map[string]json.RawMessage
	json.Unmarshal(w.Body.Bytes(), &raw)
	var windows []map[string]any
	json.Unmarshal(raw["windows"], &windows)
	want := []map[string]any{
		{"node": "n3", "on_at": rfc3339(on), "off_at": rfc3339(off), "why": "window"},
		{"node": "n1", "on_at": rfc3339(vecNow.Add(-time.Minute)), "off_at": nil, "why": "request"},
	}
	if !reflect.DeepEqual(windows, want) {
		t.Fatalf("windows %s", raw["windows"])
	}
	a := hcGet(t, h)
	if n2 := hcNodeOf(t, a, "n2"); n2.LastOff == nil || n2.LastOff.Actor != "bob" || n2.LastOff.At != rfc3339(vecNow) {
		t.Fatalf("n2 %+v", n2)
	}
	if n1 := hcNodeOf(t, a, "n1"); n1.LastOff != nil || !n1.Enabled || n1.ReportedAt == nil || *n1.ReportedAt != rfc3339(vecNow) {
		t.Fatalf("n1 %+v", n1)
	}
	if a.V != 1 || a.Settings != nil || len(a.Nodes) != 3 || a.Nodes[0].Node != "n1" || a.Nodes[2].Node != "n3" {
		t.Fatalf("answer %+v", a)
	}
	// No running ops, no requests, no off order (its id) in the Hub's
	// answer: exactly §20.2's keys, top level and per node.
	if len(raw) != 4 || raw["v"] == nil || raw["settings"] == nil || raw["nodes"] == nil || raw["windows"] == nil {
		t.Fatalf("top-level keys: %s", w.Body)
	}
	var nodes []map[string]json.RawMessage
	json.Unmarshal(raw["nodes"], &nodes)
	for _, n := range nodes {
		if len(n) != 6 {
			t.Fatalf("node keys %v", n)
		}
	}
	if st := h.state(t); strings.Contains(w.Body.String(), st.HostCare.Offs["n2"].ID) {
		t.Fatal("the answer carries an off order's id")
	}
}

func TestHostCareWindowLogKeeps100(t *testing.T) {
	h := newHarness(t)
	h.putState(t, func(st *nodeadmState) {
		for i := range 105 {
			appendWindowLog(st.hostCare(), windowEntry{Node: "n1", OnAt: vecNow.Add(time.Duration(i) * time.Minute), Why: "window"})
		}
	})
	l := h.state(t).HostCare.WindowLog
	if len(l) != 100 || !l[0].OnAt.Equal(vecNow.Add(5*time.Minute)) || !l[99].OnAt.Equal(vecNow.Add(104*time.Minute)) {
		t.Fatalf("log: %d entries, %v … %v", len(l), l[0].OnAt, l[len(l)-1].OnAt)
	}
	if a := hcGet(t, h); len(a.Windows) != 100 {
		t.Fatalf("GET windows: %d", len(a.Windows))
	}
}

func TestHostCareGetShowsZoneAndWindows(t *testing.T) {
	h := newHarness(t)
	report(t, h, "n1", "Europe/Rome")
	report(t, h, "n1", "America/New_York") // a later tz doesn't move the pin
	w := h.internal(clientHub, "GET", "/v1/hostcare", nil)
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(w.Body.Bytes(), &raw); err != nil {
		t.Fatal(err)
	}
	keys := []string{}
	for k := range raw {
		keys = append(keys, k)
	}
	if len(raw) != 4 || raw["v"] == nil || raw["settings"] == nil || raw["nodes"] == nil || string(raw["windows"]) != "[]" {
		t.Fatalf("top-level keys %v: %s", keys, w.Body)
	}
	var nodes []map[string]json.RawMessage
	json.Unmarshal(raw["nodes"], &nodes)
	for _, n := range nodes {
		if len(n) != 6 || n["tz"] != nil || n["window_log"] != nil {
			t.Fatalf("node keys %v", n)
		}
		for _, k := range []string{"node", "enabled", "reported_at", "status", "zone", "last_off"} {
			if n[k] == nil {
				t.Fatalf("node without %s: %v", k, n)
			}
		}
	}
	a := hcGet(t, h)
	if z := hcNodeOf(t, a, "n1").Zone; z == nil || *z != "Europe/Rome" {
		t.Fatalf("n1 zone %v", z)
	}
	if !strings.Contains(string(hcNodeOf(t, a, "n1").Status), `"tz":"America/New_York"`) {
		t.Fatal("the status isn't the last report, raw")
	}
	if z := hcNodeOf(t, a, "n2").Zone; z != nil {
		t.Fatalf("n2 zone %v", *z)
	}
}

// ── POST /v1/hostcare/requests ──

func TestHostCareRequestOffNode409(t *testing.T) {
	h := newHarness(t)
	req := func(node string) *httptest.ResponseRecorder {
		return h.internal(clientHub, "POST", "/v1/hostcare/requests", map[string]any{"node": node,
			"request": map[string]any{"v": 1, "id": "1a2b3c4d5e6f7a8b", "kind": "reboot_now", "at": rfc3339(vecNow), "actor": "alice"}})
	}
	w := req("n1") // no stored report
	wantErr(t, w, 409, "hostcare_off")
	report(t, h, "n1", "UTC")
	h.putState(t, func(st *nodeadmState) {
		st.hostCare().Offs["n1"] = offOrder{ID: "5a5a5a5a5a5a5a5a", Actor: "alice", At: vecNow}
	})
	wantErr(t, req("n1"), 409, "hostcare_off") // a stored report, an unread order
	h.s.hcMu.Lock()
	n := len(h.s.hcRequests)
	h.s.hcMu.Unlock()
	if n != 0 {
		t.Fatal("a refused request stored")
	}
	wantErr(t, req("n9"), 404, "unknown_node")
	report(t, h, "n2", "UTC")
	if w := req("n2"); w.Code != 204 {
		t.Fatalf("an on node: %d %s", w.Code, w.Body)
	}
	h.s.hcMu.Lock()
	r := h.s.hcRequests["n2"]
	h.s.hcMu.Unlock()
	if r.ID != "1a2b3c4d5e6f7a8b" || r.Kind != "reboot_now" {
		t.Fatalf("stored %+v", r)
	}
	// future: more than 5 min ahead of nodeadm's clock.
	w = h.internal(clientHub, "POST", "/v1/hostcare/requests", map[string]any{"node": "n2",
		"request": map[string]any{"v": 1, "id": "1a2b3c4d5e6f7a8c", "kind": "reboot_now", "at": rfc3339(vecNow.Add(6 * time.Minute)), "actor": "alice"}})
	wantErr(t, w, 400, "future")
}

// ── PUT /v1/hostcare/running-ops ──

func hcOpsDoc(at string) map[string]any {
	return map[string]any{"v": 1, "written_at": at,
		"ops": []map[string]any{{"op_id": "a1b2c3d4e5f60718", "op": "backup", "key": "grafana-team-a", "started_at": rfc3339(vecNow.Add(-time.Minute))}}}
}

func TestHostCareRunningOpsClockChecks400(t *testing.T) {
	h := newHarness(t)
	put := func(body any) *httptest.ResponseRecorder {
		return h.internal(clientHub, "PUT", "/v1/hostcare/running-ops", body)
	}
	wantErr(t, put(hcOpsDoc(rfc3339(vecNow.Add(-10*time.Minute-time.Second)))), 400, "stale")
	wantErr(t, put(hcOpsDoc(rfc3339(vecNow.Add(5*time.Minute+time.Second)))), 400, "future")
	wantErr(t, put(hcOpsDoc("2026-11-18T10:00:00.5Z")), 400, "bad_time")
	wantErr(t, put(hcOpsDoc("2026-11-18 10:00:00Z")), 400, "bad_time")
	h.s.hcMu.Lock()
	stored := h.s.hcOps
	h.s.hcMu.Unlock()
	if stored != nil {
		t.Fatal("a refused document stored")
	}
	for _, at := range []time.Time{vecNow.Add(-10 * time.Minute), vecNow.Add(5 * time.Minute), vecNow} {
		if w := put(hcOpsDoc(rfc3339(at))); w.Code != 204 {
			t.Fatalf("written_at %s: %d %s", rfc3339(at), w.Code, w.Body)
		}
	}
	h.s.hcMu.Lock()
	defer h.s.hcMu.Unlock()
	if h.s.hcOps == nil || len(h.s.hcOps.Ops) != 1 || !h.s.hcOpsAt.Equal(vecNow) {
		t.Fatalf("stored %+v at %v", h.s.hcOps, h.s.hcOpsAt)
	}
}

func TestRunningOpsMemoryOnly(t *testing.T) {
	h := newHarness(t)
	if w := h.internal(clientHub, "PUT", "/v1/hostcare/running-ops", hcOpsDoc(rfc3339(vecNow))); w.Code != 204 {
		t.Fatalf("PUT: %d %s", w.Code, w.Body)
	}
	st, _, _ := h.store.Load(context.Background())
	b, _ := json.Marshal(st)
	if strings.Contains(string(b), "a1b2c3d4e5f60718") || strings.Contains(string(b), "grafana-team-a") {
		t.Fatalf("running ops persisted: %s", b)
	}
	// A restarted nodeadm (the same state) has no copy.
	s2 := newServer(h.s.cfg)
	s2.store = h.store
	if s2.hcOps != nil || len(s2.hcStatus) != 0 || len(s2.hcRequests) != 0 {
		t.Fatal("a new process holds host-care memory")
	}
}

// ── the wrapper: hub.control only, the leader for every route ──

var hcRoutes = []struct{ method, path, body string }{
	{"GET", "/v1/hostcare", ""},
	{"PUT", "/v1/hostcare", `{"settings":{"v":1,"seq":1,"mode":"C","window":{"days":["sun"],"start":"03:00","minutes":120},"grace_days":14,"updates":"security","written_at":"2026-11-18T09:59:00Z","actor":"alice"}}`},
	{"POST", "/v1/hostcare/off", `{"node":"n1","actor":"alice"}`},
	{"POST", "/v1/hostcare/requests", `{"node":"n1","request":{"v":1,"id":"1a2b3c4d5e6f7a8b","kind":"reboot_now","at":"2026-11-18T10:00:00Z","actor":"alice"}}`},
	{"PUT", "/v1/hostcare/running-ops", `{"v":1,"written_at":"2026-11-18T10:00:00Z","ops":[]}`},
}

func TestHostCareNotLeader503(t *testing.T) {
	h := newHarness(t)
	report(t, h, "n1", "UTC")
	h.leader.on.Store(false)
	for _, r := range hcRoutes {
		w := h.do(h.s.InternalHandler(), clientHub, r.method, r.path, []byte(r.body), nil)
		wantErr(t, w, 503, "not_leader")
	}
	h.leader.on.Store(true)
	st := h.state(t)
	if hc := st.HostCare; hc != nil && (hc.Settings != nil || len(hc.Offs) != 0) {
		t.Fatal("a follower changed the state")
	}
	h.s.hcMu.Lock()
	defer h.s.hcMu.Unlock()
	if h.s.hcOps != nil || len(h.s.hcRequests) != 0 || len(h.s.hcStatus) != 1 {
		t.Fatal("a follower changed host-care memory")
	}
}

func TestHostCareFrontdoorRefused403(t *testing.T) {
	h := newHarness(t)
	for _, client := range []string{clientFrontdoor, "other-ca", "none"} {
		for _, r := range hcRoutes {
			w := h.do(h.s.InternalHandler(), client, r.method, r.path, []byte(r.body), nil)
			if w.Code != 403 || !strings.Contains(w.Body.String(), textForbidden) {
				t.Fatalf("%s %s %s: %d %s", client, r.method, r.path, w.Code, w.Body)
			}
		}
	}
	if st := h.state(t); st.HostCare != nil && (st.HostCare.Settings != nil || len(st.HostCare.Offs) != 0) {
		t.Fatal("a refused client changed the state")
	}
}

// ── concurrency: the memory and the state under parallel requests ──

func TestHostCareConcurrentRequests(t *testing.T) {
	h := newHarness(t)
	docs := map[string][]byte{}
	for _, n := range []string{"n1", "n2", "n3"} {
		docs[n] = hcStatusDoc(t, n, "UTC")
	}
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			node := []string{"n1", "n2", "n3"}[i%3]
			h.s.recordHostStatus(context.Background(), node, docs[node])
			h.internal(clientHub, "PUT", "/v1/hostcare/running-ops", hcOpsDoc(rfc3339(vecNow)))
			h.internal(clientHub, "GET", "/v1/hostcare", nil)
			h.s.metrics.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/metrics", nil))
			if i%7 == 0 {
				hcOff(h, node, "alice")
			}
		}()
	}
	wg.Wait()
}

// ── the metrics (§21.10) ──

func hcGolden(t *testing.T, file string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/hostcare/metrics/v1/" + file)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func hcStatusCase(t *testing.T, name string) []byte {
	t.Helper()
	for _, c := range hcDocCases(t, "status") {
		if c.Name == name {
			return hcDocBytes(t, c.Doc)
		}
	}
	t.Fatalf("no status case %s", name)
	return nil
}

// checkHostMetrics: without the label the bytes are the golden; with
// server="primary" every sample carries it in label-name order, and
// removing it gives the golden back.
func checkHostMetrics(t *testing.T, raw []byte, golden string) {
	t.Helper()
	if got := string(renderHostMetrics(raw, "")); got != golden {
		t.Fatalf("without the label\n got:\n%s\nwant:\n%s", got, golden)
	}
	with := string(renderHostMetrics(raw, "primary"))
	var stripped strings.Builder
	for _, line := range strings.Split(strings.TrimSuffix(with, "\n"), "\n") {
		if !strings.HasPrefix(line, "#") {
			if !strings.Contains(line, `server="primary"`) {
				t.Fatalf("no server label: %s", line)
			}
			nameLabels, _, _ := strings.Cut(line, " ")
			if _, labels, ok := strings.Cut(nameLabels, "{"); ok {
				var names []string
				for _, kv := range strings.Split(strings.TrimSuffix(labels, "}"), ",") {
					k, _, _ := strings.Cut(kv, "=")
					names = append(names, k)
				}
				for i := 1; i < len(names); i++ {
					if names[i-1] >= names[i] {
						t.Fatalf("labels not sorted: %s", line)
					}
				}
			}
			line = strings.NewReplacer(`{server="primary"}`, "", `,server="primary"`, "", `server="primary",`, "").Replace(line)
		}
		stripped.WriteString(line + "\n")
	}
	if stripped.String() != golden {
		t.Fatalf("with the label, stripped\n got:\n%s\nwant:\n%s", stripped.String(), golden)
	}
}

func TestHostMetricsGolden(t *testing.T) {
	checkHostMetrics(t, hcStatusCase(t, "full: primary, every nullable field set but maintenance"), hcGolden(t, "metrics_golden.prom"))
}

func TestHostMetricsGoldenNone(t *testing.T) {
	checkHostMetrics(t, hcStatusCase(t, "settings source none (never any valid settings)"), hcGolden(t, "metrics_golden_none.prom"))
}

// TestHostMetricsUnknownValues: §21.18's informational values this reader
// doesn't know keep their raw label, and an unknown severity counts as a
// warning (2), never as ok.
func TestHostMetricsUnknownValues(t *testing.T) {
	var doc map[string]any
	if err := json.Unmarshal(hcStatusCase(t, "full: primary, every nullable field set but maintenance"), &doc); err != nil {
		t.Fatal(err)
	}
	checks := doc["checks"].([]any)
	checks[1].(map[string]any)["severity"] = "info"
	doc["checks"] = append(checks, map[string]any{"id": "raid", "severity": "ok", "text": "ok", "value": nil})
	g := doc["kernel"].(map[string]any)["groups"].([]any)[0].(map[string]any)
	g["category"], g["severity"] = "gpu_error", "fatal"
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	out := string(renderHostMetrics(raw, ""))
	for _, want := range []string{
		`portcullis_host_check_severity{check="disk_root"} 2` + "\n",
		`portcullis_host_check_severity{check="raid"} 0` + "\n",
		`category="gpu_error",severity="fatal"}`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("no %q in\n%s", want, out)
		}
	}
	g["severity"] = "Fatal"
	if raw, err = json.Marshal(doc); err != nil {
		t.Fatal(err)
	}
	if out := renderHostMetrics(raw, ""); len(out) != 0 {
		t.Fatalf("a severity outside the token shape rendered\n%s", out)
	}
}

// TestHostMetricsFailClosed: a stored status the renderer can't read
// exports nothing for that node (never a half set), and every node's
// families come once, each node's samples in the label order.
func TestHostMetricsFailClosed(t *testing.T) {
	raw := hcStatusCase(t, "full: primary, every nullable field set but maintenance")
	for _, bad := range []string{`"written_at":"2026-04-20T09:00:12Z"`, `"severity":"ok"`, `"carrier":"primary"`} {
		// "X…" is no §21.18 token either: an unknown severity in that
		// shape would render as a warning.
		broken := strings.Replace(string(raw), bad, strings.Replace(bad, `":"`, `":"X`, 1), 1)
		if broken == string(raw) {
			t.Fatalf("%s isn't in the case", bad)
		}
		if out := renderHostMetrics([]byte(broken), "n1"); len(out) != 0 {
			t.Fatalf("%s broken: rendered\n%s", bad, out)
		}
	}
	h := newHarness(t)
	report(t, h, "n2", "UTC")
	report(t, h, "n1", "UTC")
	text := string(h.s.hostMetricsText())
	if strings.Count(text, "# TYPE portcullis_host_info gauge\n") != 1 {
		t.Fatalf("a family twice:\n%s", text)
	}
	i1 := strings.Index(text, `portcullis_host_run_ok{server="n1"} 1`)
	i2 := strings.Index(text, `portcullis_host_run_ok{server="n2"} 1`)
	if i1 < 0 || i2 < i1 {
		t.Fatalf("samples:\n%s", text)
	}
	// Prometheus asking for OpenMetrics, gzipped: still the plain text,
	// the host families after the registry's, no "# EOF" before them.
	req := httptest.NewRequest("GET", "/metrics", nil)
	req.Header.Set("Accept", "application/openmetrics-text;version=1.0.0,text/plain;version=0.0.4;q=0.5")
	req.Header.Set("Accept-Encoding", "gzip")
	rec := httptest.NewRecorder()
	h.s.metrics.Handler().ServeHTTP(rec, req)
	body := rec.Body.String()
	if rec.Header().Get("Content-Encoding") != "" || strings.Contains(body, "# EOF") ||
		!strings.Contains(body, "portcullis_nodeadm_start_time_seconds") || !strings.HasSuffix(body, text) {
		t.Fatalf("scrape (%s):\n%s", rec.Header().Get("Content-Type"), body)
	}
}
