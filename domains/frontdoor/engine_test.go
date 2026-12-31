package frontdoor

import (
	"bytes"
	"encoding/json"
	"os"
	"slices"
	"sort"
	"testing"
	"time"
)

// vector is one case of frontdoor_vectors.json (the shape
// domains/frontdoor_vectors_test.go checks strictly).
type vector struct {
	Name           string   `json:"name"`
	CrossSite      bool     `json:"cross_site"`
	Provider       string   `json:"provider"`
	ProviderName   string   `json:"provider_name"`
	ProviderMinTTL int      `json:"provider_min_ttl"`
	Lease          bool     `json:"lease"`
	Names          []string `json:"names"`
	Nodes          map[string]struct {
		Site    string   `json:"site"`
		Ingress bool     `json:"ingress"`
		Public  []string `json:"public"`
	} `json:"nodes"`
	Initial map[string][]string `json:"initial"`
	Rounds  []struct {
		T      time.Time       `json:"t"`
		Ready  map[string]bool `json:"ready"`
		Probes []ProbeRound    `json:"probes"`
	} `json:"rounds"`
	Want struct {
		Addresses map[string][]string `json:"addresses"`
		Changes   []struct {
			T     time.Time `json:"t"`
			Name  string    `json:"name"`
			Op    string    `json:"op"`
			Value string    `json:"value"`
		} `json:"changes"`
		InternalOnly bool `json:"internal_only"`
	} `json:"want"`
	WantWorstCaseText     map[string]string `json:"want_worst_case_text"`
	WantSiteWorstCaseText map[string]string `json:"want_site_worst_case_text"`
}

func loadVectors(t *testing.T) []vector {
	t.Helper()
	b, err := os.ReadFile("../testdata/frontdoor_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var vs []vector
	if err := dec.Decode(&vs); err != nil {
		t.Fatal(err)
	}
	return vs
}

func (v vector) nodes() map[string]Node {
	out := map[string]Node{}
	for id, n := range v.Nodes {
		out[id] = Node{Site: n.Site, Ingress: n.Ingress, Public: n.Public}
	}
	return out
}

// replay runs the engine over v's rounds, applying every change to the
// published sets as a provider would; it returns the changes and the
// last round's view.
func replay(v vector) ([]Change, map[string][]string, View) { return replayRules(v, rules{}) }

func replayRules(v vector, r rules) ([]Change, map[string][]string, View) {
	e := newEngine(v.Names, r)
	pub := map[string][]string{}
	for n, as := range v.Initial {
		pub[n] = append([]string(nil), as...)
	}
	var all []Change
	for _, r := range v.Rounds {
		cs := e.Step(r.T, Inputs{Lease: v.Lease, Nodes: v.nodes(), Ready: r.Ready, Probes: r.Probes, Published: clone(pub)})
		for _, c := range cs {
			pub[c.Name] = applyChange(pub[c.Name], c)
			e.Applied(c.Name, c.T)
		}
		all = append(all, cs...)
	}
	return all, pub, e.View()
}

func clone(m map[string][]string) map[string][]string {
	out := map[string][]string{}
	for k, v := range m {
		out[k] = append([]string(nil), v...)
	}
	return out
}

func applyChange(set []string, c Change) []string {
	switch c.Op {
	case "add":
		return append(set, c.Value)
	default:
		var out []string
		for _, a := range set {
			if a != c.Value {
				out = append(out, a)
			}
		}
		return out
	}
}

// TestFrontdoorVectors: Engine.Step over every case of
// frontdoor_vectors.json (single-site and cross-site) gives exactly
// want.changes and ends at want.addresses; internal_only and the
// worst-case texts follow.
func TestFrontdoorVectors(t *testing.T) {
	vs := loadVectors(t)
	if len(vs) < 25 {
		t.Fatalf("%d vectors", len(vs))
	}
	for _, v := range vs {
		t.Run(v.Name, func(t *testing.T) {
			got, pub, view := replay(v)
			if len(got) != len(v.Want.Changes) {
				t.Fatalf("changes %v, want %+v", got, v.Want.Changes)
			}
			for i, w := range v.Want.Changes {
				g := got[i]
				if !g.T.Equal(w.T) || g.Name != w.Name || g.Op != w.Op || g.Value != w.Value || g.Type != AddrType(w.Value) {
					t.Errorf("change %d: %+v, want %+v", i, g, w)
				}
			}
			for name, want := range v.Want.Addresses {
				g := append([]string(nil), pub[name]...)
				w := append([]string(nil), want...)
				sort.Strings(g)
				sort.Strings(w)
				if len(g) != len(w) {
					t.Errorf("%s: %v, want %v", name, g, w)
					continue
				}
				for i := range g {
					if g[i] != w[i] {
						t.Errorf("%s: %v, want %v", name, g, w)
					}
				}
			}
			internal := true
			for _, j := range view.Judgements {
				internal = internal && j.InternalOnly
			}
			if v.Want.InternalOnly && !internal {
				t.Errorf("internal_only: a node was judged by probes in a single-site cluster")
			}
			ttl := TTL(time.Duration(v.ProviderMinTTL) * time.Second)
			ws := WorstCaseSeconds(ttl)
			for _, name := range v.Names {
				if g := WorstCaseText(ws, v.ProviderName); g != v.WantWorstCaseText[name] {
					t.Errorf("worst case %q, want %q", g, v.WantWorstCaseText[name])
				}
			}
			for site, want := range v.WantSiteWorstCaseText {
				if g := SiteWorstCaseText(site, ws, v.ProviderName); g != want {
					t.Errorf("site worst case %q, want %q", g, want)
				}
			}
		})
	}
}

// TestFrontdoorVectorsPinTheRules: each rule, switched off, fails at
// least one vector (the cases discriminate; N1: the blind case must
// fail an engine without the blind rule, even one that removes the
// lowest id first).
func TestFrontdoorVectorsPinTheRules(t *testing.T) {
	vs := loadVectors(t)
	for name, r := range map[string]rules{
		"no blind rule":              {noBlind: true},
		"no two-site span":           {noSpan: true},
		"tie re-adds":                {tieReadds: true},
		"probe rounds counted again": {noFresh: true},
		"gaps restarting the count":  {gapResets: true},
		"gaps counted as passing":    {gapCountsAsPassing: true},
		"orphans kept":               {keepOrphans: true},
		"one owner per address":      {oneOwner: true},
		"fail static on verdicts":    {verdictFailStatic: true},
	} {
		t.Run(name, func(t *testing.T) {
			failed := 0
			for _, v := range vs {
				got, _, _ := replayRules(v, r)
				if len(got) != len(v.Want.Changes) {
					failed++
					continue
				}
				for i, w := range v.Want.Changes {
					if got[i].Value != w.Value || !got[i].T.Equal(w.T) {
						failed++
						break
					}
				}
			}
			if failed == 0 {
				t.Errorf("no vector fails with %s", name)
			}
		})
	}
}

// TestFrontDoorNeverRemovesLast: every ingress node failing changes
// nothing (fail static), and a lone unhealthy address stays while no
// other node is healthy long enough to be added.
func TestFrontDoorNeverRemovesLast(t *testing.T) {
	nodes := map[string]Node{
		"n1": {Site: "main", Ingress: true, Public: []string{"198.51.100.1"}},
		"n2": {Site: "main", Ingress: true, Public: []string{"198.51.100.2"}},
	}
	e := NewEngine([]string{"example.org"})
	t0 := time.Date(2026, 11, 18, 10, 0, 0, 0, time.UTC)
	pub := map[string][]string{"example.org": {"198.51.100.1", "198.51.100.2"}}
	for i := range 30 {
		cs := e.Step(t0.Add(time.Duration(i)*10*time.Second), Inputs{Lease: true, Nodes: nodes,
			Ready: map[string]bool{"n1": false, "n2": false}, Published: pub})
		if len(cs) != 0 {
			t.Fatalf("round %d: %v with every node failing", i, cs)
		}
		if !e.View().FailStatic {
			t.Fatalf("round %d: not fail static", i)
		}
	}
	// One address published, its node dead, the other just healthy:
	// the address stays (no change can empty the set).
	e = NewEngine([]string{"example.org"})
	pub = map[string][]string{"example.org": {"198.51.100.1"}}
	for i := range 11 {
		cs := e.Step(t0.Add(time.Duration(i)*10*time.Second), Inputs{Lease: true, Nodes: nodes,
			Ready: map[string]bool{"n1": false, "n2": true}, Published: pub})
		if len(cs) != 0 {
			t.Fatalf("round %d: %v", i, cs)
		}
	}
	if p := e.View().Pending["example.org"]; p == nil || p.Op != "remove" || p.Value != "198.51.100.1" {
		t.Errorf("pending %+v, want the removal of 198.51.100.1 waiting", p)
	}
}

func TestJudgeTies(t *testing.T) {
	n := Node{Site: "main", Ingress: true, Public: []string{"198.51.100.1"}}
	round := func(prober, site string, ok bool) ProbeRound {
		return ProbeRound{Prober: prober, Site: site, ReachedAny: true, EgressOK: true, Results: map[string]ProbeResult{"n1": {OK: ok}}}
	}
	for _, c := range []struct {
		name   string
		probes []ProbeRound
		want   Verdict
	}{
		{"none", nil, Healthy},
		{"same site never counts", []ProbeRound{round("n2", "main", false)}, Healthy},
		{"2 of 2 fail", []ProbeRound{round("e1", "edge", false), round("e2", "edge", false)}, Unhealthy},
		{"tie", []ProbeRound{round("e1", "edge", false), round("e2", "edge", true)}, Undecided},
		{"2 of 3 pass", []ProbeRound{round("e1", "edge", false), round("e2", "edge", true), round("e3", "edge", true)}, Healthy},
		{"one site fails, the other passes: span", []ProbeRound{round("e1", "edge", false), round("e2", "edge", false), round("t1", "tb", true)}, Undecided},
	} {
		if g := Judge("n1", n, true, c.probes).Verdict; g != c.want {
			t.Errorf("%s: %v, want %v", c.name, g, c.want)
		}
	}
	if g := Judge("n1", n, false, nil).Verdict; g != Unhealthy {
		t.Errorf("not ready: %v", g)
	}
}

// TestNoObservationKeepsCounts (rereview N1): a round in which every
// prober that would judge a Ready target sent only a round already
// counted (or a stale one) is no observation: it neither resets the
// unhealthy streak nor counts as a healthy round (no addition is due on
// it). Switched off (a dropped round read as "no prober: healthy"), both
// halves fail.
func TestNoObservationKeepsCounts(t *testing.T) {
	nodes := map[string]Node{
		"n1": {Site: "main", Ingress: true, Public: []string{"198.51.100.1"}},
		"n2": {Site: "main", Ingress: true, Public: []string{"198.51.100.2"}},
		"e1": {Site: "edge", Ingress: true, Public: []string{"203.0.113.1"}},
		"e2": {Site: "edge", Ingress: true, Public: []string{"203.0.113.2"}},
	}
	ready := map[string]bool{"n1": true, "n2": true, "e1": true, "e2": true}
	round := func(prober, site string, at time.Time, n2ok bool) ProbeRound {
		res := map[string]ProbeResult{}
		for id := range nodes {
			res[id] = ProbeResult{OK: true, Class: "ok"}
		}
		if !n2ok {
			res["n2"] = ProbeResult{OK: false, Class: "timeout"}
		}
		return ProbeRound{T: at, Prober: prober, Site: site, ReachedAny: true, EgressOK: true, Results: res}
	}
	// probersAt: every node's round; the edge probers' taken at edgeT.
	probersAt := func(now, edgeT time.Time, n2ok bool) []ProbeRound {
		return []ProbeRound{round("n1", "main", now, true), round("n2", "main", now, true),
			round("e1", "edge", edgeT, n2ok), round("e2", "edge", edgeT, n2ok)}
	}
	at := func(s int) time.Time { return t0.Add(time.Duration(s) * time.Second) }
	for _, off := range []bool{false, true} {
		// Removal: fail, fail, the 10 s rounds again (dropped), fail → the
		// third counted failure removes n2 at 30 s.
		e := newEngine([]string{"example.org"}, rules{noObservationHealthy: off})
		pub := map[string][]string{"example.org": {"198.51.100.1", "198.51.100.2", "203.0.113.1", "203.0.113.2"}}
		var got []Change
		for _, r := range []struct {
			now, edge int
		}{{0, 0}, {10, 10}, {20, 10}, {30, 30}} {
			got = append(got, e.Step(at(r.now), Inputs{Lease: true, Nodes: nodes, Ready: ready, Probes: probersAt(at(r.now), at(r.edge), false), Published: pub})...)
			if r.now == 20 && !off && !e.View().Judgements["n2"].NoObservation {
				t.Error("the dropped rounds were an observation")
			}
		}
		removed := len(got) == 1 && got[0].Value == "198.51.100.2" && got[0].T.Equal(at(30))
		if removed == off {
			t.Errorf("rule off=%v: changes %v (want n2 removed at 30 s with the rule)", off, got)
		}
		// Addition: n2 passing from 0 s; at 120 s the edge probers resend
		// their 110 s rounds (dropped): not due then; added at 130 s.
		e = newEngine([]string{"example.org"}, rules{noObservationHealthy: off})
		pub = map[string][]string{"example.org": {"198.51.100.1", "203.0.113.1", "203.0.113.2"}}
		got = nil
		for s := 0; s <= 130; s += 10 {
			edge := s
			if s == 120 {
				edge = 110
			}
			got = append(got, e.Step(at(s), Inputs{Lease: true, Nodes: nodes, Ready: ready, Probes: probersAt(at(s), at(edge), true), Published: pub})...)
		}
		added := len(got) == 1 && got[0].Op == "add" && got[0].T.Equal(at(130))
		if added == off {
			t.Errorf("rule off=%v: changes %v (want n2 added at 130 s with the rule)", off, got)
		}
	}
}

// TestSeededLastChangeInEveryStatus: a front door that starts and can't
// finish a round yet (no snapshot, or the provider unread) still writes a
// status, from the engine's view before any Step. That status carries the
// last change it was seeded with (Engine.Seed, from the earlier front
// door's status): without it, a front door that dies again before a good
// round leaves no last change, and the next leader could change a name
// sooner than 60 s after the last one (seen in e2e-ha-k3d: after a quorum
// loss, last_change null).
func TestSeededLastChangeInEveryStatus(t *testing.T) {
	at := time.Date(2026, 11, 25, 2, 32, 16, 0, time.UTC)
	e := NewEngine([]string{"example.org", "*.example.org"})
	e.Seed(map[string]time.Time{"example.org": at})
	if got := e.View().LastChange["example.org"]; !got.Equal(at) {
		t.Fatalf("the view before any Step: last change %v, want the seeded %v", got, at)
	}
	st := BuildStatus(false, []string{"example.org", "*.example.org"}, nil, time.Minute, Cluster{}, e.View())
	b, err := marshalStatus(st)
	if err != nil {
		t.Fatal(err)
	}
	last, err := ParseLastChanges(string(b))
	if err != nil || !last["example.org"].Equal(at) {
		t.Fatalf("the status a new front door writes first: %v (%v), want example.org at %v", last, err, at)
	}
	if _, ok := last["*.example.org"]; ok {
		t.Fatalf("a name never changed got a last change: %v", last)
	}
	// A later seed never moves it back.
	e.Seed(map[string]time.Time{"example.org": at.Add(-time.Hour)})
	if got := e.View().LastChange["example.org"]; !got.Equal(at) {
		t.Fatalf("an older seed moved the last change to %v", got)
	}
}

// gapCase runs an engine over rounds at the given seconds after t0 (the
// seconds left out are rounds missed: no snapshot or no provider read),
// n2's readiness per round from ready, and returns each change's second.
func gapCase(t *testing.T, pub []string, secs []int, ready func(sec int) bool) ([]int, *Engine) {
	t.Helper()
	nodes := map[string]Node{
		"n1": {Site: "main", Ingress: true, Public: []string{"198.51.100.1"}},
		"n2": {Site: "main", Ingress: true, Public: []string{"198.51.100.2"}},
		"n3": {Site: "main", Ingress: true, Public: []string{"198.51.100.3"}},
	}
	t0 := time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)
	e := NewEngine([]string{"example.org"})
	set := map[string][]string{"example.org": append([]string(nil), pub...)}
	var at []int
	for _, s := range secs {
		now := t0.Add(time.Duration(s) * time.Second)
		for _, c := range e.Step(now, Inputs{Lease: true, Nodes: nodes,
			Ready: map[string]bool{"n1": true, "n2": ready(s), "n3": true}, Published: clone(set)}) {
			set[c.Name] = applyChange(set[c.Name], c)
			e.Applied(c.Name, now)
			if c.Value != "198.51.100.2" {
				t.Fatalf("second %d: %+v, want only 198.51.100.2's changes", s, c)
			}
			at = append(at, s)
		}
	}
	return at, e
}

// every lists the seconds from..to (inclusive) 10 s apart, without skip.
func every(from, to int, skip ...int) []int {
	var out []int
	for s := from; s <= to; s += 10 {
		if !slices.Contains(skip, s) {
			out = append(out, s)
		}
	}
	return out
}

func always(int) bool { return true }

// TestGapPausesTheAdd (user ruling 2026-12-31, "pause, don't reset"): a
// round missed mid-way through the 2 min of passing delays the add by
// exactly the missed time; it doesn't start the 2 min again.
func TestGapPausesTheAdd(t *testing.T) {
	pub := []string{"198.51.100.1", "198.51.100.3"}
	if at, _ := gapCase(t, pub, every(0, 200), always); !slices.Equal(at, []int{120}) {
		t.Fatalf("no gap: added at %v, want [120]", at)
	}
	for _, c := range []struct {
		name string
		skip []int
		want int
	}{
		{"one round missed", []int{60}, 130},
		{"three rounds missed", []int{60, 70, 80}, 150},
		{"two gaps", []int{30, 90, 100}, 150},
	} {
		if at, _ := gapCase(t, pub, every(0, 300, c.skip...), always); !slices.Equal(at, []int{c.want}) {
			t.Errorf("%s: added at %v, want [%d] (120 s + the missed time, not restarted)", c.name, at, c.want)
		}
	}
	// The pending addition's since moves by the missed time: due at
	// since + 2 min.
	_, e := gapCase(t, pub, every(0, 100, 60), always)
	p := e.View().Pending["example.org"]
	if want := time.Date(2026, 12, 31, 10, 0, 10, 0, time.UTC); p == nil || p.Op != "add" || !p.Since.Equal(want) {
		t.Errorf("pending %+v, want the add since 10:00:10", p)
	}
}

// TestGapNeverCountsAsPassing: a run of missed rounds is no information,
// however long: after a 10 min gap the add still needs its 2 min of
// observed passing (the 10 s up to the first missed round count, as
// between any two rounds).
func TestGapNeverCountsAsPassing(t *testing.T) {
	pub := []string{"198.51.100.1", "198.51.100.3"}
	at, _ := gapCase(t, pub, append([]int{0}, every(600, 800)...), always)
	if !slices.Equal(at, []int{710}) {
		t.Errorf("added at %v, want [710] (10 s before the gap + 110 s after it)", at)
	}
	// Only missed rounds after the first passing one: nothing is due
	// before 2 min of rounds.
	at, _ = gapCase(t, pub, append([]int{0}, every(1000, 1100)...), always)
	if len(at) != 0 {
		t.Errorf("added at %v after a 1000 s gap and 100 s of rounds", at)
	}
}

// TestGapPausesTheRemoval: the removal path follows the same rule: only
// observed unhealthy rounds count towards the 3, and a gap neither
// restarts nor completes the streak.
func TestGapPausesTheRemoval(t *testing.T) {
	pub := []string{"198.51.100.1", "198.51.100.2", "198.51.100.3"}
	down := func(int) bool { return false }
	for _, c := range []struct {
		name string
		secs []int
		want []int
	}{
		{"no gap", every(0, 100), []int{20}},
		{"2 rounds, a 5 min gap, the third", append([]int{0, 10}, every(300, 400)...), []int{300}},
		{"1 round, a 5 min gap: two more needed", append([]int{0}, every(300, 400)...), []int{310}},
		{"gaps between each", []int{0, 100, 200, 300}, []int{200}},
	} {
		if at, _ := gapCase(t, pub, c.secs, down); !slices.Equal(at, c.want) {
			t.Errorf("%s: removed at %v, want %v", c.name, at, c.want)
		}
	}
}

// TestGapThenConflictingObservationResets: an observation after the gap
// that contradicts the count still resets it, as without a gap.
func TestGapThenConflictingObservationResets(t *testing.T) {
	// Add: passing 0..50, 60 and 70 missed, NotReady at 80, passing from
	// 90: the 2 min start again at 90.
	pub := []string{"198.51.100.1", "198.51.100.3"}
	at, _ := gapCase(t, pub, every(0, 300, 60, 70), func(s int) bool { return s != 80 })
	if !slices.Equal(at, []int{210}) {
		t.Errorf("add: at %v, want [210] (the NotReady round at 80 restarts the 2 min)", at)
	}
	// Removal: NotReady at 0 and 10, a gap, Ready at 300, NotReady from
	// 310: 3 new rounds (330).
	pub = []string{"198.51.100.1", "198.51.100.2", "198.51.100.3"}
	at, _ = gapCase(t, pub, append([]int{0, 10}, every(300, 400)...), func(s int) bool { return s == 300 })
	if !slices.Equal(at, []int{330}) {
		t.Errorf("removal: at %v, want [330] (the Ready round at 300 restarts the streak)", at)
	}
}

// TestGapPausesTheUnhealthySince: the streak's start moves by the missed
// time too, so the unhealthy-published gauge (PortcullisDNSFailoverStuck)
// counts observed time only, not nodeadm's outage.
func TestGapPausesTheUnhealthySince(t *testing.T) {
	pub := []string{"198.51.100.1", "198.51.100.2", "198.51.100.3"}
	_, e := gapCase(t, pub, []int{0, 600}, func(int) bool { return false })
	if got, want := e.View().UnhealthySince["n2"], time.Date(2026, 12, 31, 10, 9, 50, 0, time.UTC); !got.Equal(want) {
		t.Errorf("unhealthy since %v, want %v (10 s observed + the 590 s missed moved)", got, want)
	}
}

// TestGapBoundary: rounds at most 15 s apart are consecutive (no pause);
// past 15 s, everything over one round is paused.
func TestGapBoundary(t *testing.T) {
	nodes := map[string]Node{
		"n1": {Site: "main", Ingress: true, Public: []string{"198.51.100.1"}},
		"n2": {Site: "main", Ingress: true, Public: []string{"198.51.100.2"}},
	}
	t0 := time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		gap, wantPause time.Duration
	}{{15 * time.Second, 0}, {16 * time.Second, 6 * time.Second}} {
		e := NewEngine([]string{"example.org"})
		in := Inputs{Lease: true, Nodes: nodes, Ready: map[string]bool{"n1": true, "n2": true},
			Published: map[string][]string{"example.org": {"198.51.100.1"}}}
		e.Step(t0, in)
		e.Step(t0.Add(c.gap), in)
		p := e.View().Pending["example.org"]
		if p == nil || p.Op != "add" || !p.Since.Equal(t0.Add(c.wantPause)) {
			t.Errorf("gap %v: pending %+v, want the add since t0+%v", c.gap, p, c.wantPause)
		}
	}
}
