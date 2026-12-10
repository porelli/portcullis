package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// The database-upgrade hold (POST /v1/holds/db-upgrade, dbhold.go): taken
// only with no revocation, removal or maintenance window; while it holds
// every node operation but a revoke is refused (kind db_upgrade); off or
// its end lets them run again.

func dbHoldCall(h *harness, on bool) (int, map[string]string) {
	w := h.internal(clientHub, "POST", "/v1/holds/db-upgrade", map[string]any{"on": on})
	out := map[string]string{}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func kindOf(body string) string {
	var e struct {
		Kind string `json:"kind"`
	}
	_ = json.Unmarshal([]byte(body), &e)
	return e.Kind
}

func TestDBHoldRefusesNodeOperations(t *testing.T) {
	h := fourNodes(t)
	code, ans := dbHoldCall(h, true)
	if code != 200 || ans["until"] != rfc3339(vecNow.Add(dbHoldMax)) || ans["since"] != rfc3339(vecNow) {
		t.Fatalf("on: %d %v (want until %s)", code, ans, rfc3339(vecNow.Add(dbHoldMax)))
	}
	if h.state(t).DBHold == nil {
		t.Fatal("the hold isn't recorded")
	}
	refused := map[string]func() (int, string){
		"maintenance on": func() (int, string) { return maintOn(h, "n4", false) },
		"drain": func() (int, string) {
			w := h.internal(clientHub, "POST", "/v1/nodes/n4/drain", map[string]any{})
			return w.Code, w.Body.String()
		},
		"cordon": func() (int, string) {
			w := h.internal(clientHub, "POST", "/v1/nodes/n4/cordon", map[string]any{})
			return w.Code, w.Body.String()
		},
		"labels": func() (int, string) {
			w := h.internal(clientHub, "PUT", "/v1/nodes/n4/labels", map[string]any{"class": "cloud", "site": "edge", "ingress": false, "storage": false})
			return w.Code, w.Body.String()
		},
		"cooperative removal": func() (int, string) {
			w := h.internal(clientHub, "DELETE", "/v1/nodes/n4?mode=cooperative", nil)
			return w.Code, w.Body.String()
		},
	}
	for name, call := range refused {
		code, body := call()
		if code != 409 || kindOf(body) != "db_upgrade" {
			t.Errorf("%s while held: %d %s (want 409 db_upgrade)", name, code, body)
		}
	}
	if unschedulable(t, h, "n4") {
		t.Fatal("a refused cordon cordoned the node")
	}
	// Revocation first: a revoke is never refused by the hold.
	w := h.internal(clientHub, "DELETE", "/v1/nodes/n4?mode=revoke", nil)
	if kindOf(w.Body.String()) == "db_upgrade" {
		t.Fatalf("a revoke was refused by the hold: %d %s", w.Code, w.Body.String())
	}
}

func TestDBHoldOffAndExpiry(t *testing.T) {
	h := fourNodes(t)
	if code, ans := dbHoldCall(h, true); code != 200 {
		t.Fatalf("on: %d %v", code, ans)
	}
	// Renewed: the same since, a later until.
	h.setNow(vecNow.Add(10 * time.Minute))
	code, ans := dbHoldCall(h, true)
	if code != 200 || ans["since"] != rfc3339(vecNow) || ans["until"] != rfc3339(vecNow.Add(10*time.Minute+dbHoldMax)) {
		t.Fatalf("renew: %d %v", code, ans)
	}
	if code, ans := dbHoldCall(h, false); code != 200 || ans["since"] != "" {
		t.Fatalf("off: %d %v", code, ans)
	}
	if h.state(t).DBHold != nil {
		t.Fatal("off left the hold recorded")
	}
	if code, body := maintOn(h, "n4", false); code != 200 {
		t.Fatalf("maintenance after off: %d %s", code, body)
	}
	if code, body := maintOff(h, "n4"); code != 200 {
		t.Fatalf("maintenance off: %d %s", code, body)
	}
	// Its end on its own: an old hold counts for nothing.
	if code, _ := dbHoldCall(h, true); code != 200 {
		t.Fatal("on again")
	}
	h.setNow(vecNow.Add(10*time.Minute + dbHoldMax + time.Second))
	if code, body := maintOn(h, "n4", false); code != 200 {
		t.Fatalf("maintenance past the hold's end: %d %s", code, body)
	}
}

func TestDBHoldPreconditions(t *testing.T) {
	cases := []struct {
		name, kind string
		set        func(st *nodeadmState)
	}{
		{"a revoke under way", "revocation_pending", func(st *nodeadmState) { st.Ops["n4"] = &revokeOp{Node: "n4", Step: "marked", Started: vecNow} }},
		{"a certificate still to revoke", "revocation_pending", func(st *nodeadmState) {
			st.PendingRevokes = map[string]*pendingRevoke{"0a:0b": {NodeID: "n9", QueuedAt: vecNow}}
		}},
		{"a node being removed", "being_removed", func(st *nodeadmState) { st.Nodes["n4"].Removed = true }},
		{"a maintenance window", "maintenance_on", func(st *nodeadmState) {
			st.Maintenance["n3"] = true
			st.Windows["n3"] = &maintWindow{Since: vecNow, Until: vecNow.Add(time.Hour)}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := fourNodes(t)
			h.putState(t, c.set)
			w := h.internal(clientHub, "POST", "/v1/holds/db-upgrade", map[string]any{"on": true})
			if w.Code != 409 || kindOf(w.Body.String()) != c.kind {
				t.Fatalf("%d %s (want 409 %s)", w.Code, w.Body.String(), c.kind)
			}
			if h.state(t).DBHold != nil {
				t.Fatal("a refused hold was recorded")
			}
		})
	}
	// An ended window doesn't count.
	h := fourNodes(t)
	h.putState(t, func(st *nodeadmState) {
		st.Maintenance["n3"] = true
		st.Windows["n3"] = &maintWindow{Since: vecNow.Add(-3 * time.Hour), Until: vecNow.Add(-time.Hour)}
	})
	if code, ans := dbHoldCall(h, true); code != 200 {
		t.Fatalf("an ended window refused the hold: %d %v", code, ans)
	}
}

func TestDBHoldStrictBody(t *testing.T) {
	h := fourNodes(t)
	w := h.internal(clientHub, "POST", "/v1/holds/db-upgrade", map[string]any{"on": true, "force": true})
	if w.Code != 400 || !strings.Contains(w.Body.String(), "error") || h.state(t).DBHold != nil {
		t.Fatalf("an unknown field: %d %s", w.Code, w.Body.String())
	}
}
