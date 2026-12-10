package main

// The database-upgrade hold (POST /v1/holds/db-upgrade, contract §20.2;
// Hub design 2026-12-08 "Database major upgrades" §4.2, plan 4 part B):
// core's `./portcullis db upgrade` on an HA cluster takes nodeadm's op
// lock for the whole CloudNativePG major upgrade, as a recorded hold (a
// CLI can't keep a request open for the upgrade's minutes, and a hold
// must outlive a nodeadm restart or a Lease move).
//
// On, under the op lock (opMu: no drain, maintenance or removal runs
// meanwhile), refused with nothing recorded while:
//   - a revocation is under way or a certificate still waits to be revoked
//     (revocation first: kind revocation_pending);
//   - a node is being removed (kind being_removed);
//   - a node is in a maintenance window (kind maintenance_on): its cordon
//     would leave CloudNativePG's re-cloned replicas nowhere to go.
// On again while held renews it (the caller's retry after a cut answer).
//
// While it holds, nodeadm refuses a maintenance window, a drain, a cordon,
// a label change and a cooperative removal (kind db_upgrade). A revoke is
// never refused (revocation first): the CLI watches the nodes and the
// Cluster and stops the upgrade when a main node goes NotReady. Off ends
// it; it ends on its own dbHoldMax after it was last taken, so a CLI that
// died can't keep the cluster's node operations refused for good.

import (
	"context"
	"net/http"
	"sort"
	"time"
)

// dbHoldMax: a hold ends on its own this long after it was (last) taken.
const dbHoldMax = 2 * time.Hour

type dbHold struct {
	Since time.Time `json:"since"`
	Until time.Time `json:"until"`
}

// DBHoldReq is the route's body.
type DBHoldReq struct {
	On bool `json:"on"`
}

// DBHoldAnswer is its answer: on (since, until) or off.
type DBHoldAnswer struct {
	On    bool   `json:"on"`
	Since string `json:"since,omitempty"`
	Until string `json:"until,omitempty"`
}

// dbHeld: the hold that still counts at now (nil: none, or ended).
func (st *nodeadmState) dbHeld(now time.Time) *dbHold {
	if st.DBHold == nil || !now.Before(st.DBHold.Until) {
		return nil
	}
	return st.DBHold
}

// POST /v1/holds/db-upgrade
func (s *Server) handleDBHold(w http.ResponseWriter, r *http.Request) error {
	b, err := readBody(r)
	if err != nil {
		return err
	}
	var req DBHoldReq
	if err := decodeStrict(b, &req); err != nil {
		return err
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	ctx, cancel := s.fenced(context.WithoutCancel(r.Context()))
	defer cancel()
	if !req.On {
		if err := s.mutate(ctx, func(st *nodeadmState) error { st.DBHold = nil; return nil }); err != nil {
			return err
		}
		s.log.Info("database upgrade hold off")
		writeJSON(w, http.StatusOK, DBHoldAnswer{On: false})
		return nil
	}
	st, err := s.load(ctx)
	if err != nil {
		return err
	}
	if err := dbHoldRefusal(st, s.now()); err != nil {
		return err
	}
	now := s.now()
	var h dbHold
	if err := s.mutate(ctx, func(st *nodeadmState) error {
		// Re-checked on the state the swap writes (another process may
		// have recorded something meanwhile).
		if err := dbHoldRefusal(st, now); err != nil {
			return err
		}
		since := now
		if cur := st.dbHeld(now); cur != nil {
			since = cur.Since
		}
		st.DBHold = &dbHold{Since: since, Until: now.Add(dbHoldMax)}
		h = *st.DBHold
		return nil
	}); err != nil {
		return err
	}
	s.log.Info("database upgrade hold on", "until", rfc3339(h.Until))
	writeJSON(w, http.StatusOK, DBHoldAnswer{On: true, Since: rfc3339(h.Since), Until: rfc3339(h.Until)})
	return nil
}

// dbHoldRefusal: why a hold can't start now (nil: it can).
func dbHoldRefusal(st *nodeadmState, now time.Time) error {
	if len(st.Ops) > 0 {
		return errKind(http.StatusConflict, "revocation_pending", "a revocation is under way (%s): revocation comes first — upgrade once it is done", sortedKeys(st.Ops))
	}
	if len(st.PendingRevokes) > 0 {
		return errKind(http.StatusConflict, "revocation_pending", "%d certificate revocation(s) still wait for the CA: revocation comes first — upgrade once they are done", len(st.PendingRevokes))
	}
	var removing, maint []string
	for id, rec := range st.Nodes {
		if rec != nil && rec.Removed {
			removing = append(removing, id)
		}
	}
	for id := range st.Maintenance {
		if st.maintained(id, now) {
			maint = append(maint, id)
		}
	}
	sort.Strings(removing)
	sort.Strings(maint)
	if len(removing) > 0 {
		return errKind(http.StatusConflict, "being_removed", "%v is being removed: upgrade once it is gone", removing)
	}
	if len(maint) > 0 {
		return errKind(http.StatusConflict, "maintenance_on", "%v is in maintenance: end it first (the upgrade re-clones Postgres' replicas onto every server)", maint)
	}
	return nil
}

// refuseDBHeld refuses a node operation (what) while a hold counts.
func (s *Server) refuseDBHeld(ctx context.Context, what string) error {
	st, err := s.load(ctx)
	if err != nil {
		return err
	}
	if h := st.dbHeld(s.now()); h != nil {
		return errKind(http.StatusConflict, "db_upgrade", "a database upgrade holds the cluster until %s: no %s meanwhile", rfc3339(h.Until), what)
	}
	return nil
}
