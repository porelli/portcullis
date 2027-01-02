package main

// Host care on Kubernetes (contract §20.2 "NEW (host care)", §21): the
// cluster's host-care settings, the off orders and last offs, the pinned
// time zones, each node's last host-care grant and the window log
// (persisted in nodeadm-state key hostcare), and in memory the nodes'
// reports, the Hub's running operations and the reboot requests nodeadm
// relays. Five hub.control routes read and write them; the node's own
// signed routes (Task 2) use the same state and helpers.
//
// nodeadm can't import the Hub, so it keeps its own copies of the §21
// readers (settings, request, running ops; the status only by its
// envelope, stored raw for the Hub to decode strictly). The shared vectors
// in testdata/hostcare/ (byte copies of hostcare/testdata/contract/) hold
// them equal to the hostcare crate's and the Hub's.
//
// Locking: s.hcMu guards the memory below and is held across every
// read-check-write that spans the memory and the persisted state (an off,
// a stored report, a relayed request), so an off can never interleave with
// a report that would turn the node back on. Order: hcMu, then stateMu
// (s.mutate); never the other way round. Nothing from a request body is
// logged.

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Size caps (contract §21.3–21.6). Trailing whitespace counts toward them.
const (
	hcMaxSettings   = 4 << 10
	hcMaxRequest    = 1 << 10
	hcMaxRunningOps = 64 << 10
	hcMaxStatus     = 64 << 10

	hcMaxSafe  = 1<<53 - 1 // §21.1's integer bound
	hcMaxOps   = 256       // §21.5
	hcMaxDepth = 32

	// Clock checks (§21.1): a request's at or a running-ops written_at
	// may be up to 5 min ahead, a running-ops written_at up to 10 min old
	// (both bounds inclusive).
	hcFutureSkew = 5 * time.Minute
	hcOpsStale   = 10 * time.Minute

	// hcOffKeep: an off order is returned (and unread blocks a report)
	// for 7 days after its at; it is pruned from then on.
	hcOffKeep = 7 * 24 * time.Hour
	// hcWindowLogKeep: the window log keeps the last 100 entries.
	hcWindowLogKeep = 100
	// hcCap: one host-care window per node per 24 h (last_window_at, P7).
	hcCap = 24 * time.Hour
)

// ── the §21 documents ──

// Settings is §21.3's settings document (the cluster's, from the Hub).
type Settings struct {
	V         int       `json:"v"`
	Seq       uint64    `json:"seq"`
	Mode      string    `json:"mode"`
	Window    Window    `json:"window"`
	GraceDays int       `json:"grace_days"`
	Updates   string    `json:"updates"`
	WrittenAt time.Time `json:"written_at"`
	Actor     string    `json:"actor"`
}

// Window is a settings window (§21.3, §21.11).
type Window struct {
	Days    []string `json:"days"`
	Start   string   `json:"start"`
	Minutes int      `json:"minutes"`
}

// Request is §21.4's reboot request.
type Request struct {
	V     int       `json:"v"`
	ID    string    `json:"id"`
	Kind  string    `json:"kind"`
	At    time.Time `json:"at"`
	Actor string    `json:"actor"`
}

// RunningOps is §21.5's running-operations document.
type RunningOps struct {
	V         int       `json:"v"`
	WrittenAt time.Time `json:"written_at"`
	Ops       []Op      `json:"ops"`
}

// Op is one running operation.
type Op struct {
	OpID      string    `json:"op_id"`
	Op        string    `json:"op"`
	Key       string    `json:"key"`
	StartedAt time.Time `json:"started_at"`
}

// ── the state ──

// hostCareState is nodeadm-state key hostcare. There is no cluster-wide
// "enabled" and no list of nodes turned off (U2): a node is on while it
// has a stored report and no unread off order (P1).
type hostCareState struct {
	Settings *Settings `json:"settings"`
	// Offs: each node's last off order, returned in its GET for 7 days.
	Offs map[string]offOrder `json:"offs"`
	// LastOff: each node's last off (the Hub's "turned off by …").
	LastOff map[string]offRecord `json:"last_off"`
	// LastWindowAt: the node's last host-care grant, read by the 24 h cap
	// (P7); kept apart from the log and kept across an off.
	LastWindowAt map[string]time.Time `json:"last_window_at"`
	// PinnedTZ: the tz of the node's first report stored after it turned
	// on (P6); an off clears it.
	PinnedTZ map[string]string `json:"pinned_tz"`
	// WindowLog: host care's windows, oldest first, the last 100; display
	// only.
	WindowLog []windowEntry `json:"window_log"`
}

type offOrder struct {
	ID    string    `json:"id"`
	Actor string    `json:"actor"`
	At    time.Time `json:"at"`
	// Delivered: an answer of the node's GET carried it (read).
	Delivered bool `json:"delivered"`
}

type offRecord struct {
	Actor string    `json:"actor"`
	At    time.Time `json:"at"`
}

type windowEntry struct {
	Node  string     `json:"node"`
	OnAt  time.Time  `json:"on_at"`
	OffAt *time.Time `json:"off_at"`
	Why   string     `json:"why"` // window | request
}

// nodeStatus is a node's last report as stored (memory only).
type nodeStatus struct {
	At  time.Time
	Raw []byte
}

// hostCare returns st's host-care state, made (maps included) when absent.
func (st *nodeadmState) hostCare() *hostCareState {
	if st.HostCare == nil {
		st.HostCare = &hostCareState{}
	}
	hc := st.HostCare
	if hc.Offs == nil {
		hc.Offs = map[string]offOrder{}
	}
	if hc.LastOff == nil {
		hc.LastOff = map[string]offRecord{}
	}
	if hc.LastWindowAt == nil {
		hc.LastWindowAt = map[string]time.Time{}
	}
	if hc.PinnedTZ == nil {
		hc.PinnedTZ = map[string]string{}
	}
	if hc.WindowLog == nil {
		hc.WindowLog = []windowEntry{}
	}
	return hc
}

// hcOffUnread: node has an off order no answer carried yet, still within
// its 7 days.
func hcOffUnread(hc *hostCareState, node string, now time.Time) bool {
	o, ok := hc.Offs[node]
	return ok && !o.Delivered && now.Sub(o.At) < hcOffKeep
}

// pruneOffs drops the orders 7 days old or older.
func pruneOffs(hc *hostCareState, now time.Time) {
	for n, o := range hc.Offs {
		if now.Sub(o.At) >= hcOffKeep {
			delete(hc.Offs, n)
		}
	}
}

// appendWindowLog adds e and keeps the last 100 entries.
func appendWindowLog(hc *hostCareState, e windowEntry) {
	hc.WindowLog = append(hc.WindowLog, e)
	if n := len(hc.WindowLog); n > hcWindowLogKeep {
		hc.WindowLog = append([]windowEntry{}, hc.WindowLog[n-hcWindowLogKeep:]...)
	}
}

// hcCapped: node had a host-care window granted less than 24 h before now.
func hcCapped(hc *hostCareState, node string, now time.Time) bool {
	at, ok := hc.LastWindowAt[node]
	return ok && now.Sub(at) < hcCap
}

// hostCareOnLocked: node is on in nodeadm (P1): a stored report and no
// unread off order. The caller holds s.hcMu.
func (s *Server) hostCareOnLocked(hc *hostCareState, node string, now time.Time) bool {
	_, rep := s.hcStatus[node]
	return rep && !hcOffUnread(hc, node, now)
}

// hcMemory is the host-care memory of a Server (never persisted: a
// restarted nodeadm has none, so every node reads off and busy).
type hcMemory struct {
	hcMu       sync.Mutex
	hcStatus   map[string]nodeStatus
	hcOps      *RunningOps
	hcOpsAt    time.Time
	hcRequests map[string]Request
}

// ── the reader (§21.1, the vectors README's check order) ──

// hcDocError is a §21 reader refusal: ID is the reader id, Doc the
// document ("" for a request body itself), Key the key of a key fault.
// It carries no document value.
type hcDocError struct {
	ID  string
	Doc string
	Key string
}

func (e *hcDocError) Error() string { return hcText(e) }

func hcFault(id string) error { return &hcDocError{ID: id} }

// hcKeyRe: a key shown in an error text; any other is not echoed.
var hcKeyRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,40}$`)

var hcFieldTexts = map[string]map[string]string{
	"settings": {
		"bad_seq":       "seq must be an integer from 1 to 2^53 - 1",
		"bad_mode":      "mode must be A, B or C",
		"bad_days":      "window.days must be 1-7 of mon tue wed thu fri sat sun",
		"duplicate_day": "window.days names a day twice",
		"bad_start":     "window.start must be HH:MM (00:00-23:59)",
		"bad_minutes":   "window.minutes must be 60-360",
		"bad_grace":     "grace_days must be 1-90",
		"bad_updates":   "updates must be security or all",
		"bad_time":      "written_at must be YYYY-MM-DDTHH:MM:SSZ",
		"bad_actor":     "actor must be an LLDAP username or cli:<user>",
		"bad_window":    "window must be an object",
	},
	"request": {
		"bad_id":    "id must be 16 lowercase hex characters",
		"bad_kind":  "kind must be reboot_now or reboot_window",
		"bad_time":  "at must be YYYY-MM-DDTHH:MM:SSZ",
		"bad_actor": "actor must be an LLDAP username or cli:<user>",
		"future":    "at is more than 5 min ahead of nodeadm's clock",
	},
	"running ops": {
		"bad_time":     "written_at and started_at must be YYYY-MM-DDTHH:MM:SSZ",
		"too_many_ops": "more than 256 ops",
		"bad_op_id":    "op_id must be 16 lowercase hex characters",
		"bad_op":       "op must match ^[a-z][a-z0-9_]{0,31}$",
		"bad_key":      "key must be 1-128 bytes of printable ASCII without spaces",
		"bad_ops":      "ops must be a list",
		"future":       "written_at is more than 5 min ahead of nodeadm's clock",
		"stale":        "written_at is more than 10 min old",
	},
	"status": {
		"bad_tz":     "tz must match ^[A-Za-z0-9_+/-]{1,64}$",
		"bad_server": "server must be the node's name",
	},
	"": {
		"bad_node":  "node must be a node name",
		"bad_actor": "actor must be an LLDAP username or cli:<user>",
	},
}

var hcCaps = map[string]string{"settings": "4 KiB", "request": "1 KiB", "running ops": "64 KiB", "status": "64 KiB", "": "64 KiB"}

func hcText(e *hcDocError) string {
	key := "(a key not shown)"
	if hcKeyRe.MatchString(e.Key) {
		key = e.Key
	}
	var t string
	switch e.ID {
	case "too_large":
		t = "over " + hcCaps[e.Doc]
	case "bad_utf8":
		t = "not valid UTF-8 (or a lone surrogate escape)"
	case "bad_json":
		t = "not JSON"
	case "trailing_data":
		t = "data after the document"
	case "unknown_key":
		t = "unknown key " + key
	case "duplicate_key":
		t = "duplicate key " + key
	case "missing_key":
		t = "missing key " + key
	case "null_key":
		t = "key " + key + " is null"
	case "bad_version":
		t = "v must be 1"
	case "bad_crit":
		t = "crit must be a list of 1 to 32 distinct key names"
	case "unknown_critical":
		t = "crit names a key this reader doesn't know"
	default:
		t = hcFieldTexts[e.Doc][e.ID]
		if t == "" {
			t = "invalid (" + e.ID + ")"
		}
	}
	if e.Doc == "" {
		return t
	}
	return e.Doc + ": " + t
}

// hcAPIError: a reader refusal as the route's 400 {"error", "kind"}.
func hcAPIError(err error, doc string) error {
	de, ok := err.(*hcDocError)
	if !ok {
		return err
	}
	if de.Doc == "" {
		de.Doc = doc
	}
	return errKind(http.StatusBadRequest, de.ID, "%s", hcText(de))
}

var (
	hcHex16     = regexp.MustCompile(`^[0-9a-f]{16}$`)
	hcOpRe      = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	hcStartRe   = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)
	hcActorUser = regexp.MustCompile(`^[a-z0-9._-]+$`)
	hcActorCLI  = regexp.MustCompile(`^cli:[a-z_][a-z0-9_-]{0,31}$`)
	hcTZRe      = regexp.MustCompile(`^[A-Za-z0-9_+/-]{1,64}$`)
)

var hcWeekdays = map[string]bool{"mon": true, "tue": true, "wed": true, "thu": true, "fri": true, "sat": true, "sun": true}

func hcValidActor(a string) bool {
	return len(a) <= 64 && (hcActorUser.MatchString(a) || hcActorCLI.MatchString(a))
}

func (s Settings) validate() error {
	if s.Seq < 1 || s.Seq > hcMaxSafe {
		return hcFault("bad_seq")
	}
	if s.Mode != "A" && s.Mode != "B" && s.Mode != "C" {
		return hcFault("bad_mode")
	}
	if len(s.Window.Days) < 1 || len(s.Window.Days) > 7 {
		return hcFault("bad_days")
	}
	for _, d := range s.Window.Days {
		if !hcWeekdays[d] {
			return hcFault("bad_days")
		}
	}
	seen := map[string]bool{}
	for _, d := range s.Window.Days {
		if seen[d] {
			return hcFault("duplicate_day")
		}
		seen[d] = true
	}
	if !hcStartRe.MatchString(s.Window.Start) {
		return hcFault("bad_start")
	}
	if s.Window.Minutes < 60 || s.Window.Minutes > 360 {
		return hcFault("bad_minutes")
	}
	if s.GraceDays < 1 || s.GraceDays > 90 {
		return hcFault("bad_grace")
	}
	if s.Updates != "security" && s.Updates != "all" {
		return hcFault("bad_updates")
	}
	if !hcValidActor(s.Actor) {
		return hcFault("bad_actor")
	}
	return nil
}

func (r Request) validate() error {
	if !hcHex16.MatchString(r.ID) {
		return hcFault("bad_id")
	}
	if r.Kind != "reboot_now" && r.Kind != "reboot_window" {
		return hcFault("bad_kind")
	}
	if !hcValidActor(r.Actor) {
		return hcFault("bad_actor")
	}
	return nil
}

func (o RunningOps) validate() error {
	for _, op := range o.Ops {
		if !hcHex16.MatchString(op.OpID) {
			return hcFault("bad_op_id")
		}
		if !hcOpRe.MatchString(op.Op) {
			return hcFault("bad_op")
		}
		if len(op.Key) < 1 || len(op.Key) > 128 {
			return hcFault("bad_key")
		}
		for i := 0; i < len(op.Key); i++ {
			if op.Key[i] < 0x21 || op.Key[i] > 0x7e {
				return hcFault("bad_key")
			}
		}
	}
	return nil
}

// opsFreshness judges written_at at now: "future", "stale" or "fresh"
// (§21.1, both bounds inclusive). nodeadm applies it on the PUT and again
// whenever it answers from the copy (busy, op_running).
func (o RunningOps) opsFreshness(now time.Time) string {
	switch {
	case o.WrittenAt.After(now.Add(hcFutureSkew)):
		return "future"
	case o.WrittenAt.Before(now.Add(-hcOpsStale)):
		return "stale"
	}
	return "fresh"
}

func hcDocErr(err error, doc string) error {
	if de, ok := err.(*hcDocError); ok {
		de.Doc = doc
	}
	return err
}

// decodeSettings reads a settings document strictly (§21.1, §21.3); the
// sequence rule is the route's.
func decodeSettings(b []byte) (Settings, error) {
	var s Settings
	if err := hcDecodeDoc(b, hcMaxSettings, &s, map[string]string{"grace_days": "bad_grace"}, nil); err != nil {
		return Settings{}, hcDocErr(err, "settings")
	}
	if err := s.validate(); err != nil {
		return Settings{}, hcDocErr(err, "settings")
	}
	return s, nil
}

// decodeRequest reads a reboot request strictly (§21.4), with the clock
// check at now (future).
func decodeRequest(b []byte, now time.Time) (Request, error) {
	var r Request
	if err := hcDecodeDoc(b, hcMaxRequest, &r, nil, nil); err != nil {
		return Request{}, hcDocErr(err, "request")
	}
	if err := r.validate(); err != nil {
		return Request{}, hcDocErr(err, "request")
	}
	if r.At.After(now.Add(hcFutureSkew)) {
		return Request{}, hcDocErr(hcFault("future"), "request")
	}
	return r, nil
}

// decodeRunningOps reads a running-ops document strictly (§21.5), with the
// clock checks at now (future, stale).
func decodeRunningOps(b []byte, now time.Time) (RunningOps, error) {
	var o RunningOps
	countFirst := func(root *jnode) error {
		if ops := root.get("ops"); ops.kind == jArr && len(ops.vals) > hcMaxOps {
			return hcFault("too_many_ops")
		}
		return nil
	}
	if err := hcDecodeDoc(b, hcMaxRunningOps, &o, nil, countFirst); err != nil {
		return RunningOps{}, hcDocErr(err, "running ops")
	}
	if err := o.validate(); err != nil {
		return RunningOps{}, hcDocErr(err, "running ops")
	}
	if f := o.opsFreshness(now); f != "fresh" {
		return RunningOps{}, hcDocErr(hcFault(f), "running ops")
	}
	return o, nil
}

// errStatusOtherNode: a status whose server isn't the signing node (403).
var errStatusOtherNode = errForbidden

// checkStatusEnvelope is nodeadm's check of a node's §21.6 status, which
// it stores raw (the Hub decodes it strictly): the size, a strict parse
// (UTF-8, no trailing data, no duplicate key at any depth) of a JSON
// object, v = 1, server = node (else errStatusOtherNode) and a valid tz,
// which it returns (the zone nodeadm may pin, P6).
func checkStatusEnvelope(raw []byte, node string) (string, error) {
	fail := func(id, key string) (string, error) { return "", &hcDocError{ID: id, Doc: "status", Key: key} }
	root, err := hcParse(raw, hcMaxStatus)
	if err != nil {
		return "", hcDocErr(err, "status")
	}
	if root.kind != jObj {
		return fail("bad_json", "")
	}
	if k, dup := hcDuplicate(root); dup {
		return fail("duplicate_key", k)
	}
	for _, k := range []string{"v", "server", "tz"} {
		v := root.get(k)
		switch {
		case v == nil:
			return fail("missing_key", k)
		case v.kind == jNull:
			return fail("null_key", k)
		}
	}
	if v := root.get("v"); v.kind != jNum || v.s != "1" {
		return fail("bad_version", "")
	}
	// crit's shape (§21.18 step 4a); whether its names resolve is the
	// Hub's to judge: this envelope knows only v, server and tz.
	if _, ok := hcCritNames(root); !ok {
		return fail("bad_crit", "")
	}
	if v := root.get("server"); v.kind != jStr {
		return fail("bad_server", "")
	} else if v.s != node {
		return "", errStatusOtherNode
	}
	tz := root.get("tz")
	if tz.kind != jStr || !hcTZRe.MatchString(tz.s) {
		return fail("bad_tz", "")
	}
	return tz.s, nil
}

func hcDuplicate(n *jnode) (string, bool) {
	switch n.kind {
	case jObj:
		seen := map[string]bool{}
		for _, k := range n.keys {
			if seen[k] {
				return k, true
			}
			seen[k] = true
		}
		fallthrough
	case jArr:
		for _, v := range n.vals {
			if k, dup := hcDuplicate(v); dup {
				return k, true
			}
		}
	}
	return "", false
}

// hcMaxCrit: §21.18's cap on a document's crit list.
const hcMaxCrit = 32

// hcCritPartRe: one key of a crit name (1–8 of them joined by ".").
var hcCritPartRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// hcCheckCrit is §21.18's crit check (step 4a, after v): absent is fine;
// else a list of 1–32 distinct names (bad_crit, null included), each
// naming a key of t (unknown_critical).
func hcCheckCrit(root *jnode, t reflect.Type) error {
	names, ok := hcCritNames(root)
	if !ok {
		return hcFault("bad_crit")
	}
	for _, n := range names {
		if !hcKnows(t, strings.Split(n, ".")) {
			return hcFault("unknown_critical")
		}
	}
	return nil
}

// hcCritNames: crit's names (none when absent), or false when crit isn't a
// list of 1–32 distinct valid names.
func hcCritNames(root *jnode) ([]string, bool) {
	crit := root.get("crit")
	if crit == nil {
		return nil, true
	}
	if crit.kind != jArr || len(crit.vals) == 0 || len(crit.vals) > hcMaxCrit {
		return nil, false
	}
	seen := map[string]bool{}
	var names []string
	for _, v := range crit.vals {
		if v.kind != jStr || seen[v.s] || !hcCritName(v.s) {
			return nil, false
		}
		seen[v.s] = true
		names = append(names, v.s)
	}
	return names, true
}

func hcCritName(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) > 8 {
		return false
	}
	for _, p := range parts {
		if !hcCritPartRe.MatchString(p) {
			return false
		}
	}
	return true
}

// hcKnows: whether path names a key of t, through objects, lists and
// optional values.
func hcKnows(t reflect.Type, path []string) bool {
	for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice {
		t = t.Elem()
	}
	if len(path) == 0 {
		return true
	}
	if t.Kind() != reflect.Struct || t == hcTimeType {
		return false
	}
	for _, f := range hcFieldsOf(t) {
		if f.name == path[0] {
			return hcKnows(f.t, path[1:])
		}
	}
	return false
}

// hcDecodeDoc runs the vectors README's steps 1–4 and the typed part of
// step 5 into out (a pointer to a document struct): the cap, the parse,
// the key passes, v, then pre and the typed decode. ids maps a JSON key
// to its fault id where it isn't bad_<key>.
func hcDecodeDoc(b []byte, max int, out any, ids map[string]string, pre func(*jnode) error) error {
	root, err := hcParse(b, max)
	if err != nil {
		return err
	}
	if root.kind != jObj {
		return hcFault("bad_json")
	}
	t := reflect.TypeOf(out).Elem()
	// §21.18: a key nodeadm doesn't know is ignored (none of the documents
	// it reads has a closed object); a duplicate is refused at any depth,
	// inside ignored values too.
	if k, dup := hcDuplicate(root); dup {
		return &hcDocError{ID: "duplicate_key", Key: k}
	}
	for _, pass := range []hcKeyPass{passMissing, passNull} {
		if id, key := hcCheckKeys(root, t, pass); id != "" {
			return &hcDocError{ID: id, Key: key}
		}
	}
	if v := root.get("v"); v.kind != jNum || v.s != "1" {
		return hcFault("bad_version")
	}
	if err := hcCheckCrit(root, t); err != nil {
		return err
	}
	if pre != nil {
		if err := pre(root); err != nil {
			return err
		}
	}
	return hcDecodeValue(root, reflect.ValueOf(out).Elem(), "bad_json", ids)
}

type jkind uint8

const (
	jNull jkind = iota
	jBool
	jNum
	jStr
	jArr
	jObj
)

// jnode is a parsed JSON value: an object keeps its keys in document
// order (duplicates included), a number its literal, every value its byte
// span in the document.
type jnode struct {
	kind       jkind
	b          bool
	s          string
	keys       []string
	vals       []*jnode
	start, end int
}

func (n *jnode) get(key string) *jnode {
	for i, k := range n.keys {
		if k == key {
			return n.vals[i]
		}
	}
	return nil
}

// hcParse is steps 1 and 2: the cap on the bytes, then the parse (valid
// UTF-8, no lone-surrogate \u escape, JSON whitespace only after the
// value). A syntax fault the contract has no id for is bad_json.
func hcParse(b []byte, max int) (*jnode, error) {
	if len(b) > max {
		return nil, hcFault("too_large")
	}
	if !utf8.Valid(b) {
		return nil, hcFault("bad_utf8")
	}
	p := &hcParser{b: b}
	p.ws()
	n, err := p.value(0)
	if err != nil {
		return nil, err
	}
	p.ws()
	if p.i < len(p.b) {
		return nil, hcFault("trailing_data")
	}
	return n, nil
}

type hcParser struct {
	b []byte
	i int
}

func hcSyntax() error { return hcFault("bad_json") }

func (p *hcParser) ws() {
	for p.i < len(p.b) {
		switch p.b[p.i] {
		case ' ', '\t', '\n', '\r':
			p.i++
		default:
			return
		}
	}
}

func (p *hcParser) lit(s string) bool {
	if bytes.HasPrefix(p.b[p.i:], []byte(s)) {
		p.i += len(s)
		return true
	}
	return false
}

func (p *hcParser) value(depth int) (*jnode, error) {
	if depth > hcMaxDepth || p.i >= len(p.b) {
		return nil, hcSyntax()
	}
	start := p.i
	var n *jnode
	var err error
	switch c := p.b[p.i]; {
	case c == '{':
		n, err = p.object(depth)
	case c == '[':
		n, err = p.array(depth)
	case c == '"':
		var s string
		s, err = p.str()
		n = &jnode{kind: jStr, s: s}
	case c == '-' || (c >= '0' && c <= '9'):
		n, err = p.number()
	case p.lit("true"):
		n = &jnode{kind: jBool, b: true}
	case p.lit("false"):
		n = &jnode{kind: jBool}
	case p.lit("null"):
		n = &jnode{kind: jNull}
	default:
		return nil, hcSyntax()
	}
	if err != nil {
		return nil, err
	}
	n.start, n.end = start, p.i
	return n, nil
}

func (p *hcParser) object(depth int) (*jnode, error) {
	n := &jnode{kind: jObj, keys: []string{}, vals: []*jnode{}}
	p.i++
	p.ws()
	if p.i < len(p.b) && p.b[p.i] == '}' {
		p.i++
		return n, nil
	}
	for {
		p.ws()
		if p.i >= len(p.b) || p.b[p.i] != '"' {
			return nil, hcSyntax()
		}
		k, err := p.str()
		if err != nil {
			return nil, err
		}
		p.ws()
		if p.i >= len(p.b) || p.b[p.i] != ':' {
			return nil, hcSyntax()
		}
		p.i++
		p.ws()
		v, err := p.value(depth + 1)
		if err != nil {
			return nil, err
		}
		n.keys = append(n.keys, k)
		n.vals = append(n.vals, v)
		p.ws()
		if p.i >= len(p.b) {
			return nil, hcSyntax()
		}
		switch p.b[p.i] {
		case ',':
			p.i++
		case '}':
			p.i++
			return n, nil
		default:
			return nil, hcSyntax()
		}
	}
}

func (p *hcParser) array(depth int) (*jnode, error) {
	n := &jnode{kind: jArr, vals: []*jnode{}}
	p.i++
	p.ws()
	if p.i < len(p.b) && p.b[p.i] == ']' {
		p.i++
		return n, nil
	}
	for {
		p.ws()
		v, err := p.value(depth + 1)
		if err != nil {
			return nil, err
		}
		n.vals = append(n.vals, v)
		p.ws()
		if p.i >= len(p.b) {
			return nil, hcSyntax()
		}
		switch p.b[p.i] {
		case ',':
			p.i++
		case ']':
			p.i++
			return n, nil
		default:
			return nil, hcSyntax()
		}
	}
}

// str parses a string at p.i (its opening quote). The bytes are already
// valid UTF-8; a \u escape that is a lone surrogate is bad_utf8 (Go's
// decoder would silently put U+FFFD).
func (p *hcParser) str() (string, error) {
	p.i++
	var sb strings.Builder
	for {
		if p.i >= len(p.b) {
			return "", hcSyntax()
		}
		c := p.b[p.i]
		switch {
		case c == '"':
			p.i++
			return sb.String(), nil
		case c < 0x20:
			return "", hcSyntax()
		case c != '\\':
			sb.WriteByte(c)
			p.i++
			continue
		}
		p.i++
		if p.i >= len(p.b) {
			return "", hcSyntax()
		}
		e := p.b[p.i]
		p.i++
		switch e {
		case '"', '\\', '/':
			sb.WriteByte(e)
		case 'b':
			sb.WriteByte('\b')
		case 'f':
			sb.WriteByte('\f')
		case 'n':
			sb.WriteByte('\n')
		case 'r':
			sb.WriteByte('\r')
		case 't':
			sb.WriteByte('\t')
		case 'u':
			r, ok := p.hex4()
			if !ok {
				return "", hcSyntax()
			}
			switch {
			case r >= 0xdc00 && r <= 0xdfff:
				return "", hcFault("bad_utf8")
			case r >= 0xd800 && r <= 0xdbff:
				if !p.lit(`\u`) {
					return "", hcFault("bad_utf8")
				}
				lo, ok := p.hex4()
				if !ok {
					return "", hcSyntax()
				}
				if lo < 0xdc00 || lo > 0xdfff {
					return "", hcFault("bad_utf8")
				}
				r = 0x10000 + (r-0xd800)<<10 + (lo - 0xdc00)
			}
			sb.WriteRune(r)
		default:
			return "", hcSyntax()
		}
	}
}

func (p *hcParser) hex4() (rune, bool) {
	if p.i+4 > len(p.b) {
		return 0, false
	}
	v, err := strconv.ParseUint(string(p.b[p.i:p.i+4]), 16, 32)
	if err != nil {
		return 0, false
	}
	p.i += 4
	return rune(v), true
}

// number scans a JSON number (RFC 8259) and keeps its literal.
func (p *hcParser) number() (*jnode, error) {
	start := p.i
	digits := func() int {
		s := p.i
		for p.i < len(p.b) && p.b[p.i] >= '0' && p.b[p.i] <= '9' {
			p.i++
		}
		return p.i - s
	}
	if p.b[p.i] == '-' {
		p.i++
	}
	if p.i < len(p.b) && p.b[p.i] == '0' {
		p.i++
	} else if digits() == 0 {
		return nil, hcSyntax()
	}
	if p.i < len(p.b) && p.b[p.i] == '.' {
		p.i++
		if digits() == 0 {
			return nil, hcSyntax()
		}
	}
	if p.i < len(p.b) && (p.b[p.i] == 'e' || p.b[p.i] == 'E') {
		p.i++
		if p.i < len(p.b) && (p.b[p.i] == '+' || p.b[p.i] == '-') {
			p.i++
		}
		if digits() == 0 {
			return nil, hcSyntax()
		}
	}
	if p.i < len(p.b) && p.b[p.i] >= '0' && p.b[p.i] <= '9' {
		return nil, hcSyntax() // "01"
	}
	return &jnode{kind: jNum, s: string(p.b[start:p.i])}, nil
}

// ── key checks (step 3), driven by the document types ──

type hcKeyPass int

const (
	passMissing hcKeyPass = iota
	passNull
)

var hcTimeType = reflect.TypeOf(time.Time{})

type hcField struct {
	name string
	idx  int
	t    reflect.Type
}

var hcFieldCache sync.Map // reflect.Type → []hcField

func hcFieldsOf(t reflect.Type) []hcField {
	if f, ok := hcFieldCache.Load(t); ok {
		return f.([]hcField)
	}
	var fs []hcField
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		fs = append(fs, hcField{name: name, idx: i, t: f.Type})
	}
	hcFieldCache.Store(t, fs)
	return fs
}

// hcCheckKeys runs one key pass over the whole tree: its id and key at the
// first fault. A value of the wrong type is left to the value checks.
func hcCheckKeys(n *jnode, t reflect.Type, pass hcKeyPass) (string, string) {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch {
	case t == hcTimeType:
		return "", ""
	case t.Kind() == reflect.Slice:
		if n.kind == jArr {
			for _, e := range n.vals {
				if id, k := hcCheckKeys(e, t.Elem(), pass); id != "" {
					return id, k
				}
			}
		}
		return "", ""
	case t.Kind() != reflect.Struct || n.kind != jObj:
		return "", ""
	}
	fs := hcFieldsOf(t)
	switch pass {
	case passMissing:
		for _, f := range fs {
			if n.get(f.name) == nil {
				return "missing_key", f.name
			}
		}
	case passNull:
		for _, f := range fs {
			if v := n.get(f.name); v != nil && v.kind == jNull && f.t.Kind() != reflect.Pointer {
				return "null_key", f.name
			}
		}
	}
	for _, f := range fs {
		if v := n.get(f.name); v != nil && v.kind != jNull {
			if id, k := hcCheckKeys(v, f.t, pass); id != "" {
				return id, k
			}
		}
	}
	return "", ""
}

// hcDecodeValue fills v from n (the typed part of step 5). id is this
// value's fault (bad_<key>; an array's elements take the array's); a time
// is always bad_time.
func hcDecodeValue(n *jnode, v reflect.Value, id string, ids map[string]string) error {
	t := v.Type()
	switch {
	case t.Kind() == reflect.Pointer:
		if n.kind == jNull {
			v.SetZero()
			return nil
		}
		p := reflect.New(t.Elem())
		if err := hcDecodeValue(n, p.Elem(), id, ids); err != nil {
			return err
		}
		v.Set(p)
	case t == hcTimeType:
		tm, ok := hcParseTimeNode(n)
		if !ok {
			return hcFault("bad_time")
		}
		v.Set(reflect.ValueOf(tm))
	case t.Kind() == reflect.Struct:
		if n.kind != jObj {
			return hcFault(id)
		}
		for _, f := range hcFieldsOf(t) {
			fid := ids[f.name]
			if fid == "" {
				fid = "bad_" + f.name
			}
			if err := hcDecodeValue(n.get(f.name), v.Field(f.idx), fid, ids); err != nil {
				return err
			}
		}
	case t.Kind() == reflect.Slice:
		if n.kind != jArr {
			return hcFault(id)
		}
		s := reflect.MakeSlice(t, len(n.vals), len(n.vals))
		for i, e := range n.vals {
			if err := hcDecodeValue(e, s.Index(i), id, ids); err != nil {
				return err
			}
		}
		v.Set(s)
	case t.Kind() == reflect.String:
		if n.kind != jStr {
			return hcFault(id)
		}
		v.SetString(n.s)
	case t.Kind() == reflect.Int:
		u, ok := hcParseInt(n)
		if !ok {
			return hcFault(id)
		}
		v.SetInt(int64(u))
	case t.Kind() == reflect.Uint64:
		u, ok := hcParseInt(n)
		if !ok {
			return hcFault(id)
		}
		v.SetUint(u)
	case t.Kind() == reflect.Float64:
		if n.kind != jNum {
			return hcFault(id)
		}
		f, err := strconv.ParseFloat(n.s, 64)
		if err != nil || math.IsInf(f, 0) || math.IsNaN(f) {
			return hcFault(id)
		}
		v.SetFloat(f)
	default:
		panic("hostcare: unsupported field type " + t.String())
	}
	return nil
}

// hcParseInt is §21.1's integer rule: digits only, 0 … 2^53 − 1.
func hcParseInt(n *jnode) (uint64, bool) {
	if n.kind != jNum || strings.ContainsAny(n.s, "-.eE") {
		return 0, false
	}
	u, err := strconv.ParseUint(n.s, 10, 64)
	if err != nil || u > hcMaxSafe {
		return 0, false
	}
	return u, true
}

func hcParseTimeNode(n *jnode) (time.Time, bool) {
	if n.kind != jStr {
		return time.Time{}, false
	}
	return hcParseTime(n.s)
}

// hcParseTime is §21.1's time grammar: exactly YYYY-MM-DDTHH:MM:SSZ,
// seconds 00–59, a valid calendar date.
func hcParseTime(s string) (time.Time, bool) {
	if len(s) != 20 || s[10] != 'T' || s[13] != ':' || s[16] != ':' || s[19] != 'Z' {
		return time.Time{}, false
	}
	y, mo, d, ok := hcCivilDate(s[:10])
	if !ok {
		return time.Time{}, false
	}
	h, ok1 := hcNum2(s[11:13])
	mi, ok2 := hcNum2(s[14:16])
	se, ok3 := hcNum2(s[17:19])
	if !ok1 || !ok2 || !ok3 || h > 23 || mi > 59 || se > 59 {
		return time.Time{}, false
	}
	return time.Date(y, time.Month(mo), d, h, mi, se, 0, time.UTC), true
}

// hcCivilDate parses exactly YYYY-MM-DD with a valid calendar date.
func hcCivilDate(s string) (y, mo, d int, ok bool) {
	if len(s) != 10 || s[4] != '-' || s[7] != '-' {
		return 0, 0, 0, false
	}
	yh, ok1 := hcNum2(s[0:2])
	yl, ok2 := hcNum2(s[2:4])
	mo, ok3 := hcNum2(s[5:7])
	d, ok4 := hcNum2(s[8:10])
	if !ok1 || !ok2 || !ok3 || !ok4 || mo < 1 || mo > 12 || d < 1 {
		return 0, 0, 0, false
	}
	y = yh*100 + yl
	if d > time.Date(y, time.Month(mo)+1, 0, 0, 0, 0, 0, time.UTC).Day() {
		return 0, 0, 0, false
	}
	return y, mo, d, true
}

func hcNum2(s string) (int, bool) {
	if len(s) != 2 || s[0] < '0' || s[0] > '9' || s[1] < '0' || s[1] > '9' {
		return 0, false
	}
	return int(s[0]-'0')*10 + int(s[1]-'0'), true
}

// ── request bodies ──

// hcReadBody reads the body of a host-care route that carries a §21
// document (Ruling R5, §20.2): over the 64 KiB cap it is the reader's
// too_large, 400 {"error","kind":"too_large"}, not readBody's bare 413.
// doc names the document for the error text ("" for a route envelope).
func hcReadBody(r *http.Request, doc string) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil {
		return nil, errMalformed
	}
	if len(b) > maxBody {
		return nil, hcAPIError(hcFault("too_large"), doc)
	}
	return b, nil
}

// mutateDropping is s.mutate for a path that deletes or replaces node
// records (Ruling R4): drop(id), called by fn, clears that node's
// host-care state in the same mutation (its pinned zone, off order, last
// off and last window start; its window-log entries stay, as history) and,
// once the mutation is saved, its stored report and relayed request in
// memory. A name enrolled again starts off: no report, nothing pending.
// hcMu is held throughout (order hcMu, then stateMu), so a report stored
// meanwhile can't outlive the drop.
func (s *Server) mutateDropping(ctx context.Context, fn func(st *nodeadmState, drop func(id string)) error) error {
	s.hcMu.Lock()
	defer s.hcMu.Unlock()
	var ids map[string]bool
	err := s.mutate(ctx, func(st *nodeadmState) error {
		ids = map[string]bool{} // fn runs again on a conflict
		drop := func(id string) {
			ids[id] = true
			if hc := st.HostCare; hc != nil {
				delete(hc.PinnedTZ, id)
				delete(hc.Offs, id)
				delete(hc.LastOff, id)
				delete(hc.LastWindowAt, id)
			}
		}
		return fn(st, drop)
	})
	if err != nil {
		return err
	}
	for id := range ids {
		delete(s.hcStatus, id)
		delete(s.hcRequests, id)
	}
	return nil
}

// hcBody reads a host-care route's body strictly (§20.2 "Invalid
// documents": an unknown key, an enabled or on for one, is unknown_key):
// a JSON object with exactly keys (each present, none null), the values'
// nodes returned by key.
func hcBody(r *http.Request, keys ...string) ([]byte, map[string]*jnode, error) {
	b, err := hcReadBody(r, "")
	if err != nil {
		return nil, nil, err
	}
	return hcParseBody(b, keys...)
}

// hcParseBody is hcBody's check of bytes already read (a signed route
// reads and verifies the body first).
func hcParseBody(b []byte, keys ...string) ([]byte, map[string]*jnode, error) {
	root, err := hcParse(b, maxBody)
	if err != nil {
		return nil, nil, hcAPIError(err, "")
	}
	if root.kind != jObj {
		return nil, nil, hcAPIError(hcFault("bad_json"), "")
	}
	want := map[string]bool{}
	for _, k := range keys {
		want[k] = true
	}
	fail := func(id, k string) error { return hcAPIError(&hcDocError{ID: id, Key: k}, "") }
	for _, k := range root.keys {
		if !want[k] {
			return nil, nil, fail("unknown_key", k)
		}
	}
	seen := map[string]bool{}
	for _, k := range root.keys {
		if seen[k] {
			return nil, nil, fail("duplicate_key", k)
		}
		seen[k] = true
	}
	out := map[string]*jnode{}
	for _, k := range keys {
		v := root.get(k)
		switch {
		case v == nil:
			return nil, nil, fail("missing_key", k)
		case v.kind == jNull:
			return nil, nil, fail("null_key", k)
		}
		out[k] = v
	}
	return b, out, nil
}

// hcString: a body's string value, or 400 kind id.
func hcString(n *jnode, id string) (string, error) {
	if n.kind != jStr {
		return "", hcAPIError(hcFault(id), "")
	}
	return n.s, nil
}

// hcKnownNode: id when it is a cluster node, else 404 unknown_node (a name
// outside the grammar is never echoed whole).
func (s *Server) hcKnownNode(ctx context.Context, id string) (string, error) {
	if !serverIDRe.MatchString(id) {
		return "", errUnknownNode(strings.ToValidUTF8(trunc(id, 40), "?"))
	}
	if _, err := s.getNode(ctx, id); err != nil {
		return "", err
	}
	return id, nil
}

// ── the hub.control routes ──

// hcGetAnswer is GET /v1/hostcare's answer (§20.2).
type hcGetAnswer struct {
	V        int            `json:"v"`
	Settings *Settings      `json:"settings"`
	Nodes    []hcNodeView   `json:"nodes"`
	Windows  []hcWindowView `json:"windows"`
}

type hcNodeView struct {
	Node       string          `json:"node"`
	Enabled    bool            `json:"enabled"`
	ReportedAt *string         `json:"reported_at"`
	Status     json.RawMessage `json:"status"`
	Zone       *string         `json:"zone"`
	LastOff    *hcLastOffView  `json:"last_off"`
}

type hcLastOffView struct {
	Actor string `json:"actor"`
	At    string `json:"at"`
}

type hcWindowView struct {
	Node  string  `json:"node"`
	OnAt  string  `json:"on_at"`
	OffAt *string `json:"off_at"`
	Why   string  `json:"why"`
}

// GET /v1/hostcare: the settings, every cluster node (by name) with its
// state as nodeadm sees it, and the window log.
func (s *Server) handleHostCareGet(w http.ResponseWriter, r *http.Request) error {
	cl, err := s.clusterNodes(r.Context())
	if err != nil {
		return err
	}
	st, err := s.load(r.Context())
	if err != nil {
		return err
	}
	hc := st.hostCare()
	now := s.now()
	ans := hcGetAnswer{V: 1, Settings: hc.Settings, Nodes: []hcNodeView{}, Windows: []hcWindowView{}}
	s.hcMu.Lock()
	for _, c := range cl {
		v := hcNodeView{Node: c.Name, Enabled: s.hostCareOnLocked(hc, c.Name, now)}
		if rep, ok := s.hcStatus[c.Name]; ok {
			at := rfc3339(rep.At)
			v.ReportedAt, v.Status = &at, json.RawMessage(rep.Raw)
		}
		if z, ok := hc.PinnedTZ[c.Name]; ok {
			v.Zone = &z
		}
		if lo, ok := hc.LastOff[c.Name]; ok {
			v.LastOff = &hcLastOffView{Actor: lo.Actor, At: rfc3339(lo.At)}
		}
		ans.Nodes = append(ans.Nodes, v)
	}
	s.hcMu.Unlock()
	for _, e := range hc.WindowLog {
		v := hcWindowView{Node: e.Node, OnAt: rfc3339(e.OnAt), Why: e.Why}
		if e.OffAt != nil {
			off := rfc3339(*e.OffAt)
			v.OffAt = &off
		}
		ans.Windows = append(ans.Windows, v)
	}
	writeJSON(w, http.StatusOK, ans)
	return nil
}

// PUT /v1/hostcare {"settings": <§21.3>}: settings only (U2); a stored seq
// ≥ the new one is 409 seq_not_newer (P4).
func (s *Server) handleHostCarePut(w http.ResponseWriter, r *http.Request) error {
	b, body, err := hcBody(r, "settings")
	if err != nil {
		return err
	}
	n := body["settings"]
	set, err := decodeSettings(b[n.start:n.end])
	if err != nil {
		return hcAPIError(err, "settings")
	}
	now := s.now()
	if err := s.mutate(r.Context(), func(st *nodeadmState) error {
		hc := st.hostCare()
		if old := hc.Settings; old != nil && old.Seq >= set.Seq {
			return errKind(http.StatusConflict, "seq_not_newer", "settings: seq %d is not newer than the stored seq %d", set.Seq, old.Seq)
		}
		hc.Settings = &set
		pruneOffs(hc, now)
		return nil
	}); err != nil {
		return err
	}
	s.log.Info("host care: cluster settings stored", "seq", set.Seq)
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// POST /v1/hostcare/off {"node": "<node>" | "*", "actor"}: the only admin
// switch, off only. For each node: a new off order, the last off, and its
// report (so its metrics), pinned zone and pending request dropped. It
// never ends an open window (P2) and keeps last_window_at (P7).
func (s *Server) handleHostCareOff(w http.ResponseWriter, r *http.Request) error {
	_, body, err := hcBody(r, "node", "actor")
	if err != nil {
		return err
	}
	target, err := hcString(body["node"], "bad_node")
	if err != nil {
		return err
	}
	actor, err := hcString(body["actor"], "bad_actor")
	if err != nil {
		return err
	}
	if !hcValidActor(actor) {
		return hcAPIError(hcFault("bad_actor"), "")
	}
	// Which names had a record before the cluster is listed (R45 M6): one
	// whose record is gone by the mutation (a removal finished meanwhile)
	// or marked removed gets no order. A name that never had one (the
	// first node) still does. No cluster read under hcMu.
	before, err := s.load(r.Context())
	if err != nil {
		return err
	}
	var nodes []string
	if target == "*" {
		cl, err := s.clusterNodes(r.Context())
		if err != nil {
			return err
		}
		for _, c := range cl {
			nodes = append(nodes, c.Name)
		}
	} else {
		id, err := s.hcKnownNode(r.Context(), target)
		if err != nil {
			return err
		}
		nodes = []string{id}
	}
	sort.Strings(nodes)
	ids := make([]string, len(nodes))
	for i := range nodes {
		b := make([]byte, 8)
		if _, err := io.ReadFull(s.rand, b); err != nil {
			return fmt.Errorf("making an off order id: %w", err)
		}
		ids[i] = hex.EncodeToString(b)
	}
	now := s.now()
	s.hcMu.Lock()
	defer s.hcMu.Unlock()
	var done, gone []string
	if err := s.mutate(r.Context(), func(st *nodeadmState) error {
		done, gone = nil, nil // fn runs again on a conflict
		hc := st.hostCare()
		pruneOffs(hc, now)
		for i, n := range nodes {
			rec := st.Nodes[n]
			if (rec == nil && before.Nodes[n] != nil) || (rec != nil && rec.Removed) {
				gone = append(gone, n)
				continue
			}
			hc.Offs[n] = offOrder{ID: ids[i], Actor: actor, At: now}
			hc.LastOff[n] = offRecord{Actor: actor, At: now}
			delete(hc.PinnedTZ, n)
			done = append(done, n)
		}
		if target != "*" && len(done) == 0 {
			return errUnknownNode(target)
		}
		return nil
	}); err != nil {
		return err
	}
	for _, n := range done {
		delete(s.hcStatus, n)
		delete(s.hcRequests, n)
	}
	if len(gone) > 0 {
		s.log.Info("host care: no off order for removed nodes", "nodes", strings.Join(gone, ","))
	}
	s.log.Info("host care turned off", "nodes", strings.Join(done, ","))
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// POST /v1/hostcare/requests {"node", "request": <§21.4>}: the reboot
// request nodeadm relays to the node (memory only, one per node); 409
// hostcare_off for a node that is off (P1, P8).
func (s *Server) handleHostCareRequest(w http.ResponseWriter, r *http.Request) error {
	b, body, err := hcBody(r, "node", "request")
	if err != nil {
		return err
	}
	target, err := hcString(body["node"], "bad_node")
	if err != nil {
		return err
	}
	now := s.now()
	n := body["request"]
	req, err := decodeRequest(b[n.start:n.end], now)
	if err != nil {
		return hcAPIError(err, "request")
	}
	id, err := s.hcKnownNode(r.Context(), target)
	if err != nil {
		return err
	}
	s.hcMu.Lock()
	defer s.hcMu.Unlock()
	st, err := s.load(r.Context())
	if err != nil {
		return err
	}
	if !s.hostCareOnLocked(st.hostCare(), id, now) {
		return errKind(http.StatusConflict, "hostcare_off", "host care is off for %s", id)
	}
	s.hcRequests[id] = req
	s.log.Info("host care: a reboot request relayed", "node", id, "kind", req.Kind)
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// PUT /v1/hostcare/running-ops <§21.5>: the Hub's running operations,
// memory only (a restarted nodeadm has no copy: every node busy).
func (s *Server) handleHostCareRunningOps(w http.ResponseWriter, r *http.Request) error {
	b, err := hcReadBody(r, "running ops")
	if err != nil {
		return err
	}
	now := s.now()
	ops, err := decodeRunningOps(b, now)
	if err != nil {
		return hcAPIError(err, "running ops")
	}
	s.hcMu.Lock()
	s.hcOps, s.hcOpsAt = &ops, now
	s.hcMu.Unlock()
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// ── the node's report (the core of POST /node/v1/hostcare/status) ──

// recordHostStatus stores node's report (raw, newest per node) after the
// envelope check: refused while node has an unread off order (409
// hostcare_off, nothing stored); the first report stored after the node
// turned on pins its tz (P6); a held request the report gives as done,
// refused or expired is cleared. The caller has proven the node's
// identity; holds (when set) re-checks it under hcMu, on the state the
// write is judged on, so an identity verified just before a removal, a
// re-enrolment or a confirmed renewal stores nothing and pins nothing.
func (s *Server) recordHostStatus(ctx context.Context, node string, raw []byte) error {
	return s.recordHostStatusAs(ctx, node, raw, nil)
}

// recordHostStatusFor is the signed route's recordHostStatus: n's identity
// re-checked inside the hcMu section.
func (s *Server) recordHostStatusFor(ctx context.Context, n nodeIdentity, raw []byte) error {
	return s.recordHostStatusAs(ctx, n.ID, raw, func(st *nodeadmState) bool { return st.identityHolds(n) })
}

func (s *Server) recordHostStatusAs(ctx context.Context, node string, raw []byte, holds func(*nodeadmState) bool) error {
	tz, err := checkStatusEnvelope(raw, node)
	if err != nil {
		return hcAPIError(err, "status")
	}
	s.hcMu.Lock()
	defer s.hcMu.Unlock()
	now := s.now()
	offUnread := errKind(http.StatusConflict, "hostcare_off", "host care was turned off for %s: the node hasn't read the order yet", node)
	st, err := s.load(ctx)
	if err != nil {
		return err
	}
	if holds != nil && !holds(st) {
		return errUnsigned
	}
	hc := st.hostCare()
	if hcOffUnread(hc, node, now) {
		return offUnread
	}
	if _, pinned := hc.PinnedTZ[node]; !pinned {
		if err := s.mutate(ctx, func(st *nodeadmState) error {
			if holds != nil && !holds(st) {
				return errUnsigned
			}
			hc := st.hostCare()
			if hcOffUnread(hc, node, now) {
				return offUnread
			}
			if _, pinned := hc.PinnedTZ[node]; !pinned {
				hc.PinnedTZ[node] = tz
			}
			return nil
		}); err != nil {
			return err
		}
	}
	s.hcStatus[node] = nodeStatus{At: now, Raw: append([]byte(nil), raw...)}
	if held, ok := s.hcRequests[node]; ok && hcReportClosesRequest(raw, held.ID) {
		delete(s.hcRequests, node)
	}
	return nil
}

// hcReportClosesRequest: the report gives request id as done, refused or
// expired (read leniently: an unreadable report closes nothing).
func hcReportClosesRequest(raw []byte, id string) bool {
	var rep struct {
		Reboot struct {
			Request *struct {
				ID    string `json:"id"`
				State string `json:"state"`
			} `json:"request"`
		} `json:"reboot"`
	}
	if json.Unmarshal(raw, &rep) != nil || rep.Reboot.Request == nil || rep.Reboot.Request.ID != id {
		return false
	}
	switch rep.Reboot.Request.State {
	case "done", "refused", "expired":
		return true
	}
	return false
}

// ── the metrics (§21.10) ──

type hostSample struct {
	labels [][2]string
	value  int64
}

type hostFamily struct {
	name, help string
	samples    []hostSample
}

var (
	hcCarriers   = map[string]bool{"primary": true, "worker": true, "kubernetes": true}
	hcSeverities = map[string]int64{"ok": 0, "note": 1, "warning": 2, "critical": 3}
	hcChecks     = map[string]bool{"run": true, "disk_root": true, "disk_data": true, "boot_space": true, "time_sync": true,
		"failed_units": true, "os_eol": true, "reboot_pending": true, "updates_tool": true}
	hcCategories = map[string]bool{"io_error": true, "fs_readonly": true, "oom_kill": true, "machine_check": true, "segfault": true}
	hcReasons    = map[string]bool{"operation_running": true, "ops_file_stale": true, "cli_lock_held": true, "nodeadm_busy": true,
		"backup_failed": true, "window_ended": true, "maintenance_refused": true, "rate_limited": true,
		"runtime_install_failed": true, "hold": true, "reboot_missed": true, "container_list_failed": true}
	hcVersionRe   = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$`)
	hcOSIDRe      = regexp.MustCompile(`^[a-z0-9._-]{1,32}$`)
	hcOSVersionRe = regexp.MustCompile(`^[0-9A-Za-z._-]{1,32}$`)
)

// hostFamilies reads the fields §21.10 renders from a stored status. Its
// values become label values and samples, so each is checked against its
// contract grammar: anything unreadable gives no families at all (never a
// half set for a node).
func hostFamilies(raw []byte) ([]hostFamily, bool) {
	var st struct {
		Carrier   string `json:"carrier"`
		WrittenAt string `json:"written_at"`
		Version   string `json:"version"`
		OS        struct {
			ID        string  `json:"id"`
			VersionID string  `json:"version_id"`
			EOLDate   *string `json:"eol_date"`
		} `json:"os"`
		Settings struct {
			Effective *struct {
				Mode      string `json:"mode"`
				GraceDays uint64 `json:"grace_days"`
			} `json:"effective"`
		} `json:"settings"`
		Updates struct {
			SecurityPending uint64            `json:"security_pending"`
			OtherPending    uint64            `json:"other_pending"`
			Held            []json.RawMessage `json:"held"`
		} `json:"updates"`
		Reboot struct {
			Required  bool    `json:"required"`
			Since     *string `json:"since"`
			Scheduled *struct {
				At   string `json:"at"`
				Kind string `json:"kind"`
			} `json:"scheduled"`
			Postponed *struct {
				Reason string `json:"reason"`
			} `json:"postponed"`
			Hold *json.RawMessage `json:"hold"`
		} `json:"reboot"`
		Checks []struct {
			ID       string `json:"id"`
			Severity string `json:"severity"`
		} `json:"checks"`
		Kernel struct {
			Groups []struct {
				Category string `json:"category"`
				Severity string `json:"severity"`
				LastAt   string `json:"last_at"`
			} `json:"groups"`
		} `json:"kernel"`
	}
	if json.Unmarshal(raw, &st) != nil {
		return nil, false
	}
	if !hcCarriers[st.Carrier] || !hcVersionRe.MatchString(st.Version) || len(st.Version) > 32 ||
		!hcOSIDRe.MatchString(st.OS.ID) || !hcOSVersionRe.MatchString(st.OS.VersionID) ||
		st.Updates.SecurityPending > hcMaxSafe || st.Updates.OtherPending > hcMaxSafe {
		return nil, false
	}
	written, ok := hcParseTime(st.WrittenAt)
	if !ok {
		return nil, false
	}
	one := func(v int64) []hostSample { return []hostSample{{value: v}} }
	flag := func(b bool) int64 {
		if b {
			return 1
		}
		return 0
	}
	runOK := false
	var checks []hostSample
	for _, c := range st.Checks {
		sev, ok := hcSeverity(c.Severity)
		if !ok || !hcOpen(hcChecks, c.ID) {
			return nil, false
		}
		runOK = runOK || (c.ID == "run" && c.Severity == "ok")
		checks = append(checks, hostSample{labels: [][2]string{{"check", c.ID}}, value: sev})
	}
	type catSev struct{ cat, sev string }
	newest := map[catSev]int64{}
	for _, g := range st.Kernel.Groups {
		t, ok := hcParseTime(g.LastAt)
		if _, sevOK := hcSeverity(g.Severity); !ok || !sevOK || !hcOpen(hcCategories, g.Category) {
			return nil, false
		}
		k := catSev{g.Category, g.Severity}
		if cur, ok := newest[k]; !ok || t.Unix() > cur {
			newest[k] = t.Unix()
		}
	}
	var kernel []hostSample
	for k, t := range newest {
		kernel = append(kernel, hostSample{labels: [][2]string{{"category", k.cat}, {"severity", k.sev}}, value: t})
	}
	var since, mode, grace, scheduled, postponed, eol []hostSample
	if st.Reboot.Required && st.Reboot.Since != nil {
		t, ok := hcParseTime(*st.Reboot.Since)
		if !ok {
			return nil, false
		}
		since = one(t.Unix())
	}
	if e := st.Settings.Effective; e != nil {
		if (e.Mode != "A" && e.Mode != "B" && e.Mode != "C") || e.GraceDays < 1 || e.GraceDays > 90 {
			return nil, false
		}
		mode = []hostSample{{labels: [][2]string{{"mode", e.Mode}}, value: 1}}
		grace = one(int64(e.GraceDays) * 86400)
	}
	if sc := st.Reboot.Scheduled; sc != nil {
		t, ok := hcParseTime(sc.At)
		if !ok || !hcOpen(map[string]bool{"auto": true, "requested": true}, sc.Kind) {
			return nil, false
		}
		scheduled = []hostSample{{labels: [][2]string{{"kind", sc.Kind}}, value: t.Unix()}}
	}
	if p := st.Reboot.Postponed; p != nil {
		if !hcOpen(hcReasons, p.Reason) {
			return nil, false
		}
		postponed = []hostSample{{labels: [][2]string{{"reason", p.Reason}}, value: 1}}
	}
	if d := st.OS.EOLDate; d != nil {
		y, mo, dd, ok := hcCivilDate(*d)
		if !ok {
			return nil, false
		}
		eol = one(time.Date(y, time.Month(mo), dd, 0, 0, 0, 0, time.UTC).Unix())
	}
	return []hostFamily{
		{"portcullis_host_info", "Host care on this server: carrier, OS and hostcare version.",
			[]hostSample{{labels: [][2]string{{"carrier", st.Carrier}, {"os", st.OS.ID + " " + st.OS.VersionID}, {"version", st.Version}}, value: 1}}},
		{"portcullis_host_status_timestamp_seconds", "When hostcare wrote the status.", one(written.Unix())},
		{"portcullis_host_run_ok", "1 when hostcare's last run finished.", one(flag(runOK))},
		{"portcullis_host_updates_pending", "Pending package updates by kind (security, other, held).", []hostSample{
			{labels: [][2]string{{"kind", "security"}}, value: int64(st.Updates.SecurityPending)},
			{labels: [][2]string{{"kind", "other"}}, value: int64(st.Updates.OtherPending)},
			{labels: [][2]string{{"kind", "held"}}, value: int64(len(st.Updates.Held))}}},
		{"portcullis_host_reboot_required", "1 when the host needs a reboot.", one(flag(st.Reboot.Required))},
		{"portcullis_host_reboot_required_since_timestamp_seconds", "Since when the host needs a reboot.", since},
		{"portcullis_host_reboot_mode", "The reboot mode in effect (A, B or C).", mode},
		{"portcullis_host_reboot_grace_seconds", "The grace period: a pending reboot is due after it (mode C) or overdue (mode B).", grace},
		{"portcullis_host_reboot_scheduled_timestamp_seconds", "When the scheduled reboot starts, by kind.", scheduled},
		{"portcullis_host_reboot_postponed", "1 while the reboot is postponed, by reason.", postponed},
		{"portcullis_host_reboot_hold", "1 while a boot-loop hold stops automatic reboots.", one(flag(st.Reboot.Hold != nil))},
		{"portcullis_host_check_severity", "Each host check's severity: 0 ok, 1 note, 2 warning, 3 critical.", checks},
		{"portcullis_host_kernel_error_last_timestamp_seconds", "The newest kernel error by category and severity.", kernel},
		{"portcullis_host_os_eol_timestamp_seconds", "The OS release's end of life.", eol},
	}, true
}

// hcTokenRe: §21.18's shape of an informational value this reader doesn't
// know; it is kept raw (as a label), never read as ok.
var hcTokenRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)

// hcOpen: v is one of known or an unknown token (§21.18's open enums).
func hcOpen(known map[string]bool, v string) bool {
	return known[v] || hcTokenRe.MatchString(v)
}

// hcSeverity: a check's or kernel group's severity value; an unknown
// token counts as a warning (2), never as ok.
func hcSeverity(v string) (int64, bool) {
	if n, ok := hcSeverities[v]; ok {
		return n, true
	}
	return 2, hcTokenRe.MatchString(v)
}

// hcEscape escapes a Prometheus label value (\, ", newline).
func hcEscape(v string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(v)
}

// renderHostFamilies renders the families of several nodes (node → its
// families; node "" adds no server label): the table's order, HELP / TYPE
// once per family with samples, labels by name, samples by their label
// values in label-name order (bytewise), one newline at the end.
func renderHostFamilies(byNode map[string][]hostFamily) []byte {
	var nodes []string
	for n := range byNode {
		nodes = append(nodes, n)
	}
	sort.Strings(nodes)
	if len(nodes) == 0 {
		return nil
	}
	type line struct {
		key  []string
		text string
	}
	var out bytes.Buffer
	for i := range byNode[nodes[0]] {
		var lines []line
		name, help := byNode[nodes[0]][i].name, byNode[nodes[0]][i].help
		for _, n := range nodes {
			for _, sm := range byNode[n][i].samples {
				labels := append([][2]string{}, sm.labels...)
				if n != "" {
					labels = append(labels, [2]string{"server", n})
				}
				sort.Slice(labels, func(a, b int) bool { return labels[a][0] < labels[b][0] })
				var key, kv []string
				for _, l := range labels {
					key = append(key, l[1])
					kv = append(kv, l[0]+`="`+hcEscape(l[1])+`"`)
				}
				text := name
				if len(kv) > 0 {
					text += "{" + strings.Join(kv, ",") + "}"
				}
				lines = append(lines, line{key, text + " " + strconv.FormatInt(sm.value, 10)})
			}
		}
		if len(lines) == 0 {
			continue
		}
		sort.SliceStable(lines, func(a, b int) bool {
			x, y := lines[a].key, lines[b].key
			for j := 0; j < len(x) && j < len(y); j++ {
				if x[j] != y[j] {
					return x[j] < y[j]
				}
			}
			return len(x) < len(y)
		})
		fmt.Fprintf(&out, "# HELP %s %s\n# TYPE %s gauge\n", name, help, name)
		for _, l := range lines {
			out.WriteString(l.text + "\n")
		}
	}
	return out.Bytes()
}

// renderHostMetrics is §21.10's text for one stored status, labelled
// server=<node> (no label for node ""); empty when the status can't be
// read.
func renderHostMetrics(raw []byte, node string) []byte {
	fams, ok := hostFamilies(raw)
	if !ok {
		return nil
	}
	return renderHostFamilies(map[string][]hostFamily{node: fams})
}

// hostMetricsText renders every stored report (the :9105 handler appends
// it): an off node has none (its report is dropped).
func (s *Server) hostMetricsText() []byte {
	s.hcMu.Lock()
	raws := make(map[string][]byte, len(s.hcStatus))
	for n, st := range s.hcStatus {
		raws[n] = st.Raw
	}
	s.hcMu.Unlock()
	byNode := map[string][]hostFamily{}
	for n, raw := range raws {
		if fams, ok := hostFamilies(raw); ok {
			byNode[n] = fams
		}
	}
	return renderHostFamilies(byNode)
}
