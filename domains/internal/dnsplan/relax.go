package dnsplan

import (
	"errors"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// The relaxed window's causes (CAAInfo.RelaxedCause, contract §12.2).
const (
	// RelaxAccountSwitch: an ACME account switch is under way (its settle
	// file exists: scripts/lib/dns.sh _dns_relax_file).
	RelaxAccountSwitch = "account_switch"
	// RelaxPinRemoved: no switch is saved; the pin was removed otherwise.
	RelaxPinRemoved = "pin_removed"
	// RelaxUnknown: the settle point can't be seen here (its directory
	// isn't mounted, e.g. on Kubernetes, where it stays on the CLI's host).
	RelaxUnknown = "unknown"
)

// RelaxFileName is the settle file in the settle directory
// (secrets/domains/relax/ on the host, mounted read-only).
const RelaxFileName = "acme-relax.env"

// maxSettleUnix is 9999-12-31T23:59:59Z: time.Time's JSON form stops
// there, so a later settle point is unreadable (null).
const maxSettleUnix = 253402300799

// relaxFileMax bounds the read: the file is three short lines.
const relaxFileMax = 4 << 10

// SettlePoint is what the service sees of the ACME flip's settle file.
type SettlePoint struct {
	// Seen: the settle directory is there (mounted).
	Seen bool
	// Exists: a settle file is there (readable or not: a flip is pending).
	Exists bool
	// Until: max(NOT_BEFORE, WRITTEN_AT + OLD_TTL + 60) as
	// scripts/lib/dns.sh _dns_relax_point; nil = unreadable.
	Until *time.Time
}

// ReadSettlePoint reads <dir>/acme-relax.env. It never writes anything.
func ReadSettlePoint(dir string) SettlePoint {
	if dir == "" {
		return SettlePoint{}
	}
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		return SettlePoint{}
	}
	sp := SettlePoint{Seen: true}
	f, err := os.Open(filepath.Join(dir, RelaxFileName))
	if errors.Is(err, fs.ErrNotExist) {
		return sp
	}
	// Any other failure: the file is there but can't be read (unknown).
	sp.Exists = true
	if err != nil {
		return sp
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, relaxFileMax+1))
	if err != nil || len(data) > relaxFileMax {
		return sp
	}
	sp.Until = settleUntil(data)
	return sp
}

// settleUntil is _dns_relax_point: each field is the first line's value
// after RELAX_<KEY>= (sed -n s/^RELAX_KEY=//p | head -n1); any field not
// ^[0-9]+$ (or too large to add) gives nil.
func settleUntil(data []byte) *time.Time {
	get := func(key string) (int64, bool) {
		for _, line := range strings.Split(string(data), "\n") {
			v, ok := strings.CutPrefix(line, "RELAX_"+key+"=")
			if !ok {
				continue
			}
			if v == "" || strings.Trim(v, "0123456789") != "" {
				return 0, false
			}
			n, err := strconv.ParseInt(v, 10, 64)
			return n, err == nil
		}
		return 0, false
	}
	nb, ok1 := get("NOT_BEFORE")
	w, ok2 := get("WRITTEN_AT")
	t, ok3 := get("OLD_TTL")
	if !ok1 || !ok2 || !ok3 || w > math.MaxInt64-60-t {
		return nil
	}
	if p := w + t + 60; p > nb {
		nb = p
	}
	if nb > maxSettleUnix {
		return nil
	}
	u := time.Unix(nb, 0).UTC()
	return &u
}

// WithSettle decides the relaxed window from the live judgement (Build)
// and sp: relaxed only when the live CAA is the relaxed form and there is
// a window — the plan wants a pin (AccountURI) or a flip's settle file
// exists; a plan that wants CA-only with CA-only live is its steady
// state, not a window. Then the end and cause from sp.
func (c CAAInfo) WithSettle(sp SettlePoint) CAAInfo {
	c.RelaxedUntil, c.RelaxedCause = nil, ""
	c.Relaxed = c.liveRelaxed && (c.AccountURI != "" || sp.Exists)
	if !c.Relaxed {
		return c
	}
	switch {
	case !sp.Seen:
		c.RelaxedCause = RelaxUnknown
	case sp.Exists:
		c.RelaxedCause, c.RelaxedUntil = RelaxAccountSwitch, sp.Until
	default:
		c.RelaxedCause = RelaxPinRemoved
	}
	return c
}

// relaxedView: every resolver answers the relaxed form at <d>: at least
// one issue / issuewild entry of issuer, none pinned to an account
// (accounturi). A failed lookup or an unknown issuer is not relaxed.
func relaxedView(v resolverView, issuer string) bool {
	if issuer == "" || v.err != nil || len(v.vals) == 0 {
		return false
	}
	for _, vals := range v.vals {
		found := false
		for _, c := range toCAA(vals) {
			if !ours(c, issuer) {
				continue
			}
			if _, pinned := parseValue(c.Value).params["accounturi"]; pinned {
				return false
			}
			found = true
		}
		if !found {
			return false
		}
	}
	return true
}
