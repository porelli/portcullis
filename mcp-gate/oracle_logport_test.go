package main

// oracle_logport_test.go: mcp-gate's oracle for logport.go's logQuery and
// gate.go's retryAfter (Task 10). Two vectors:
//
//   - log_query: logQuery over a corpus of raw queries (every parameter
//     alone, repeated, unknown, escaped, malformed; cursors, from times
//     and limits at their bounds; seeded combinations) → the error text or
//     the cursor / from / limit. Go's map order picks the error text when
//     several parameters are wrong (design D3, M8): each case runs 2000
//     times and records every outcome seen, sorted;
//   - retry_after: retryAfter(d), the 429's Retry-After, over durations
//     around every whole second and the int64 ends.
//
// Ruling MG2; replayed by mcp-gate/tests/logport.rs.

import (
	"encoding/hex"
	"encoding/json"
	"math"
	"math/rand/v2"
	"net/url"
	"sort"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/portcullis/mcp-gate/internal/accesslog"
)

type lqBytes struct {
	Text *string `json:"text,omitempty"`
	Hex  *string `json:"hex,omitempty"`
}

func lqB(s string) lqBytes {
	if utf8.ValidString(s) {
		return lqBytes{Text: &s}
	}
	h := hex.EncodeToString([]byte(s))
	return lqBytes{Hex: &h}
}

func lqOutcome(raw string) map[string]any {
	cur, from, limit, err := logQuery(raw)
	if err != nil {
		return map[string]any{"err": err.Error()}
	}
	m := map[string]any{"limit": limit, "cursor": nil, "from": nil}
	if cur != nil {
		m["cursor"] = cur.String()
	}
	if !from.IsZero() {
		_, off := from.Zone()
		m["from"] = map[string]any{"unix": from.Unix(), "nsec": from.Nanosecond(), "offset": off}
	}
	return m
}

func TestOracleLogPort(t *testing.T) {
	seed := oracleSeed(t)
	rng := rand.New(rand.NewPCG(seed, 0x6c6f67706f7274))
	cur := accesslog.Cursor{Gen: "0123456789abcdef0123456789abcdef", Off: 1234, Time: 1790000000}.String()
	esc := url.QueryEscape
	pieces := []string{
		"limit=1", "limit=10000", "limit=10001", "limit=0", "limit=-1", "limit=+5", "limit=", "limit=x", "limit=01",
		"limit=1000", "limit=%31", "limit=9223372036854775808", "limit=1e3", "limit= 1",
		"from=2026-11-18T10:00:00Z", "from=" + esc("2026-11-18T10:00:00.5+01:00"), "from=2026-11-18T10:00:00.123456789Z",
		"from=2026-11-18", "from=2026-11-18T10:00:00", "from=", "from=x", "from=0001-01-01T00:00:00Z",
		"from=" + esc("0001-01-01T01:00:00+01:00"), "from=" + esc("2026-11-18T10:00:00+01:00"), "from=2026-11-18T10:00:00+01:00",
		"from=9999-12-31T23:59:59Z", "from=2026-11-18t10:00:00z", "from=2026-11-18T10:00:60Z",
		"cursor=" + cur, "cursor=", "cursor=***", "cursor=" + cur + "A", "cursor=" + accesslog.Cursor{}.String(),
		"cursor=" + esc(cur+"="), "since=x", "%zz", "a=1", "Limit=1", "LIMIT=1", "cursor%3D=1", "%6cimit=5",
		"from=x;y", "limit=1;", ";", "&", "&&limit=2&&", "=", "=x", "limit", "from", "cursor", "%ff=1", "\xff=1",
		"limit=1#frag", "limit=1&limit=1",
	}
	inputs := []string{""}
	inputs = append(inputs, pieces...)
	for _, a := range pieces {
		for _, b := range pieces {
			if rng.IntN(6) == 0 {
				inputs = append(inputs, a+"&"+b)
			}
		}
	}
	for i := 0; i < 500; i++ {
		var ps []string
		for k := 1 + rng.IntN(4); k > 0; k-- {
			ps = append(ps, pieces[rng.IntN(len(pieces))])
		}
		inputs = append(inputs, strings.Join(ps, "&"))
	}
	seen := map[string]bool{}
	var cases []map[string]any
	multi := 0
	for _, in := range inputs {
		if seen[in] {
			continue
		}
		seen[in] = true
		outs := map[string]map[string]any{}
		for range 2000 {
			o := lqOutcome(in)
			b, err := json.Marshal(o)
			if err != nil {
				t.Fatal(err)
			}
			outs[string(b)] = o
			if len(outs) == 1 && strings.Count(in, "&") == 0 {
				break // one parameter at most: no map order to explore
			}
		}
		keys := make([]string, 0, len(outs))
		for k := range outs {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var list []map[string]any
		for _, k := range keys {
			list = append(list, outs[k])
		}
		if len(list) > 1 {
			multi++
		}
		cases = append(cases, map[string]any{"query": lqB(in), "outcomes": list})
	}
	if multi < 20 {
		t.Fatalf("oracle: only %d map-order cases", multi)
	}
	writeVectors(t, "log_query.json.gz", map[string]any{"cases": cases})

	var ra []map[string]any
	ds := []time.Duration{math.MinInt64, -time.Hour, -1, 0, 1, time.Millisecond, 400 * time.Millisecond, 999999999, time.Second,
		time.Second + 1, 12 * time.Second, time.Minute, time.Minute + 1, time.Hour, math.MaxInt64, math.MaxInt64 - 1}
	for s := int64(0); s < 130; s++ {
		ds = append(ds, time.Duration(s)*time.Second-1, time.Duration(s)*time.Second, time.Duration(s)*time.Second+1)
	}
	for i := 0; i < 300; i++ {
		ds = append(ds, time.Duration(rng.Int64N(int64(2*time.Hour))), time.Duration(rng.Int64()))
	}
	for _, d := range ds {
		ra = append(ra, map[string]any{"d": int64(d), "header": retryAfter(d)})
	}
	writeVectors(t, "retry_after", map[string]any{"cases": ra})
}
