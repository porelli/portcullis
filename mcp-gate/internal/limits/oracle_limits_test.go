package limits

// oracle_limits_test.go: mcp-gate's oracle for limits.go and
// x/time/rate v0.16.0 (Task 10). Two vectors:
//
//   - limits_seq: event sequences against Limiter (Allow, AllowConfirm,
//     AllowMint, size) under an injected clock, with the limits changed
//     mid-sequence (the file followed at once, non-positive values
//     replaced by the defaults): every answer and Retry-After duration;
//   - rate_limiter: rate.Limiter on its own (NewLimiter, ReserveN,
//     DelayFrom, CancelAt, AllowN, SetLimitAt, SetBurstAt, TokensAt) at
//     explicit times, the zero `last` of a fresh limiter included, Inf and
//     non-positive limits, times going backwards: every answer, tokens as
//     float64 bits.
//
// Ruling MG2; replayed by mcp-gate/tests/limits.rs. Times are nanoseconds
// from the scenario's base (Unix nanoseconds in the vector).

import (
	"fmt"
	"math"
	"math/rand/v2"
	"testing"
	"time"

	"golang.org/x/time/rate"

	"github.com/portcullis/mcp-gate/internal/config"
)

type limOp map[string]any

type limScenario struct {
	Name   string         `json:"name"`
	BaseNS int64          `json:"base_ns"`
	Limits map[string]int `json:"limits"`
	Ops    []limOp        `json:"ops"`
}

func limitsMap(c config.Limits) map[string]int {
	return map[string]int{
		"resource_rpm": c.ResourceRPM, "resource_burst": c.ResourceBurst, "person_rpm": c.PersonRPM,
		"tool_calls_rpm": c.ToolCallsRPM, "confirmations_per_hour": c.ConfirmationsPerHour,
		"mints_per_minute": c.MintsPerMinute,
	}
}

// limRun drives one scenario: ops without results in, with results out.
type limRun struct {
	base time.Time
	now  time.Time
	cur  config.Limits
	l    *Limiter
	ops  []limOp
}

func newLimRun(base time.Time, c config.Limits) *limRun {
	r := &limRun{base: base, now: base, cur: c}
	r.l = New(func() config.Limits { return r.cur }, func() time.Time { return r.now })
	return r
}

func (r *limRun) allow(user, res string, call bool) {
	ok, wait := r.l.Allow(user, res, call)
	r.ops = append(r.ops, limOp{"op": "allow", "user": user, "res": res, "call": call, "ok": ok, "wait_ns": int64(wait)})
}

func (r *limRun) confirm(user string) {
	r.ops = append(r.ops, limOp{"op": "confirm", "user": user, "ok": r.l.AllowConfirm(user)})
}

func (r *limRun) mint(user string) {
	r.ops = append(r.ops, limOp{"op": "mint", "user": user, "ok": r.l.AllowMint(user)})
}

func (r *limRun) advance(d time.Duration) {
	r.now = r.now.Add(d)
	r.ops = append(r.ops, limOp{"op": "advance", "ns": int64(d)})
}

func (r *limRun) setLimits(c config.Limits) {
	r.cur = c
	r.ops = append(r.ops, limOp{"op": "limits", "limits": limitsMap(c)})
}

func (r *limRun) size() {
	r.ops = append(r.ops, limOp{"op": "size", "n": r.l.size()})
}

func (r *limRun) scenario(name string, first config.Limits) limScenario {
	return limScenario{Name: name, BaseNS: r.base.UnixNano(), Limits: limitsMap(first), Ops: r.ops}
}

func TestOracleLimits(t *testing.T) {
	seed := oracleSeed(t)
	rng := rand.New(rand.NewPCG(seed, 0x6c696d697473))
	base := time.Date(2026, 11, 5, 10, 0, 0, 0, time.UTC)
	const res = "https://gitea.example.com/mcp"
	var out []limScenario

	// The Go tests' shapes.
	{
		r := newLimRun(base, Defaults)
		for i := 0; i < 120; i++ {
			r.allow("alice", res, false)
			r.advance(400 * time.Millisecond)
		}
		r.allow("alice", res, false)
		r.allow("bob", res, false)
		r.allow("alice", "https://grafana.example.com/mcp", false)
		r.advance(12 * time.Second)
		r.allow("alice", res, false)
		r.advance(time.Nanosecond)
		r.allow("alice", res, false)
		out = append(out, r.scenario("resource_per_minute", Defaults))
	}
	{
		r := newLimRun(base, Defaults)
		for i := 0; i < 32; i++ {
			r.allow("alice", res, false)
		}
		r.advance(499 * time.Millisecond)
		r.allow("alice", res, false)
		r.advance(time.Millisecond)
		r.allow("alice", res, false)
		r.allow("alice", res, false)
		r.advance(333333333 * time.Nanosecond)
		r.allow("alice", res, false)
		out = append(out, r.scenario("burst", Defaults))
	}
	{
		r := newLimRun(base, Defaults)
		for i := 0; i < 61; i++ {
			r.allow("alice", res, true)
			r.advance(500 * time.Millisecond)
		}
		r.allow("alice", res, false)
		r.allow("alice", res, true)
		out = append(out, r.scenario("tool_calls_per_minute", Defaults))
	}
	{
		r := newLimRun(base, Defaults)
		for i := 0; i < 601; i++ {
			r.allow("alice", fmt.Sprintf("https://app%d.example.com/mcp", i%5), false)
			r.advance(80 * time.Millisecond)
		}
		r.allow("alice", "https://app9.example.com/mcp", false)
		r.allow("bob", "https://app9.example.com/mcp", false)
		out = append(out, r.scenario("person_across_resources", Defaults))
	}
	{
		lim := Defaults
		lim.PersonRPM = 5
		r := newLimRun(base, lim)
		for i := 0; i < 20; i++ {
			r.allow("alice", res, true)
		}
		r.advance(61 * time.Second)
		for i := 0; i < 6; i++ {
			r.allow("alice", res, true)
		}
		out = append(out, r.scenario("refusal_consumes_nothing", lim))
	}
	{
		r := newLimRun(base, Defaults)
		for i := 0; i < 11; i++ {
			r.confirm("alice")
			r.advance(time.Minute)
		}
		r.confirm("bob")
		r.advance(50 * time.Minute)
		r.confirm("alice")
		r.advance(time.Minute)
		r.confirm("alice")
		for i := 0; i < 11; i++ {
			r.mint("alice")
		}
		r.advance(time.Minute)
		r.mint("alice")
		r.advance(time.Nanosecond)
		r.mint("alice")
		out = append(out, r.scenario("confirm_and_mint", Defaults))
	}
	{
		r := newLimRun(time.Unix(0, 0), Defaults)
		for i := 0; i < 10; i++ {
			r.allow("alice", res, true)
			r.advance(time.Second)
		}
		lower := Defaults
		lower.ToolCallsRPM = 10
		r.setLimits(lower)
		r.allow("alice", res, true)
		r.allow("alice", res, false)
		// The burst bucket follows the file: rate and burst change.
		b := lower
		b.ResourceRPM, b.ResourceBurst = 6, 2
		r.setLimits(b)
		for i := 0; i < 4; i++ {
			r.allow("alice", res, false)
		}
		r.advance(10 * time.Second)
		r.allow("alice", res, false)
		// Non-positive values are the defaults.
		var zero config.Limits
		zero.ResourceRPM, zero.PersonRPM, zero.MintsPerMinute = -1, 0, -7
		r.setLimits(zero)
		r.allow("alice", res, true)
		r.mint("alice")
		r.confirm("alice")
		out = append(out, r.scenario("limits_follow_the_file", Defaults))
	}
	{
		r := newLimRun(base, Defaults)
		for i := 0; i < 50; i++ {
			u := fmt.Sprintf("u%d", i)
			r.allow(u, res, true)
			r.confirm(u)
		}
		r.size()
		r.advance(59 * time.Second)
		r.allow("alice", res, false)
		r.size()
		r.advance(2 * time.Hour)
		r.allow("alice", res, false)
		r.size()
		r.advance(65 * time.Minute)
		r.mint("bob")
		r.size()
		r.advance(time.Minute)
		r.mint("bob")
		r.size()
		out = append(out, r.scenario("sweep_forgets_idle", Defaults))
	}

	// Seeded sequences: small limits so every window refuses, several
	// people and resources, jumps of every size, the file changing.
	small := func() config.Limits {
		c := Defaults
		c.ResourceRPM = 1 + rng.IntN(12)
		c.ResourceBurst = 1 + rng.IntN(6)
		c.PersonRPM = 1 + rng.IntN(20)
		c.ToolCallsRPM = 1 + rng.IntN(8)
		c.ConfirmationsPerHour = 1 + rng.IntN(4)
		c.MintsPerMinute = 1 + rng.IntN(4)
		if rng.IntN(8) == 0 {
			c.ResourceBurst = 0
		}
		return c
	}
	users := []string{"alice", "bob", "carol"}
	resources := []string{"https://a.example.com/mcp", "https://b.example.com/mcp", "https://c.example.com/mcp"}
	for s := 0; s < 60; s++ {
		first := small()
		r := newLimRun(base.Add(time.Duration(rng.Int64N(int64(1000*time.Hour)))), first)
		n := 50 + rng.IntN(250)
		for i := 0; i < n; i++ {
			switch k := rng.IntN(100); {
			case k < 60:
				r.allow(users[rng.IntN(len(users))], resources[rng.IntN(len(resources))], rng.IntN(3) == 0)
			case k < 66:
				r.confirm(users[rng.IntN(len(users))])
			case k < 72:
				r.mint(users[rng.IntN(len(users))])
			case k < 95:
				var d time.Duration
				switch rng.IntN(5) {
				case 0:
					d = time.Duration(rng.Int64N(int64(time.Millisecond)))
				case 1:
					d = time.Duration(rng.Int64N(int64(2 * time.Second)))
				case 2:
					d = time.Duration(rng.Int64N(int64(70 * time.Second)))
				case 3:
					d = time.Duration(rng.Int64N(int64(2 * time.Hour)))
				default:
					d = time.Duration(1 + rng.IntN(3))
				}
				r.advance(d)
			case k < 98:
				r.setLimits(small())
			default:
				r.size()
			}
		}
		out = append(out, r.scenario(fmt.Sprintf("seeded_%d", s), first))
	}
	writeVectors(t, "limits_seq.json.gz", map[string]any{"scenarios": out})

	writeVectors(t, "rate_limiter.json.gz", map[string]any{"scenarios": rateScenarios(rng)})
}

func f64bits(f float64) string { return fmt.Sprintf("%016x", math.Float64bits(f)) }

type rateScenario struct {
	Name   string  `json:"name"`
	BaseNS int64   `json:"base_ns"`
	Limit  string  `json:"limit"` // float64 bits
	Burst  int     `json:"burst"`
	Ops    []limOp `json:"ops"`
}

type rateRun struct {
	base time.Time
	lim  *rate.Limiter
	res  []*rate.Reservation
	ops  []limOp
}

func (r *rateRun) at(ns int64) time.Time { return r.base.Add(time.Duration(ns)) }

func (r *rateRun) reserve(ns int64, n int) {
	v := r.lim.ReserveN(r.at(ns), n)
	r.res = append(r.res, v)
	r.ops = append(r.ops, limOp{"op": "reserve", "t": ns, "n": n, "ok": v.OK(), "delay_ns": int64(v.DelayFrom(r.at(ns)))})
}

func (r *rateRun) delay(id int, ns int64) {
	r.ops = append(r.ops, limOp{"op": "delay", "id": id, "t": ns, "delay_ns": int64(r.res[id].DelayFrom(r.at(ns)))})
}

func (r *rateRun) cancel(id int, ns int64) {
	r.res[id].CancelAt(r.at(ns))
	r.ops = append(r.ops, limOp{"op": "cancel", "id": id, "t": ns})
}

func (r *rateRun) allow(ns int64, n int) {
	r.ops = append(r.ops, limOp{"op": "allow", "t": ns, "n": n, "ok": r.lim.AllowN(r.at(ns), n)})
}

func (r *rateRun) setLimit(ns int64, l float64) {
	r.lim.SetLimitAt(r.at(ns), rate.Limit(l))
	r.ops = append(r.ops, limOp{"op": "set_limit", "t": ns, "limit": f64bits(l)})
}

func (r *rateRun) setBurst(ns int64, b int) {
	r.lim.SetBurstAt(r.at(ns), b)
	r.ops = append(r.ops, limOp{"op": "set_burst", "t": ns, "burst": b})
}

func (r *rateRun) tokens(ns int64) {
	r.ops = append(r.ops, limOp{"op": "tokens", "t": ns, "tokens": f64bits(r.lim.TokensAt(r.at(ns))),
		"limit": f64bits(float64(r.lim.Limit())), "burst": r.lim.Burst()})
}

func rateScenarios(rng *rand.Rand) []rateScenario {
	base := time.Date(2026, 11, 5, 10, 0, 0, 0, time.UTC)
	var out []rateScenario
	limits := []float64{2, 0.5, 120.0 / 60, 1.0 / 60, 1e-9, 1e-300, 0, -1, math.MaxFloat64, 1e300, 50, 7.0 / 3}
	for li, l := range limits {
		for _, burst := range []int{0, 1, 3, 30} {
			for _, fresh := range []bool{false, true} {
				r := &rateRun{base: base, lim: rate.NewLimiter(rate.Limit(l), burst)}
				if !fresh {
					r.setBurst(0, burst)
				}
				ns := int64(0)
				r.tokens(ns)
				for i := 0; i < burst+2; i++ {
					r.reserve(ns, 1)
				}
				r.reserve(ns, burst+1)
				r.reserve(ns, 0)
				r.tokens(ns)
				ns += int64(300 * time.Millisecond)
				r.allow(ns, 1)
				r.tokens(ns)
				if len(r.res) > 0 {
					r.delay(len(r.res)-1, ns)
					r.cancel(len(r.res)-1, ns)
					r.cancel(len(r.res)-1, ns)
				}
				r.tokens(ns)
				r.tokens(ns - int64(time.Hour)) // before last
				ns += int64(time.Minute)
				r.tokens(ns)
				out = append(out, rateScenario{Name: fmt.Sprintf("grid_%d_%d_%v", li, burst, fresh), BaseNS: base.UnixNano(),
					Limit: f64bits(l), Burst: burst, Ops: r.ops})
			}
		}
	}
	for s := 0; s < 150; s++ {
		l := limits[rng.IntN(len(limits))]
		if rng.IntN(3) == 0 {
			l = rng.Float64() * 10
		}
		burst := rng.IntN(8)
		r := &rateRun{base: base, lim: rate.NewLimiter(rate.Limit(l), burst)}
		if rng.IntN(2) == 0 {
			r.setBurst(0, burst)
		}
		ns := int64(0)
		for i := 0; i < 20+rng.IntN(60); i++ {
			switch k := rng.IntN(100); {
			case k < 35:
				r.reserve(ns, rng.IntN(4))
			case k < 45 && len(r.res) > 0:
				r.cancel(rng.IntN(len(r.res)), ns+rng.Int64N(int64(3*time.Second))-int64(time.Second))
			case k < 50 && len(r.res) > 0:
				r.delay(rng.IntN(len(r.res)), ns)
			case k < 62:
				r.allow(ns, rng.IntN(3))
			case k < 66:
				nl := limits[rng.IntN(len(limits))]
				if rng.IntN(2) == 0 {
					nl = rng.Float64() * 5
				}
				r.setLimit(ns, nl)
			case k < 70:
				r.setBurst(ns, rng.IntN(8))
			case k < 80:
				r.tokens(ns)
			default:
				switch rng.IntN(4) {
				case 0:
					ns -= rng.Int64N(int64(time.Second))
				case 1:
					ns += rng.Int64N(int64(time.Millisecond))
				default:
					ns += rng.Int64N(int64(3 * time.Second))
				}
			}
		}
		r.tokens(ns)
		out = append(out, rateScenario{Name: fmt.Sprintf("seeded_%d", s), BaseNS: base.UnixNano(), Limit: f64bits(l), Burst: burst, Ops: r.ops})
	}
	return out
}
