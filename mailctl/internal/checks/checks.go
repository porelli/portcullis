// Package checks is mailctl's deliverability checks (contract §19.8,
// GET /v1/checks): every 6 h and on refresh (one run at a time; a refresh
// within 60 s answers the last result). A run that couldn't reach Stalwart
// (the adapter starting before it after a host reboot) is retried sooner
// (Runner.Loop). No check ever dials port 25 of anyone: port25 reads
// Stalwart's queue only, and the certificate check dials mail's own
// listeners on portcullis-mail (10025 / 10465 / 10587 / 10993).
package checks

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"

	"github.com/portcullis/mailctl/internal/machines"
	"github.com/portcullis/mailctl/internal/stalwart"
	"github.com/portcullis/mailctl/internal/state"
)

// Severities.
const (
	OK      = "ok"
	Info    = "info"
	Warning = "warning"
	Problem = "problem"
)

// Check is one result. Title only on x- checks (contract §19.8).
type Check struct {
	ID       string   `json:"id"`
	Severity string   `json:"severity"`
	Title    string   `json:"title,omitempty"`
	Detail   string   `json:"detail"`
	Steps    []string `json:"steps"`
	// Reason: fcrdns_v4 / fcrdns_v6 when not ok, "missing" | "mismatch".
	Reason string `json:"reason,omitempty"`
	// outcome: the cert check's "pass" | "fail" (definite) | "unknown".
	outcome string
}

// Result is GET /v1/checks.
type Result struct {
	CheckedAt time.Time `json:"checked_at"`
	Checks    []Check   `json:"checks"`
	// unreached: a call to Stalwart or a dial to mail's listeners failed
	// to connect (the Loop retries soon).
	unreached bool
	probed    bool // the sender RCPT probe was asked
}

// Value is the metric value of a severity (1 ok / info, 0 otherwise).
func Value(sev string) float64 {
	if sev == OK || sev == Info {
		return 1
	}
	return 0
}

// Querier asks a DNS server one question (resolve.Query).
type Querier func(ctx context.Context, server, name string, qtype uint16, dnssec bool) (*dns.Msg, error)

// Config is what the checks need besides the document. Hostname and
// ClientIP are the accepted document's (Run fills them).
type Config struct {
	Hostname      string
	PublicIPv4    netip.Addr
	PublicIPv6    netip.Addr
	Resolvers     []string // the public resolvers
	LocalResolver string   // mail-resolver
	DQSKeyFile    string
	ClientIP      string // preserved | rewritten
	MailIP        string // mail's portcullis-mail address (the certificate check)
}

// Deps are the checks' inputs.
type Deps struct {
	C     *stalwart.Client
	M     *machines.Machines
	Store *state.Store
	Cfg   Config
	Now   func() time.Time
	DNS   Querier
	Dial  func(ctx context.Context, network, addr string) (net.Conn, error)
	Logf  func(string, ...any)

	unreached *atomic.Bool // the run's own (watched): Stalwart wasn't reachable
	// retry: a Loop retry of an unreached result. The sender RCPT probe
	// (two refused RCPTs each; Stalwart bans an address after
	// abuseBanRate, 35 a day) is asked only when the rest of the run
	// reached Stalwart or probeDue (last asked SenderProbeEvery ago or
	// more), else its last result, priorSender, is kept.
	retry       bool
	probeDue    bool
	priorSender *Check
}

// watched is d noting every failure to reach Stalwart: every call through
// C (stalwart.ErrNotConnected, the client's hook, so no call can miss it)
// and every Dial to mail's listeners. The reports are read through M's
// client: reportChecks notes their error.
func (d Deps) watched() Deps {
	d.unreached = &atomic.Bool{}
	mark := func(error) { d.unreached.Store(true) }
	if d.C != nil {
		d.C = d.C.OnNotConnected(mark)
	}
	dial := d.Dial
	if dial == nil {
		var nd net.Dialer
		dial = nd.DialContext
	}
	d.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := dial(ctx, network, addr)
		return c, d.note(err)
	}
	return d
}

// note records err when it says Stalwart couldn't be reached, and
// returns it.
func (d Deps) note(err error) error {
	if d.unreached != nil && unreachable(err) {
		d.unreached.Store(true)
	}
	return err
}

// unreachable: err is a failure to connect (refused, no route, the name
// not resolving yet, a connect timeout or a deadline before the connection
// opened), not an answer. An HTTP or JMAP error, a handshake error or a
// timeout once connected came from a running Stalwart: those are real
// results.
func unreachable(err error) bool {
	var op *net.OpError
	var dnsErr *net.DNSError
	return errors.Is(err, stalwart.ErrNotConnected) || (errors.As(err, &op) && op.Op == "dial") || errors.As(err, &dnsErr)
}

func (d Deps) now() time.Time {
	if d.Now != nil {
		return d.Now().UTC()
	}
	return time.Now().UTC()
}

// Run runs every check once.
func Run(ctx context.Context, d Deps) Result {
	ctx, cancel := context.WithTimeout(ctx, 100*time.Second)
	defer cancel()
	if d.unreached == nil {
		d = d.watched()
	}
	p := d.Store.Get()
	var want []string
	if p.Doc != nil {
		d.Cfg.Hostname, d.Cfg.ClientIP, want = p.Doc.MailHostname, p.Doc.ClientIP, p.Doc.TLS.SPKISHA256
	}
	var out []Check
	probed := false
	q, qerr := readQueue(ctx, d)
	out = append(out, port25(d, q, qerr, p))
	out = append(out, fcrdns(ctx, d, d.Cfg.PublicIPv4, false), fcrdns(ctx, d, d.Cfg.PublicIPv6, true))
	out = append(out, blocklist(ctx, d, p.Doc))
	out = append(out, certCheck(ctx, d, want))
	out = append(out, dkimChecks(ctx, d, p.Doc)...)
	out = append(out, reportChecks(ctx, d, p.Doc)...)
	out = append(out, clientIP(d))
	out = append(out, rateHeld(d, q, qerr, p.Doc)...)
	out = append(out, dane(ctx, d), spamRulesCheck(p), lookupsCheck(p))
	switch {
	case !d.retry || !d.unreached.Load() || d.probeDue:
		out = append(out, senderRcptCheck(ctx, d, p.Doc))
		probed = true
	case d.priorSender != nil:
		out = append(out, *d.priorSender)
	default:
		out = append(out, Check{ID: IDSenderRcpt, Title: titleSenderRcpt, Severity: Info,
			Detail: "not asked yet: the mail server wasn't reachable"})
	}
	for i := range out {
		if out[i].Steps == nil {
			out[i].Steps = []string{}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return Result{CheckedAt: d.now(), Checks: out, unreached: d.unreached.Load(), probed: probed}
}

// Runner caches the last result.
type Runner struct {
	D        Deps
	OnResult func(Result)

	mu      sync.Mutex    // the fields below; never held during a run
	running chan struct{} // closed when the run in flight ends (nil: none)
	last    *Result
	lastAt  time.Time
	lastGen int64     // the document generation the last run saw
	probeAt time.Time // when a run last asked the sender RCPT probe

	certMu    sync.Mutex
	certLast  string      // the last cert outcome
	certFails []time.Time // consecutive definite cert failures

	after    func(time.Duration) <-chan time.Time // time.After (tests)
	wakeOnce sync.Once
	wake     chan struct{} // a run ended (Loop: its result may change the schedule)
}

func (r *Runner) wakeCh() chan struct{} {
	r.wakeOnce.Do(func() { r.wake = make(chan struct{}, 1) })
	return r.wake
}

// CertDowngradeGap: MTA-STS enforce → testing needs two consecutive
// definite cert failures at least this far apart (security ruling).
const CertDowngradeGap = 15 * time.Minute

// CertState is the certificate check for the MTA-STS machine: ok and
// known. A definite pass is (true, true). An unknown result, or a failure
// not yet confirmed (two consecutive definite failures ≥ 15 min apart), is
// (false, false): it holds testing but never moves enforce back. Only the
// confirmed failure is (false, true).
func (r *Runner) CertState() (bool, bool) {
	r.certMu.Lock()
	defer r.certMu.Unlock()
	switch r.certLast {
	case "pass":
		return true, true
	case "fail":
		n := len(r.certFails)
		if n >= 2 && r.certFails[n-1].Sub(r.certFails[0]) >= CertDowngradeGap {
			return false, true
		}
	}
	return false, false
}

func (r *Runner) noteCert(res Result) {
	r.certMu.Lock()
	defer r.certMu.Unlock()
	for _, c := range res.Checks {
		if c.ID != "cert" {
			continue
		}
		switch c.outcome {
		case "pass":
			r.certFails = nil
		case "fail":
			// The first and the latest are all CertState needs (bounded
			// however often checks run).
			if len(r.certFails) == 2 {
				r.certFails[1] = res.CheckedAt
			} else {
				r.certFails = append(r.certFails, res.CheckedAt)
			}
		}
		r.certLast = c.outcome
	}
}

// RefreshWithin: a refresh within this answers the last result.
const RefreshWithin = 60 * time.Second

// Get answers the last result (running the first one), or a fresh run
// on refresh unless the last is younger than RefreshWithin and saw the
// current document. Single flight (final review L7): one run at a time,
// every caller waits for the run in flight instead of starting another,
// and no longer than its own context (then it gets the last result, with
// its checked_at; none yet: an empty one).
func (r *Runner) Get(ctx context.Context, refresh bool) Result {
	return r.get(ctx, refresh, false)
}

// get is Get; retry (the Loop's retries of an unreached result) runs even
// within RefreshWithin, without the sender probe (Deps.retry).
func (r *Runner) get(ctx context.Context, refresh, retry bool) Result {
	r.mu.Lock()
	gen := r.D.Store.Get().Generation
	if r.running == nil && r.last != nil && !retry && (!refresh || (r.D.now().Sub(r.lastAt) < RefreshWithin && gen == r.lastGen)) {
		res := *r.last
		r.mu.Unlock()
		return res
	}
	if r.running == nil {
		done := make(chan struct{})
		r.running = done
		// The run never inherits the request's cancellation (a client
		// hanging up mustn't turn checks into failures); Run has its own
		// timeout.
		d := r.D
		if retry {
			d.retry = true
			d.probeDue = r.probeAt.IsZero() || r.D.now().Sub(r.probeAt) >= SenderProbeEvery
			if r.last != nil {
				for _, c := range r.last.Checks {
					if c.ID == IDSenderRcpt {
						d.priorSender = &c
					}
				}
			}
		}
		wake := r.wakeCh()
		go func() {
			res := Run(context.WithoutCancel(ctx), d)
			r.noteCert(res)
			r.mu.Lock()
			r.last, r.lastAt, r.lastGen = &res, r.D.now(), gen
			if res.probed {
				r.probeAt = res.CheckedAt
			}
			r.running = nil
			r.mu.Unlock()
			// Before the waiters wake (OnResult must not call Get).
			if r.OnResult != nil {
				r.OnResult(res)
			}
			select {
			case wake <- struct{}{}:
			default:
			}
			close(done)
		}()
	}
	done := r.running
	r.mu.Unlock()
	select {
	case <-done:
	case <-ctx.Done():
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.last == nil {
		return Result{}
	}
	return *r.last
}

// Last is the last result's check by id (ok=false: none yet).
func (r *Runner) Last(id string) (Check, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.last == nil {
		return Check{}, false
	}
	for _, c := range r.last.Checks {
		if c.ID == id {
			return c, true
		}
	}
	return Check{}, false
}

// The Loop's retries of a result that couldn't reach Stalwart: RetryFirst,
// doubling up to RetryMax, RetryCount of them; then every RetrySlow while
// Stalwart stays unreachable (an unbound port or a firewalled listener
// mustn't mean a full run every few minutes for ever).
const (
	RetryFirst = 30 * time.Second
	RetryMax   = 5 * time.Minute
	RetryCount = 5
	RetrySlow  = 30 * time.Minute
)

// SenderProbeEvery: while retries stay unreached, the sender RCPT probe is
// still asked this often (its last result, a boot-time "couldn't be asked"
// or an old Problem, mustn't stand for ever).
const SenderProbeEvery = 6 * time.Hour

// retryWait is the wait after the n-th unreached result in a row (n = 0:
// a result that reached Stalwart, the period).
func retryWait(n int, every time.Duration) time.Duration {
	w := every
	switch {
	case n == 0:
	case n <= RetryCount:
		w = min(RetryFirst<<(n-1), RetryMax)
	default:
		w = RetrySlow
	}
	return min(w, every)
}

func (r *Runner) lastUnreached() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.last != nil && r.last.unreached
}

// Loop runs every period (the first run at once). At boot the adapter can
// start before Stalwart's listeners, and those results mustn't stand for
// 6 h: a result that couldn't reach Stalwart, the Loop's own or a
// refresh's, is retried sooner (retryWait) until a run reaches it, and a
// refresh that reaches it ends the retries. A run that reached Stalwart
// keeps its failures until the next period.
func (r *Runner) Loop(ctx context.Context, every time.Duration) {
	after := r.after
	if after == nil {
		after = time.After
	}
	wake := r.wakeCh()
	n := 0 // unreached results in a row
	for {
		if r.get(ctx, true, n > 0).unreached {
			n++
		} else {
			n = 0
		}
		tick := after(retryWait(n, every))
	wait:
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick:
				break wait
			case <-wake:
				// Another run (a refresh) ended: start or end the retries
				// when it changed whether Stalwart is reachable.
				if un := r.lastUnreached(); un != (n > 0) {
					n = 0
					if un {
						n = 1
					}
					tick = after(retryWait(n, every))
				}
			}
		}
	}
}

// query asks each server in turn; the first answer wins.
func query(ctx context.Context, d Deps, servers []string, name string, qtype uint16, dnssec bool) (*dns.Msg, error) {
	var last error
	for _, s := range servers {
		m, err := d.DNS(ctx, s, name, qtype, dnssec)
		if err == nil {
			return m, nil
		}
		last = err
	}
	if last == nil {
		last = errNoResolver
	}
	return nil, last
}

type errString string

func (e errString) Error() string { return string(e) }

const errNoResolver = errString("no resolver configured")

func joinMax(items []string, n int) string {
	if len(items) > n {
		return strings.Join(items[:n], ", ") + ", …"
	}
	return strings.Join(items, ", ")
}

const dnsTypeTXT = dns.TypeTXT

type dnsTXT = dns.TXT

// Catalog is the ids the adapter reports (GET /v1/provider checks): the
// neutral catalog's (contract §19.8; per-domain and per-account ids by
// their prefix) and its own x- ids.
var Catalog = []string{
	"port25", "fcrdns_v4", "fcrdns_v6", "blocklist", "cert", "dane", "client_ip",
	"dmarc_reports", "tlsrpt_reports", "dkim_selftest:", "dkim_stuck:", "rate_held:",
	IDSpamRules, IDExternalLookups, IDSenderRcpt,
}

// neutral are the contract's fixed ids, prefixes ending in ":".
var neutral = []string{
	"port25", "fcrdns_v4", "fcrdns_v6", "blocklist", "cert", "dane", "client_ip", "dmarc_reports", "tlsrpt_reports",
	"records:", "dkim_selftest:", "dkim_stuck:", "dkim_manual:", "rate_held:",
}

var reXID = regexp.MustCompile(`^x-[a-z0-9_]{1,40}$`)

// InCatalog: id is one the contract allows (a neutral id, a prefixed one
// with a non-empty suffix, or x-[a-z0-9_]{1,40}).
func InCatalog(id string) bool {
	for _, n := range neutral {
		if strings.HasSuffix(n, ":") {
			if rest, ok := strings.CutPrefix(id, n); ok && rest != "" {
				return true
			}
		} else if id == n {
			return true
		}
	}
	return reXID.MatchString(id)
}
