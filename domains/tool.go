package main

// One-shot subcommands of the domains image (contract §12.1):
//
//	domains dns plan|apply [--wait auto [--wait-max <dur>]|<dur>] [--settle [--settle-after <unix>]]|ttl|check|dnssec-enable
//	    the main domain's DNS plan, run by ./portcullis as the compose
//	    service dns-tool (egress only, no volumes, no environment). Input:
//	    one JSON object on stdin (≤ 64 KiB; ≤ 256 KiB with "mail", the
//	    mail set's records) — the provider credentials only ever
//	    arrive there. Output: the plan JSON on stdout. Exit 0 ok; 1 check
//	    found a problem / apply --wait ended before every applied set was
//	    visible (or, --settle, before the old records' caches expired: the
//	    records were written either way, see wait.go); 2 usage or input; 3 provider or lookup failure (the
//	    message on stderr, redacted).
//	domains mail-cert [--next-key | --switch-key]
//	    the mail certificate for MAIL_HOSTNAME (mailcert.go), run as the
//	    compose tools service mail-cert.
//	domains traefik-account-uri <acme.json>
//	    prints exactly Traefik's ACME account URI (the file holds private
//	    keys: nothing else of it is ever printed).
//	domains report --main --json
//	    {"main": <plan>, "domains": {"<name>": <plan>}} from the running
//	    service's loopback API (./portcullis status).

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/portcullis/domains/internal/dnsplan"
	"github.com/portcullis/domains/internal/dnssec"
)

// toolInput is the dns tool's stdin (F7: every key snake_case, unknown
// keys refused).
type toolInput struct {
	Name        string            `json:"name"`
	Provider    string            `json:"provider"`
	Credentials map[string]string `json:"credentials"`
	IPv4        string            `json:"ipv4"`
	IPv6        string            `json:"ipv6"`
	CAServer    string            `json:"ca_server"`
	CAA         struct {
		Enabled    bool   `json:"enabled"`
		Issuer     string `json:"issuer"`
		AccountURI string `json:"account_uri"`
		IODEF      string `json:"iodef"`
	} `json:"caa"`
	NoMail bool     `json:"nomail"`
	Sets   []string `json:"sets"`
	// MailFrom: ALERT_SMTP_FROM; drops the nomail recommendation as the
	// service does (F15d).
	MailFrom string `json:"mail_from"`
	// Mail: the wired provider's set for the main domain (hub mail
	// dns-main, contract §19.7: no record at MAIL_HOSTNAME); [] = mail off
	// (its records go). The tool adds core's own (the HELO SPF and, while
	// the main zone is secure, the TLSA). Applied only with it present.
	Mail *[]dnsplan.MailRecord `json:"mail"`
	// MailTLSA: the SPKIs `domains mail-tlsa status` says to publish (1–2,
	// 64 lowercase hex), with mail only.
	MailTLSA []string `json:"mail_tlsa,omitempty"`
	// MailRules: the shared rules' inputs for the main domain's provider
	// set (the Hub's dns-main answer): required with a non-empty mail set,
	// so core judges it too (M6, spec §10.2).
	MailRules *struct {
		RelayInclude string `json:"relay_include"`
		DMARCFloor   string `json:"dmarc_floor"`
		Draining     bool   `json:"draining"`
	} `json:"mail_rules,omitempty"`
	// MailHostname: MAIL_HOSTNAME, required with mail; alone (mail on, no
	// records yet) it makes the address set own the host's A / AAAA:
	// its HELO SPF and TLSA are the set's, removed when the set is empty or
	// the host changed (never derived from the MX target).
	MailHostname string `json:"mail_hostname"`
	// MailFormerHosts: earlier MAIL_HOSTNAMEs the CLI recorded when the
	// host changed (secrets/mail/former-hostnames): only these may be
	// adopted as a former host, whose HELO SPF and TLSA the set then
	// removes (final review L7: never a host merely shaped like one).
	MailFormerHosts []string `json:"mail_former_hosts,omitempty"`
	// MailDKIMWritten: the <selector>._domainkey.<name> names the CLI
	// recorded as written (secrets/mail/dkim-written): only these are
	// removed when stale; a foreign DKIM record stays.
	MailDKIMWritten []string `json:"mail_dkim_written,omitempty"`
}

// toolInputMax bounds stdin; toolInputMailMax with the mail set.
const (
	toolInputMax     = 64 << 10
	toolInputMailMax = 256 << 10
)

// Tool exit codes.
const (
	exitOK      = 0
	exitProblem = 1
	exitUsage   = 2
	exitFailure = 3
)

// toolPollEvery: apply --wait re-checks the public view this often.
var toolPollEvery = 10 * time.Second

// toolEnv is what the tool reads from its surroundings (tests set it).
type toolEnv struct {
	stdin          io.Reader
	stdout, stderr io.Writer
	resolvers      []string
	// mainSecure: the main zone's DNSSEC state is secure (nil =
	// dnssec.Check through resolvers; tests replace it).
	mainSecure func(ctx context.Context, name string) bool
	// mail-cert only ("" / 0 = the defaults in mailcert.go): its volumes,
	// lego's HTTP client (tests: Pebble's TLS) and its waits.
	acmeDir, tlsDir           string
	acmeHTTPClient            *http.Client
	caaWait, caaPoll          time.Duration
	propTimeout, propInterval time.Duration
}

// secure: the main zone's DNSSEC chain is secure right now.
func (e toolEnv) secure(ctx context.Context, name string) bool {
	if e.mainSecure != nil {
		return e.mainSecure(ctx, name)
	}
	return dnssec.Check(ctx, e.resolvers, name).State == dnssec.Secure
}

func resolversFromEnv() []string {
	var out []string
	for _, r := range strings.Split(env("DOMAINS_RESOLVERS", "1.1.1.1:53,8.8.8.8:53"), ",") {
		if r = strings.TrimSpace(r); r != "" {
			out = append(out, r)
		}
	}
	return out
}

// runDNSTool is `domains dns <args>`.
func runDNSTool(args []string, e toolEnv) int {
	usage := func(msg string) int {
		fmt.Fprintf(e.stderr, "domains dns: %s\nusage: domains dns plan|apply [--wait auto [--wait-max <duration>]|<duration>] [--settle [--settle-after <unix>]]|ttl|check|dnssec-enable  (input: one JSON object on stdin)\n", msg)
		return exitUsage
	}
	if len(args) == 0 {
		return usage("missing subcommand")
	}
	sub, rest := args[0], args[1:]
	var wait waitOpts
	switch sub {
	case "plan", "check", "dnssec-enable", "ttl":
		if len(rest) > 0 {
			return usage("unexpected argument " + rest[0])
		}
	case "apply":
		for len(rest) > 0 {
			switch {
			case rest[0] == "--settle":
				wait.settle, rest = true, rest[1:]
			case rest[0] == "--settle-after" && len(rest) >= 2:
				n, err := strconv.ParseInt(rest[1], 10, 64)
				if err != nil || n <= 0 {
					return usage("--settle-after needs a Unix time")
				}
				wait.settleAfter, rest = n, rest[2:]
			case rest[0] == "--wait" && len(rest) >= 2:
				if rest[1] == "auto" {
					wait.auto, wait.fixed = true, 0
				} else {
					d, err := time.ParseDuration(rest[1])
					if err != nil || d <= 0 {
						return usage("--wait needs auto or a duration (e.g. 5m)")
					}
					wait.auto, wait.fixed = false, d
				}
				rest = rest[2:]
			case rest[0] == "--wait-max" && len(rest) >= 2:
				d, err := time.ParseDuration(rest[1])
				if err != nil || d <= 0 || d > waitCap {
					return usage("--wait-max needs a duration up to " + waitCap.String())
				}
				wait.max, rest = d, rest[2:]
			default:
				return usage("unexpected argument " + rest[0])
			}
		}
		if wait.settle && !wait.on() {
			return usage("--settle needs --wait")
		}
		if wait.settleAfter > 0 && !wait.settle {
			return usage("--settle-after needs --settle")
		}
		// A settle wait is a safety step: never shortened.
		if wait.max > 0 && (!wait.auto || wait.settle) {
			return usage("--wait-max needs --wait auto and no --settle")
		}
	default:
		return usage("unknown subcommand " + sub)
	}
	in, err := readToolInput(e.stdin)
	if err != nil {
		return usage(err.Error())
	}
	fail := func(code int, err error) int {
		fmt.Fprintf(e.stderr, "domains dns %s: %s\n", sub, redact(err.Error(), in.Credentials))
		return code
	}
	spec, err := in.spec()
	if err != nil {
		return fail(exitUsage, err)
	}
	if sub == "check" && len(in.Credentials) > 0 {
		return fail(exitUsage, errors.New("check takes no credentials"))
	}
	if (sub == "apply" || sub == "dnssec-enable" || sub == "ttl") && in.Provider == "" {
		return fail(exitUsage, errors.New(sub+" needs a provider and its credentials"))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute+wait.ctxBudget())
	defer cancel()
	if len(spec.Mail) > 0 {
		// Core's records at MAIL_HOSTNAME (contract §19.3): the HELO SPF,
		// and the TLSA only while the main zone is secure (any other state,
		// no known state or a failed check withholds it: the mail set then
		// removes a published one).
		spec.Mail = append(spec.Mail, dnsplan.CoreMailRecords(spec.MailHost, in.MailTLSA, e.secure(ctx, spec.Name))...)
		if err := dnsplan.ValidateMainMail(spec.Name, spec.MailHost, spec.Mail); err != nil {
			return fail(exitUsage, fmt.Errorf("mail: %w", err))
		}
	}
	base := dnsplan.Input{Spec: spec, ProviderName: in.Provider, Resolvers: e.resolvers}
	write := base
	if sub != "check" && in.Provider != "" {
		if err := validateCredentials(in.Provider, in.Credentials); err != nil {
			return fail(exitUsage, err)
		}
		d := &Domain{Name: spec.Name, Provider: in.Provider, Credentials: in.Credentials}
		p, err := buildProvider(d)
		if err != nil {
			return fail(exitFailure, err)
		}
		r, can, err := buildDNSSEC(d)
		if err != nil {
			return fail(exitFailure, err)
		}
		write.Provider, write.DNSSEC, write.CanSign, write.NoWrite = p, r, can, noWrite(in.Provider)
		if z, err := toolZone(ctx, p, spec.Name, e.resolvers); err == nil {
			write.Zone = z
		} else if sub == "apply" || sub == "ttl" {
			return fail(exitFailure, err)
		}
	}
	build := func(in2 dnsplan.Input) dnsplan.Plan {
		in2.Now = time.Now()
		return dropNoMailFor(dnsplan.Build(ctx, in2), in.MailFrom)
	}
	switch sub {
	case "plan":
		return printPlan(e, build(write), exitOK)
	case "ttl":
		// How long caches may hold the sets' current records (read before
		// a write: the shell saves it before the relax, contract §12.1).
		if err := checkSets(in.Sets); err != nil {
			return fail(exitUsage, err)
		}
		// Fail closed (I7): a TTL nobody reports can't be a settle point.
		cur, err := dnsplan.Stored(ctx, write.Provider, write.Zone, spec, in.Sets)
		if err != nil {
			return fail(exitFailure, fmt.Errorf("reading the records of %s failed (nothing changed): %w", spec.Name, err))
		}
		auth := toolAuthServers(ctx, e.resolvers, write.Zone)
		eff, unknown := effectiveTTLs(ctx, cur, auth)
		if len(unknown) > 0 {
			return fail(exitFailure, unknownTTLError(spec.Name, in.Provider, unknown))
		}
		relaxed := false
		if contains(in.Sets, dnsplan.SetCAA) && spec.Issuer != "" {
			if relaxed, err = dnsplan.Relaxed(ctx, write.Provider, write.Zone, spec.Name, spec.Issuer); err != nil {
				return fail(exitFailure, fmt.Errorf("reading the CAA of %s failed (nothing changed): %w", spec.Name, err))
			}
		}
		return printJSON(e, struct {
			TTL     int  `json:"ttl"`
			Relaxed bool `json:"caa_relaxed"`
		}{secs(ttlBound(eff, nil, 0)), relaxed}, exitOK)
	case "check":
		pl := build(base)
		code := exitOK
		if planHasProblem(pl) {
			code = exitProblem
		}
		// M23: the CA wouldn't issue: how long caches may hold the CAA at
		// the name (what its authoritative servers serve), for the flip's
		// refusal ("wait its TTL after removing it").
		if contains(in.Sets, dnsplan.SetCAA) && !pl.CAA.WouldIssue {
			if zone, err := dnssec.FindZone(ctx, e.resolvers, spec.Name); err == nil {
				if ttl, ok := dnsplan.ServedTTL(ctx, toolAuthServers(ctx, e.resolvers, zone), spec.Name, "CAA"); ok {
					t := secs(ttl)
					return printJSON(e, checkOutput{Plan: pl, CAATTL: &t}, code)
				}
			}
		}
		return printPlan(e, pl, code)
	case "dnssec-enable":
		signer, ok := write.DNSSEC.(dnssec.Signer)
		if !ok {
			return fail(exitFailure, fmt.Errorf("%s can't sign the zone through its API", in.Provider))
		}
		zone, err := dnssec.FindZone(ctx, e.resolvers, spec.Name)
		if err != nil {
			return fail(exitFailure, fmt.Errorf("finding the DNS zone of %s: %w", spec.Name, err))
		}
		if err := signer.EnableDNSSEC(ctx, zone); err != nil {
			return fail(exitFailure, err)
		}
		return printPlan(e, build(write), exitOK)
	}
	// apply
	if err := checkSets(in.Sets); err != nil {
		return fail(exitUsage, err)
	}
	if contains(in.Sets, dnsplan.SetMail) && in.Mail == nil {
		return fail(exitUsage, errors.New(`the mail set needs its records ("mail": [...], [] turns mail off)`))
	}
	// The RRsets as the provider stores them before and after the write,
	// and as the authoritative servers serve them: their TTLs bound the
	// wait. A failed read assumes the worst (the whole cap).
	var before map[string]dnsplan.RRset
	var readErr error
	var auth []string
	var beforeTTL map[string]time.Duration
	if wait.on() {
		auth = toolAuthServers(ctx, e.resolvers, write.Zone)
		before, readErr = dnsplan.Stored(ctx, write.Provider, write.Zone, spec, in.Sets)
		var unknown []string
		beforeTTL, unknown = effectiveTTLs(ctx, before, auth)
		// --settle fails closed before the write (I7): its settle point is
		// saved and trusted by every rerun, so it must never be a guess.
		if wait.settle && readErr != nil {
			return fail(exitFailure, fmt.Errorf("reading the records of %s before the write failed (nothing changed): %w", spec.Name, readErr))
		}
		if wait.settle && len(unknown) > 0 {
			return fail(exitFailure, unknownTTLError(spec.Name, in.Provider, unknown))
		}
	}
	if _, _, err := dnsplan.Apply(ctx, write, in.Sets); err != nil {
		return fail(exitFailure, err)
	}
	if !wait.on() {
		return printPlan(e, build(write), exitOK)
	}
	writtenAt := toolNow()
	after, err := dnsplan.Stored(ctx, write.Provider, write.Zone, spec, in.Sets)
	afterTTL, _ := effectiveTTLs(ctx, after, auth)
	ttl := ttlBound(beforeTTL, afterTTL, dnsplan.NegativeTTL(ctx, auth, e.resolvers, write.Zone))
	// A guess only sets how long a plain wait lasts; under --settle the
	// old records' TTL (read before) is what counts.
	if (readErr != nil || err != nil) && !wait.settle {
		ttl = max(ttl, unknownTTL)
	}
	changed := readErr != nil || err != nil || !sameRRsets(before, after)
	if skipsPublicWait(in.Provider, wait) {
		// One round of checks, no wait: the public view of this provider's
		// zone never comes (the outcome is the cap's, "not yet stable").
		fmt.Fprintf(e.stderr, "domains dns apply: provider %s's zone is never served to the public DNS (a test build's provider): one check, no wait\n", in.Provider)
		wait.max = time.Nanosecond
	}
	fmt.Fprintln(e.stderr, progressMessage(wait, ttl, e.resolvers, writtenAt, changed))
	// The polls are read-only (public view); the plan printed at the end is
	// built with the provider, like apply's own (can_write, fix: auto).
	rep, ok := waitApplied(ctx, e, build, base, in.Sets, wait, ttl, writtenAt, changed)
	code := exitOK
	if !ok {
		fmt.Fprintln(e.stderr, waitMessage(rep, wait.settle))
		code = exitProblem
	}
	return printJSON(e, applyOutput{Plan: build(write), Wait: rep}, code)
}

// checkOutput is check's stdout: the plan, plus caa_ttl (seconds) when the
// CA wouldn't issue and the CAA at the name has a served TTL.
type checkOutput struct {
	dnsplan.Plan
	CAATTL *int `json:"caa_ttl,omitempty"`
}

// unknownTTLError: --settle / ttl refuse a TTL nobody reports.
func unknownTTLError(name, provider string, keys []string) error {
	return fmt.Errorf("can't tell how long caches hold %s of %s: %s reports no TTL (0 or 1: \"auto\" / the zone default) and no nameserver serves it — set an explicit TTL at %s (nothing changed)",
		strings.Join(keys, ", "), name, provider, provider)
}

// checkSets: apply and ttl need known sets.
func checkSets(sets []string) error {
	if len(sets) == 0 {
		return errors.New("needs sets (" + strings.Join(dnsplan.Sets, ", ") + ")")
	}
	for _, s := range sets {
		if !contains(dnsplan.Sets, s) {
			return fmt.Errorf("unknown record set %q (one of %s)", s, strings.Join(dnsplan.Sets, ", "))
		}
	}
	return nil
}

// sameRRsets: the same RRsets with the same data (TTLs aside).
func sameRRsets(a, b map[string]dnsplan.RRset) bool {
	if len(a) != len(b) {
		return false
	}
	for k, x := range a {
		y, ok := b[k]
		if !ok || strings.Join(x.Data, "\x00") != strings.Join(y.Data, "\x00") {
			return false
		}
	}
	return true
}

func readToolInput(r io.Reader) (toolInput, error) {
	var in toolInput
	raw, err := io.ReadAll(io.LimitReader(r, toolInputMailMax+1))
	if err != nil {
		return in, fmt.Errorf("reading stdin: %w", err)
	}
	if len(raw) > toolInputMailMax {
		return in, fmt.Errorf("stdin holds more than %d bytes", toolInputMailMax)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		// Never quote the input (it holds the credentials).
		return in, errors.New("stdin must be one JSON object with the documented keys (name, provider, credentials, ipv4, ipv6, ca_server, caa, nomail, sets, mail_from, mail, mail_tlsa, mail_rules, mail_hostname, mail_former_hosts, mail_dkim_written)")
	}
	if dec.Decode(&struct{}{}) != io.EOF {
		return in, errors.New("stdin must hold exactly one JSON object")
	}
	// Up to 256 KiB only for the mail set (contract §12.1).
	if len(raw) > toolInputMax && in.Mail == nil {
		return toolInput{}, fmt.Errorf("stdin holds more than %d bytes", toolInputMax)
	}
	return in, nil
}

// spec is the main domain's wanted state from the input.
func (in toolInput) spec() (dnsplan.Spec, error) {
	name := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(in.Name), "."))
	if !validHostname(name) {
		return dnsplan.Spec{}, fmt.Errorf("name %q is not a valid hostname", in.Name)
	}
	parse := func(k, v string, want4 bool) (netip.Addr, error) {
		if v == "" {
			return netip.Addr{}, nil
		}
		ip, err := netip.ParseAddr(v)
		if err != nil || ip.Is4() != want4 || ip.Is4In6() {
			return netip.Addr{}, fmt.Errorf("%s %q is not an IPv%s address", k, v, map[bool]string{true: "4", false: "6"}[want4])
		}
		return ip, nil
	}
	v4, err := parse("ipv4", in.IPv4, true)
	if err != nil {
		return dnsplan.Spec{}, err
	}
	v6, err := parse("ipv6", in.IPv6, false)
	if err != nil {
		return dnsplan.Spec{}, err
	}
	if u := in.CAA.AccountURI; u != "" && !dnsplan.ValidAccountURI(u) {
		return dnsplan.Spec{}, fmt.Errorf("caa.account_uri %q is not an ACME account URI (https, no spaces, quotes or ';')", u)
	}
	issuer, _ := dnsplan.IssuerFor(in.CAServer, in.CAA.Issuer)
	sp := dnsplan.Spec{Name: name, IPv4: v4, IPv6: v6, CAA: in.CAA.Enabled, Issuer: issuer, AccountURI: in.CAA.AccountURI,
		IODEF: strings.TrimSpace(in.CAA.IODEF), NoMail: in.NoMail, Main: true}
	switch {
	case in.Mail != nil:
		host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(in.MailHostname), "."))
		if !validHostname(host) {
			return dnsplan.Spec{}, fmt.Errorf("mail needs mail_hostname (MAIL_HOSTNAME), a valid hostname: %q", in.MailHostname)
		}
		// The provider's set: the domain's names only (never a record at
		// MAIL_HOSTNAME: its HELO SPF, TLSA and address records are core's),
		// every MX targeting MAIL_HOSTNAME.
		if err := dnsplan.ValidateMail(name, *in.Mail); err != nil {
			return dnsplan.Spec{}, fmt.Errorf("mail: %w", err)
		}
		for _, r := range *in.Mail {
			if n := strings.ToLower(strings.TrimSuffix(r.Name, ".")); n == host || strings.HasSuffix(n, "."+host) {
				return dnsplan.Spec{}, fmt.Errorf("mail: %s %s: a record at MAIL_HOSTNAME is core's, never the provider's", r.Type, r.Name)
			}
			if strings.EqualFold(r.Type, "MX") {
				if f := strings.Fields(r.Value); len(f) != 2 || strings.ToLower(f[1]) != host+"." {
					return dnsplan.Spec{}, fmt.Errorf("mail: MX %s targets %q, not mail_hostname %s", r.Name, r.Value, host)
				}
			}
		}
		if len(*in.Mail) > 0 {
			r := in.MailRules
			if r == nil || (r.DMARCFloor != "none" && r.DMARCFloor != "quarantine" && r.DMARCFloor != "reject") {
				return dnsplan.Spec{}, errors.New("mail needs mail_rules {relay_include, dmarc_floor, draining} (the Hub's dns-main answer)")
			}
			// The main domain always has core's *.<d>: no mail CNAMEs.
			rc := dnsplan.RuleContext{Domain: name, MailHostname: host, RelayInclude: r.RelayInclude, DMARCFloor: r.DMARCFloor, Wildcard: true, Draining: r.Draining}
			if err := dnsplan.ValidateMailSet(rc, *in.Mail); err != nil {
				return dnsplan.Spec{}, err
			}
		} else if in.MailRules != nil {
			return dnsplan.Spec{}, errors.New("mail_rules needs a non-empty mail set")
		}
		if len(in.MailTLSA) > 2 {
			return dnsplan.Spec{}, errors.New("mail_tlsa holds at most two SPKIs")
		}
		for _, k := range in.MailTLSA {
			if len(k) != 64 || strings.Trim(k, "0123456789abcdef") != "" {
				return dnsplan.Spec{}, fmt.Errorf("mail_tlsa: %q isn't 64 lowercase hex", k)
			}
		}
		sp.Mail, sp.MailHost = *in.Mail, host
		for _, n := range in.MailDKIMWritten {
			n = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(n), "."))
			if len(dnsplan.DKIMNames(sp.Name, []dnsplan.MailRecord{{Name: n, Type: "TXT"}})) != 1 {
				return dnsplan.Spec{}, fmt.Errorf("mail_dkim_written: %q isn't <selector>._domainkey.%s", n, sp.Name)
			}
			sp.MailDKIMWritten = append(sp.MailDKIMWritten, n)
		}
		for _, f := range in.MailFormerHosts {
			f = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(f), "."))
			if !validHostname(f) {
				return dnsplan.Spec{}, fmt.Errorf("mail_former_hosts: %q isn't a valid hostname", f)
			}
			if f != host {
				sp.FormerMailHosts = append(sp.FormerMailHosts, f)
			}
		}
	case len(in.MailTLSA) > 0:
		return dnsplan.Spec{}, errors.New("mail_tlsa needs the mail set")
	case in.MailHostname != "":
		// Mail on, its records not known yet (no Hub document): the address
		// set still owns MAIL_HOSTNAME's A / AAAA; no mail items.
		host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(in.MailHostname), "."))
		if !validHostname(host) {
			return dnsplan.Spec{}, fmt.Errorf("mail_hostname (MAIL_HOSTNAME) isn't a valid hostname: %q", in.MailHostname)
		}
		sp.MailHost = host
	}
	return sp, nil
}

// toolZone: the provider's own zone, else the SOA lookup.
func toolZone(ctx context.Context, p dnsProvider, name string, resolvers []string) (string, error) {
	inner, clean := unwrap(p)
	if zf, ok := inner.(zoneFinder); ok {
		z, err := zf.FindZone(name + ".")
		return z, clean(err)
	}
	z, err := dnssec.FindZone(ctx, resolvers, name)
	if err != nil {
		return "", fmt.Errorf("finding the DNS zone of %s: %w", name, err)
	}
	return z, nil
}

// planHasProblem: an item or the DNSSEC state is a Problem.
func planHasProblem(pl dnsplan.Plan) bool {
	for _, it := range pl.Items {
		if it.Severity == dnsplan.SevProblem {
			return true
		}
	}
	return pl.DNSSEC.State == dnssec.Bogus || pl.DNSSEC.State == dnssec.DSMismatch
}

// appliedVisible: every item of the applied sets that Portcullis owns
// (not foreign, not an Info note) is ok at the public resolvers.
func appliedVisible(pl dnsplan.Plan, sets []string) bool {
	for _, it := range pl.Items {
		if !contains(sets, it.Set) || it.Status == dnsplan.StatusForeign || it.Severity == dnsplan.SevInfo {
			continue
		}
		if it.Status != dnsplan.StatusOK {
			return false
		}
	}
	return true
}

func printPlan(e toolEnv, pl dnsplan.Plan, code int) int { return printJSON(e, pl, code) }

func printJSON(e toolEnv, v any, code int) int {
	b, err := json.Marshal(v)
	if err != nil {
		fmt.Fprintln(e.stderr, err)
		return exitFailure
	}
	fmt.Fprintf(e.stdout, "%s\n", b)
	return code
}

// runTraefikAccountURI is `domains traefik-account-uri <acme.json>`.
func runTraefikAccountURI(args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 {
		fmt.Fprintln(stderr, "usage: domains traefik-account-uri <acme.json>")
		return exitUsage
	}
	path := args[0]
	none := func() int {
		fmt.Fprintf(stderr, "no Traefik ACME account in %s\n", path)
		return exitFailure
	}
	f, err := os.Open(path)
	if err != nil {
		return none()
	}
	defer f.Close()
	var doc struct {
		Letsencrypt *struct {
			Account *struct {
				Registration *struct {
					URI string `json:"uri"`
				} `json:"Registration"`
			} `json:"Account"`
		} `json:"letsencrypt"`
	}
	if err := json.NewDecoder(io.LimitReader(f, 64<<20)).Decode(&doc); err != nil {
		return none()
	}
	if doc.Letsencrypt == nil || doc.Letsencrypt.Account == nil || doc.Letsencrypt.Account.Registration == nil {
		return none()
	}
	u := doc.Letsencrypt.Account.Registration.URI
	if !dnsplan.ValidAccountURI(u) {
		return none()
	}
	fmt.Fprintln(stdout, u)
	return exitOK
}

// reportFreshTimeout bounds report --fresh's rebuild of the main plan
// (public lookups); past it the cached plan is used (tests shorten it).
var reportFreshTimeout = 20 * time.Second

// runReport is `domains report --main --json [--fresh]` against base (the
// API): --fresh asks for the main plan rebuilt unless it is under 30 s old
// (GET /main/dns?refresh=1, the service's throttle), so a CAA changed
// outside Portcullis shows at once; if that fails or takes longer than
// reportFreshTimeout, the cached plan, and "main_fresh": false says so;
// `domains report --main --refresh` drops the service's cached main plan
// and has it rebuilt (POST /main/dns/refresh: after the dns tool wrote
// the main domain's records), printing nothing.
func runReport(args []string, base, secret string, stdout, stderr io.Writer) int {
	fresh := len(args) == 3 && args[1] == "--json" && args[2] == "--fresh"
	if !(len(args) == 2 || fresh) || args[0] != "--main" || (args[1] != "--json" && args[1] != "--refresh") {
		fmt.Fprintln(stderr, "usage: domains report --main --json [--fresh] | --main --refresh")
		return exitUsage
	}
	c := &http.Client{Timeout: 3 * time.Minute}
	if args[1] == "--refresh" {
		req, err := http.NewRequest(http.MethodPost, base+"/main/dns/refresh", nil)
		if err != nil {
			fmt.Fprintf(stderr, "domains report: %v\n", err)
			return exitFailure
		}
		req.Header.Set("Authorization", "Bearer "+secret)
		resp, err := c.Do(req)
		if err != nil {
			fmt.Fprintf(stderr, "domains report: POST /main/dns/refresh: %v\n", err)
			return exitFailure
		}
		defer resp.Body.Close()
		io.Copy(io.Discard, io.LimitReader(resp.Body, 16<<20))
		if resp.StatusCode != http.StatusOK {
			fmt.Fprintf(stderr, "domains report: POST /main/dns/refresh: HTTP %d\n", resp.StatusCode)
			return exitFailure
		}
		return exitOK
	}
	getWith := func(c *http.Client, path string, out any) error {
		req, err := http.NewRequest(http.MethodGet, base+path, nil)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+secret)
		resp, err := c.Do(req)
		if err != nil {
			return fmt.Errorf("GET %s: %w", path, err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("GET %s: HTTP %d", path, resp.StatusCode)
		}
		return json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(out)
	}
	get := func(path string, out any) error { return getWith(c, path, out) }
	var report struct {
		Main json.RawMessage `json:"main"`
		// MainFresh: main was rebuilt for this report (--fresh) or is
		// under 30 s old; false = the cached plan, possibly stale.
		MainFresh bool                       `json:"main_fresh"`
		Domains   map[string]json.RawMessage `json:"domains"`
	}
	report.Domains = map[string]json.RawMessage{}
	if fresh {
		err := getWith(&http.Client{Timeout: reportFreshTimeout}, "/main/dns?refresh=1", &report.Main)
		report.MainFresh = err == nil
		if err != nil {
			fmt.Fprintf(stderr, "domains report: the main plan couldn't be rebuilt (%v): using the cached one\n", err)
		}
	}
	if !report.MainFresh {
		if err := get("/main/dns", &report.Main); err != nil {
			fmt.Fprintf(stderr, "domains report: %v\n", err)
			return exitFailure
		}
	}
	var list []View
	if err := get("/domains", &list); err != nil {
		fmt.Fprintf(stderr, "domains report: %v\n", err)
		return exitFailure
	}
	for _, v := range list {
		var pl json.RawMessage
		if err := get("/domains/"+url.PathEscape(v.Name)+"/dns", &pl); err != nil {
			fmt.Fprintf(stderr, "domains report: %v\n", err)
			return exitFailure
		}
		report.Domains[v.Name] = pl
	}
	b, err := json.Marshal(report)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitFailure
	}
	fmt.Fprintf(stdout, "%s\n", b)
	return exitOK
}

// toolLogger: the test provider's start message goes to stderr.
func toolLogger() *log.Logger { return log.New(os.Stderr, "", 0) }
