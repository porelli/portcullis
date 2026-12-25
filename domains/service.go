package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/portcullis/domains/frontdoor"
	"github.com/portcullis/domains/internal/dnsplan"
	"github.com/portcullis/domains/internal/dnssec"
)

// Domain states (contract §12.2).
const (
	StatePending  = "pending"
	StateRecords  = "records"
	StateIssuing  = "issuing"
	StateReady    = "ready"
	StateRenewing = "renewing"
	StateError    = "error"
)

// renewBefore: certificates are renewed when less than this is left.
const renewBefore = 30 * 24 * time.Hour

// Config is the service's configuration (main.go reads it from the
// environment; tests set it directly).
type Config struct {
	MainDomain string
	Email      string
	CAServer   string
	IPv4, IPv6 netip.Addr
	// Resolvers answer the records check (contract: 1.1.1.1:53 and
	// 8.8.8.8:53; CI points them at its fake DNS server).
	Resolvers []string
	// Secret is the API bearer secret (secrets/domains/api-secret).
	Secret string
	// PropagationTimeout bounds lego's wait for the TXT record.
	PropagationTimeout time.Duration
	// PropagationInterval: lego's wait before and between checks.
	PropagationInterval time.Duration
	// RecordsWait / RecordsPoll: how long one attempt polls the records
	// check before it fails (and backs off), and how often.
	RecordsWait, RecordsPoll time.Duration
	// RecheckEvery: how often a ready domain's records are re-checked.
	RecheckEvery time.Duration
	// Tick: how often the worker looks for due work.
	Tick time.Duration
	// CAA: the caa record set is on (DNS_CAA). CAAIssuer is the CA's CAA
	// issuer domain (dnsplan.IssuerFor at start; "" = unknown CA: nothing
	// written, nothing judged). CAAIODEF: optional iodef (DNS_CAA_IODEF).
	CAA       bool
	CAAIssuer string
	CAAIODEF  string
	// MainAccountURI: Traefik's ACME account URI (main-domain.env), the
	// pin the read-only main-domain plan judges against.
	MainAccountURI string
	// MailFrom: ALERT_SMTP_FROM (no nomail recommendation for its domain).
	MailFrom string
	// MailHostname: MAIL_HOSTNAME (DOMAINS_MAIL_HOSTNAME; "" = mail.<main>):
	// never an added domain, nor at or under one's mail names (checkName).
	MailHostname string
	// MailOn: mail is on (DOMAINS_MAIL=on, the CLI's public-ips.env): the
	// read-only main plan's address set owns MAIL_HOSTNAME's A / AAAA too
	// (the dns tool's does with mail_hostname).
	MailOn bool
	// HA: PORTCULLIS_HA=on (the chart, contract §20.1): the added
	// domains' address sets follow the front door (ha.go), read from
	// FrontdoorStatusFile; only addresses AddrPolicy admits are written.
	HA                  bool
	FrontdoorStatusFile string
	// FrontdoorCertDir: the Secret frontdoor-cert mounted read-only
	// (tls.crt, tls.key; HA only): the main domain's certificate, served
	// when servableHA admits it (contract §12.4 "Only Portcullis names").
	FrontdoorCertDir string
	// RelaxDir: the ACME flip's settle directory (secrets/domains/relax,
	// mounted read-only; contract §12.1): the main plan's caa.relaxed_until
	// and relaxed_cause. Read only, never written; "" = not reported.
	RelaxDir string
	// ClusterAddressesFile: portcullis-cluster-addresses' addresses.json
	// (nodeadm's, mounted read-only): every followed address must be an
	// active node's public address.
	ClusterAddressesFile string
	AddrPolicy           frontdoor.AddrPolicy
	// ACMEHTTPClient overrides lego's HTTP client (tests: Pebble's TLS).
	ACMEHTTPClient *http.Client
	Now            func() time.Time
	Logger         *log.Logger
}

// Service is the domains service: the API (:8080), the certificate
// endpoint (:8443) and the background worker share its state.
type Service struct {
	cfg      Config
	store    *Store
	findZone func(fqdn string) (string, error)

	mu   sync.Mutex // guards doc and busy; never held across network calls
	doc  *storeDoc
	busy map[string]*job // running work per domain name
	kick chan struct{}

	// plans caches the last plan per domain name (mainPlanKey: the main
	// domain), guarded by mu; built outside mu.
	plans map[string]cachedPlan
	// mainBuilding: the worker's main-plan rebuild is running (guarded by mu).
	mainBuilding bool
	// mainGen counts main-plan invalidations (guarded by mu).
	mainGen int
	// mainFlight: a request's main-plan build in progress (guarded by
	// mu): later requests join it, and it finishes and is stored even when
	// the request that started it gave up (M9).
	mainFlight *planFlight
	// runCtx: Run's context (guarded by mu), the parent of detached
	// builds, so a shutdown ends them.
	runCtx context.Context

	// ha: the front door's document as judged last (HA only; guarded by
	// mu), haRefresh; haGood the last good one, haSeen the highest
	// generation seen per leader, haNoted the residual notices logged per
	// domain.
	ha      haSets
	haGood  haSets
	haSeen  map[string]int64
	haNoted map[string]string
	// certMu guards mainLast: the last servable main-domain certificate
	// read from the front door's Secret (frontdoorCert).
	certMu   sync.Mutex
	mainLast *mainCert

	acmeMu      sync.Mutex // serialises ACME account registration
	lastDropped string     // last logged list of dropped certificates (guarded by mu)
	wg          sync.WaitGroup
}

// NewService loads the store.
func NewService(cfg Config, store *Store) (*Service, error) {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logger == nil {
		cfg.Logger = log.Default()
	}
	if cfg.PropagationTimeout == 0 {
		cfg.PropagationTimeout = 10 * time.Minute
	}
	if cfg.PropagationInterval == 0 {
		cfg.PropagationInterval = 5 * time.Second
	}
	if cfg.RecordsWait == 0 {
		cfg.RecordsWait = 10 * time.Minute
	}
	if cfg.RecordsPoll == 0 {
		cfg.RecordsPoll = 15 * time.Second
	}
	if cfg.RecheckEvery == 0 {
		cfg.RecheckEvery = time.Hour
	}
	if cfg.Tick == 0 {
		cfg.Tick = 30 * time.Second
	}
	doc, err := store.Load()
	if err != nil {
		return nil, err
	}
	// Records set to other addresses than the configured ones are due now.
	for _, d := range doc.Domains {
		// An unknown IPv4 (a failed lookup) is no address change: the
		// records set before stay and renewals go on (work).
		// In HA the address set follows the front door instead (ha.go).
		if cfg.HA || d.AppliedIPv4 == "" || d.State != StateReady || !cfg.IPv4.IsValid() {
			continue
		}
		if d.AppliedIPv4 != addrString(cfg.IPv4) || d.AppliedIPv6 != addrString(cfg.IPv6) {
			cfg.Logger.Printf("domain %s: the server's addresses changed (%s/%s → %s/%s): records due", d.Name,
				d.AppliedIPv4, d.AppliedIPv6, addrString(cfg.IPv4), addrString(cfg.IPv6))
			d.State = StatePending
		}
	}
	return &Service{cfg: cfg, store: store, findZone: legoZoneFinder, doc: doc, busy: map[string]*job{}, kick: make(chan struct{}, 1),
		plans: map[string]cachedPlan{}, haSeen: map[string]int64{}, haNoted: map[string]string{}}, nil
}

// job is one running attempt for a domain. rec (a one-slot semaphore) is
// held while it sets records and records what it set, so a DELETE or a
// credentials replacement can wait for that — bounded by its request's
// context — and then see every record, including ones created after it
// started.
type job struct {
	rec chan struct{}
	// held: the worker goroutine holds rec (only that goroutine touches
	// it, so its recover can release exactly its own slot).
	held bool
}

func newJob() *job { return &job{rec: make(chan struct{}, 1)} }

func (j *job) lock()   { j.rec <- struct{}{}; j.held = true }
func (j *job) unlock() { j.held = false; <-j.rec }

// waitRecords waits until no records step of j is running (ctx bounds it).
func (j *job) waitIdle(ctx context.Context) error {
	if j == nil {
		return nil
	}
	select {
	case j.rec <- struct{}{}:
		<-j.rec
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// recordsStepWait bounds how long DELETE / token wait for a records step.
// Budget (DELETE): this wait + recordsDeleteTimeout < the API's 3-min
// WriteTimeout < the Hub client's 4 min.
const recordsStepWait = 90 * time.Second

// recordsDeleteTimeout bounds removing a deleted domain's records.
const recordsDeleteTimeout = 60 * time.Second

func addrString(a netip.Addr) string {
	if !a.IsValid() {
		return ""
	}
	return a.String()
}

// newGenerationLocked hands out a never-reused generation. Caller holds mu.
func (s *Service) newGenerationLocked() int {
	s.doc.NextGeneration++
	return s.doc.NextGeneration
}

func (s *Service) logf(format string, args ...any) { s.cfg.Logger.Printf(format, args...) }

// ── API (contract §12.2) ─────────────────────────────────

// View is the domain object of the API: never credentials.
type View struct {
	Name         string  `json:"name"`
	Provider     string  `json:"provider"`
	RecordsOK    bool    `json:"records_ok"`
	CertNotAfter *string `json:"cert_not_after"`
	LastError    string  `json:"last_error"`
	State        string  `json:"state"`
	CAAOK        bool    `json:"caa_ok"`
	DNSSEC       string  `json:"dnssec"`
}

func (s *Service) viewLocked(d *Domain) View {
	v := View{Name: d.Name, Provider: d.Provider, RecordsOK: d.RecordsOK, LastError: d.LastError, State: d.State,
		CAAOK: d.CAAOK, DNSSEC: d.DNSSEC}
	// cert_not_after is the expiry of the certificate actually served.
	if d.CertNotAfter != nil && servable(d, s.cfg.MainDomain, s.cfg.MailHostname, s.cfg.Now()) == nil {
		t := d.CertNotAfter.UTC().Format(time.RFC3339)
		v.CertNotAfter = &t
	}
	return v
}

// APIHandler serves the API behind the bearer secret; /healthz is open.
func (s *Service) APIHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /domains", s.handleList)
	mux.HandleFunc("PUT /domains/{name}", s.handleEnroll)
	mux.HandleFunc("POST /domains/{name}/token", s.handleToken)
	mux.HandleFunc("DELETE /domains/{name}", s.handleDelete)
	mux.HandleFunc("GET /domains/{name}/dns", s.handlePlan)
	mux.HandleFunc("POST /domains/{name}/dns/apply", s.handleApply)
	mux.HandleFunc("POST /domains/{name}/dnssec", s.handleDNSSEC)
	mux.HandleFunc("PUT /domains/{name}/sets/mail", s.handleMailPut)
	mux.HandleFunc("DELETE /domains/{name}/sets/mail", s.handleMailDelete)
	mux.HandleFunc("GET /main/dns", s.handleMainPlan)
	mux.HandleFunc("POST /main/dns/refresh", s.handleMainRefresh)
	mux.HandleFunc("GET /acme/account", s.handleAccount)
	want := sha256.Sum256([]byte("Bearer " + s.cfg.Secret))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			w.Write([]byte("ok\n"))
			return
		}
		got := sha256.Sum256([]byte(r.Header.Get("Authorization")))
		if len(r.Header.Values("Authorization")) != 1 || subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// pathName validates {name} (contract §12.2).
func (s *Service) pathName(w http.ResponseWriter, r *http.Request) (string, bool) {
	name := r.PathValue("name")
	if err := checkName(name, s.cfg.MainDomain, s.cfg.MailHostname); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return "", false
	}
	return name, true
}

type credsBody struct {
	Provider    string            `json:"provider"`
	Credentials map[string]string `json:"credentials"`
}

// readCreds decodes and validates {provider, credentials}. Errors never
// quote the body (it holds the credentials).
func readCreds(w http.ResponseWriter, r *http.Request) (credsBody, bool) {
	var b credsBody
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil || dec.Decode(&struct{}{}) != io.EOF {
		writeError(w, http.StatusBadRequest, `body must be {"provider": "<provider>", "credentials": {"<key>": "<string>", ...}}`)
		return b, false
	}
	if err := validateCredentials(b.Provider, b.Credentials); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return b, false
	}
	return b, true
}

func (s *Service) handleList(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	out := make([]View, 0, len(s.doc.Domains))
	for _, d := range s.doc.Domains {
		out = append(out, s.viewLocked(d))
	}
	s.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	writeJSON(w, http.StatusOK, out)
}

func (s *Service) handleEnroll(w http.ResponseWriter, r *http.Request) {
	name, ok := s.pathName(w, r)
	if !ok {
		return
	}
	b, ok := readCreds(w, r)
	if !ok {
		return
	}
	s.mu.Lock()
	if _, exists := s.doc.Domains[name]; exists {
		s.mu.Unlock()
		writeError(w, http.StatusConflict, name+" is already enrolled")
		return
	}
	gen := s.newGenerationLocked()
	d := &Domain{Name: name, Provider: b.Provider, Credentials: b.Credentials, State: StatePending, Generation: gen, EnrollID: gen}
	s.doc.Domains[name] = d
	err := s.store.Save(s.doc)
	if err != nil {
		delete(s.doc.Domains, name)
	}
	v := s.viewLocked(d)
	s.mu.Unlock()
	if err != nil {
		s.logf("enroll %s: saving the store failed: %v", name, err)
		writeError(w, http.StatusInternalServerError, "saving the store failed")
		return
	}
	s.logf("domain %s enrolled (provider %s)", name, b.Provider)
	s.Kick()
	writeJSON(w, http.StatusAccepted, v)
}

func (s *Service) handleToken(w http.ResponseWriter, r *http.Request) {
	name, ok := s.pathName(w, r)
	if !ok {
		return
	}
	b, ok := readCreds(w, r)
	if !ok {
		return
	}
	// Let a running records step record what it set under the old
	// credentials first (bounded by the request).
	s.mu.Lock()
	j := s.busy[name]
	s.mu.Unlock()
	wctx, cancel := context.WithTimeout(r.Context(), recordsStepWait)
	werr := j.waitIdle(wctx)
	cancel()
	if werr != nil {
		writeError(w, http.StatusServiceUnavailable, "a records step for "+name+" is still running: retry")
		return
	}
	s.mu.Lock()
	d, exists := s.doc.Domains[name]
	if !exists || d.Deleting {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, name+" is not enrolled")
		return
	}
	old := *d
	old.Records, old.HAAddrs, old.HAChanged = copyDomain(d).Records, maps.Clone(d.HAAddrs), maps.Clone(d.HAChanged)
	if s.cfg.HA {
		// New credentials (or a new provider) may reach other records: the
		// follower's address refs are no longer proof of ownership (its
		// records there now count as foreign, kept and named), and every
		// name is followed again from the start (security review).
		for z, refs := range d.Records {
			var keep []RecordRef
			for _, r := range refs {
				if r.Type != "A" && r.Type != "AAAA" {
					keep = append(keep, r)
				}
			}
			d.Records[z] = keep
		}
		d.HAAddrs, d.HAChanged = nil, nil
	}
	d.Provider, d.Credentials = b.Provider, b.Credentials
	d.Generation = s.newGenerationLocked()
	d.State, d.LastError, d.Failures, d.NextAttempt = StatePending, "", 0, time.Time{}
	err := s.store.Save(s.doc)
	if err != nil {
		*d = old
	}
	v := s.viewLocked(d)
	s.mu.Unlock()
	if err != nil {
		s.logf("token %s: saving the store failed: %v", name, err)
		writeError(w, http.StatusInternalServerError, "saving the store failed")
		return
	}
	s.logf("domain %s: credentials replaced (provider %s)", name, b.Provider)
	s.Kick()
	writeJSON(w, http.StatusAccepted, v)
}

func (s *Service) handleDelete(w http.ResponseWriter, r *http.Request) {
	name, ok := s.pathName(w, r)
	if !ok {
		return
	}
	s.mu.Lock()
	d, exists := s.doc.Domains[name]
	if !exists || d.Deleting {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, name+" is not enrolled")
		return
	}
	// No new work, running work stops at its next step; wait until a
	// running records step has recorded what it set.
	d.Deleting = true
	j := s.busy[name]
	s.mu.Unlock()
	wctx, cancel := context.WithTimeout(r.Context(), recordsStepWait)
	werr := j.waitIdle(wctx)
	cancel()
	if werr != nil {
		s.mu.Lock()
		d.Deleting = false
		s.mu.Unlock()
		writeError(w, http.StatusServiceUnavailable, "a records step for "+name+" is still running: retry the delete")
		return
	}
	s.mu.Lock()
	snap := copyDomain(d)
	delete(s.doc.Domains, name)
	delete(s.plans, name)
	err := s.store.Save(s.doc)
	if err != nil {
		d.Deleting = false
		s.doc.Domains[name] = d
	}
	s.mu.Unlock()
	if err != nil {
		s.logf("delete %s: saving the store failed: %v", name, err)
		writeError(w, http.StatusInternalServerError, "saving the store failed")
		return
	}
	// The certificate is gone from the endpoint; now the records.
	s.logf("domain %s removed", name)
	if len(snap.Records) == 0 {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), recordsDeleteTimeout)
	defer cancel()
	p, perr := buildProvider(snap)
	if perr == nil {
		// In HA the follower's address refs go only by its ownership rule
		// (haDeleteOwned); every other ref as before.
		recs := snap.Records
		var haErr error
		if s.cfg.HA {
			recs, haErr = s.haDeleteOwned(ctx, p, snap)
		}
		zones := make([]string, 0, len(recs))
		for z := range recs {
			zones = append(zones, z)
		}
		sort.Strings(zones)
		errs := []error{haErr}
		for _, z := range zones {
			if err := deleteRecords(ctx, p, z, recs[z]); err != nil {
				errs = append(errs, fmt.Errorf("zone %s: %w", z, err))
			}
		}
		perr = errors.Join(errs...)
	}
	if perr != nil {
		msg := redact(perr.Error(), snap.Credentials)
		s.logf("domain %s: removing its DNS records failed: %s", name, msg)
		writeJSON(w, http.StatusOK, map[string]string{"warning": "some DNS records couldn't be removed (remove them by hand): " + msg})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func copyDomain(d *Domain) *Domain {
	c := *d
	c.Credentials = make(map[string]string, len(d.Credentials))
	for k, v := range d.Credentials {
		c.Credentials[k] = v
	}
	c.SetGens = maps.Clone(d.SetGens)
	c.HAAddrs = make(map[string][]string, len(d.HAAddrs))
	for n, as := range d.HAAddrs {
		c.HAAddrs[n] = append([]string(nil), as...)
	}
	c.HAChanged = maps.Clone(d.HAChanged)
	c.Records = make(map[string][]RecordRef, len(d.Records))
	for z, refs := range d.Records {
		c.Records[z] = append([]RecordRef(nil), refs...)
	}
	return &c
}

// ── certificate endpoint (contract §12.4) ────────────────

// CertsHandler serves GET /traefik/dynamic (the listener requires a client
// certificate from the endpoint CA; main.go sets that up).
func (s *Service) CertsHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /traefik/dynamic", func(w http.ResponseWriter, _ *http.Request) {
		var mc *mainCert
		if s.cfg.HA {
			mc = s.frontdoorCert()
		}
		s.mu.Lock()
		doc, dropped := buildDynamic(s.doc.Domains, mc, s.cfg.MainDomain, s.cfg.MailHostname, s.cfg.Now())
		if d := strings.Join(dropped, "; "); d != s.lastDropped {
			s.lastDropped = d
			if d != "" {
				s.logf("certificate endpoint: not serving: %s", d)
			}
		}
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, doc)
	})
	return mux
}

// frontdoorCert reads the main domain's certificate from the front door's
// Secret (HA). A read that doesn't pass servableHA (the kubelet swapping
// the volume between the two reads, a Secret still empty) keeps the last
// good pair while it is still valid, so Traefik never loses the main
// certificate for a poll; with none, the fresh read is returned (and
// dropped, logged, by buildDynamic) or nil when there is nothing.
func (s *Service) frontdoorCert() *mainCert {
	dir := s.cfg.FrontdoorCertDir
	c, cerr := os.ReadFile(filepath.Join(dir, frontdoor.CertChainKey))
	k, kerr := os.ReadFile(filepath.Join(dir, frontdoor.CertKeyKey))
	now := s.cfg.Now()
	s.certMu.Lock()
	defer s.certMu.Unlock()
	if cerr == nil && kerr == nil && len(c) > 0 && len(k) > 0 {
		fresh := &mainCert{CertPEM: string(c), KeyPEM: string(k)}
		if servableHA(fresh.CertPEM, fresh.KeyPEM, s.cfg.MainDomain, s.cfg.MailHostname, now) == nil {
			s.mainLast = fresh
			return fresh
		}
		if s.mainLast != nil && servableHA(s.mainLast.CertPEM, s.mainLast.KeyPEM, s.cfg.MainDomain, s.cfg.MailHostname, now) == nil {
			return s.mainLast
		}
		return fresh
	}
	if s.mainLast != nil && servableHA(s.mainLast.CertPEM, s.mainLast.KeyPEM, s.cfg.MainDomain, s.cfg.MailHostname, now) == nil {
		return s.mainLast
	}
	return nil
}

// ── worker ───────────────────────────────────────────────

// Kick asks the worker to look for due work now.
func (s *Service) Kick() {
	select {
	case s.kick <- struct{}{}:
	default:
	}
}

// Run is the worker loop; it returns once ctx is done and running work
// has finished.
func (s *Service) Run(ctx context.Context) {
	s.mu.Lock()
	s.runCtx = ctx
	s.mu.Unlock()
	if s.cfg.HA {
		s.haRefresh()
		// Not in wg (Wait is for work): it ends with ctx.
		go s.haWatch(ctx)
	}
	t := time.NewTicker(s.cfg.Tick)
	defer t.Stop()
	for {
		s.dispatch(ctx)
		s.refreshMainPlan(ctx)
		select {
		case <-ctx.Done():
			s.wg.Wait()
			return
		case <-t.C:
		case <-s.kick:
		}
	}
}

// Wait waits for running work (tests).
func (s *Service) Wait() { s.wg.Wait() }

func (s *Service) needsCert(d *Domain, now time.Time) bool {
	return d.CertNotAfter == nil || servable(d, s.cfg.MainDomain, s.cfg.MailHostname, now) != nil || d.CertNotAfter.Sub(now) < renewBefore
}

func (s *Service) dueLocked(d *Domain, now time.Time) bool {
	if now.Before(d.NextAttempt) {
		return false
	}
	if d.State == StateReady {
		return s.needsCert(d, now) || now.Sub(d.RecordsCheckedAt) >= s.cfg.RecheckEvery ||
			s.caaDueLocked(d, s.accountURILocked()) || len(d.DueSets) > 0 || d.SignRequested || s.haDueLocked(d, now)
	}
	return true
}

// caaDueLocked: the caa set must be applied — CAA on with a known issuer
// and the live pin written for another account URI than uri (or the
// stored account no longer matches the configured CA / email, so a new
// one registers first); or CAA off while CAA entries we wrote are still
// recorded (removal). Caller holds mu.
func (s *Service) caaDueLocked(d *Domain, uri string) bool {
	if !s.cfg.CAA {
		return hasCAARefs(d)
	}
	if s.cfg.CAAIssuer == "" {
		return false
	}
	return d.CAAAccountURI == "" || d.CAAAccountURI != uri || !s.accountCurrentLocked()
}

func hasCAARefs(d *Domain) bool {
	for _, refs := range d.Records {
		for _, r := range refs {
			if r.Type == "CAA" {
				return true
			}
		}
	}
	return false
}

// dispatch starts work for every due domain that isn't already busy.
func (s *Service) dispatch(ctx context.Context) {
	now := s.cfg.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	for name, d := range s.doc.Domains {
		if s.busy[name] != nil || d.Deleting || !s.dueLocked(d, now) {
			continue
		}
		// A stored name that breaks the rules (e.g. the main domain changed
		// to a parent of it) gets no records and no ACME order — ever.
		if err := checkName(name, s.cfg.MainDomain, s.cfg.MailHostname); err != nil {
			msg := "this name can't be served: " + err.Error()
			if d.State != StateError || d.LastError != msg {
				d.State, d.LastError, d.RecordsOK = StateError, msg, false
				s.logf("domain %s: %s", name, msg)
			}
			d.NextAttempt = now.Add(6 * time.Hour)
			if err := s.store.Save(s.doc); err != nil {
				s.logf("domain %s: saving the store failed: %v", name, err)
			}
			continue
		}
		j := newJob()
		s.busy[name] = j
		snap := copyDomain(d)
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer func() {
				// A panicking provider library must not take the service down.
				if r := recover(); r != nil {
					// Release the records step if the panic hit inside it
					// (a held slot would block DELETE and token for good).
					if j.held {
						j.unlock()
					}
					s.logf("domain %s: internal error (panic) during work — retried with backoff", snap.Name)
					s.update(snap.Name, snap.Generation, func(d *Domain) {
						d.State, d.LastError = StateError, "internal error while working on this domain"
						d.Failures++
						d.NextAttempt = s.cfg.Now().Add(backoff(d.Failures))
					})
					s.mu.Lock()
					delete(s.busy, snap.Name)
					s.mu.Unlock()
				}
			}()
			s.work(ctx, snap, j)
			s.mu.Lock()
			delete(s.busy, snap.Name)
			s.mu.Unlock()
		}()
	}
}

// update applies f to the domain if it still exists with the same
// generation and isn't being deleted, and saves; false = the work is
// stale (deleted, re-enrolled or new credentials).
func (s *Service) update(name string, gen int, f func(d *Domain)) bool {
	return s.updateIf(name, gen, false, f)
}

// updateRecords records the records a step created: whatever the
// generation (new credentials) and while a DELETE waits, as long as it is
// the same enrollment.
func (s *Service) updateRecords(name string, enrollID int, f func(d *Domain)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.doc.Domains[name]
	if !ok || d.EnrollID != enrollID {
		return
	}
	f(d)
	if err := s.store.Save(s.doc); err != nil {
		s.logf("domain %s: saving the store failed: %v", name, err)
	}
}

// updateIf: deleting=true also commits while a DELETE waits.
func (s *Service) updateIf(name string, gen int, deleting bool, f func(d *Domain)) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.doc.Domains[name]
	if !ok || d.Generation != gen || (d.Deleting && !deleting) {
		return false
	}
	f(d)
	if err := s.store.Save(s.doc); err != nil {
		s.logf("domain %s: saving the store failed: %v", name, err)
	}
	return true
}

// backoff after n consecutive failures: 1 min, doubling, at most 6 h.
func backoff(n int) time.Duration {
	d := time.Minute
	for i := 1; i < n && d < 6*time.Hour; i++ {
		d *= 2
	}
	if d > 6*time.Hour {
		d = 6 * time.Hour
	}
	return d
}

// work runs one attempt for a domain: records (set, unless only a ready
// domain's re-check is due), the certificate if there's no valid one or it
// is within 30 days of expiry, then the records check. Any failure is
// recorded (redacted) with backoff; a still-valid certificate stays served.
func (s *Service) work(ctx context.Context, snap *Domain, j *job) {
	name, gen := snap.Name, snap.Generation
	now := s.cfg.Now()
	fail := func(err error) {
		msg := redact(err.Error(), snap.Credentials)
		s.update(name, gen, func(d *Domain) {
			d.State, d.LastError = StateError, msg
			d.Failures++
			d.NextAttempt = s.cfg.Now().Add(backoff(d.Failures))
		})
		s.logf("domain %s: %s", name, msg)
	}
	p, err := buildProvider(snap)
	if err != nil {
		fail(err)
		return
	}
	needCert := s.needsCert(snap, now)
	hasValid := snap.CertNotAfter != nil && servable(snap, s.cfg.MainDomain, s.cfg.MailHostname, now) == nil
	s.mu.Lock()
	caaDue := s.caaDueLocked(snap, s.accountURILocked())
	s.mu.Unlock()
	// The account first (registration is never CAA-checked), so the CAA
	// can be pinned to its URI before any order (contract §12.4).
	var u *acmeUser
	uri := ""
	// An explicitly due caa set (POST …/dns/apply) needs the account too.
	if needCert || caaDue || contains(snap.DueSets, dnsplan.SetCAA) {
		if u, err = s.account(); err != nil {
			fail(err)
			return
		}
		uri = u.reg.URI
	}
	// The server's IPv4 unknown (./portcullis up couldn't detect it) but
	// records were set before: keep them and go on (a renewal must not
	// stall on an address lookup); the check compares with what was set.
	keepRecords := !s.cfg.HA && !s.cfg.IPv4.IsValid() && snap.AppliedIPv4 != ""
	// HA: the address set follows the front door (ha.go), one change per
	// name per 60 s, in the records step but never through dnsplan.Apply.
	s.mu.Lock()
	ha := s.ha
	haDue := s.haDueLocked(snap, now)
	s.mu.Unlock()
	haStep := s.cfg.HA && (haDue || snap.State != StateReady || contains(snap.DueSets, dnsplan.SetAddress))
	// Only the follower's change is due on a ready domain: no records
	// check after it (the resolvers keep the old set for its TTL; the
	// hourly re-check judges them).
	haOnly := s.cfg.HA && haDue && snap.State == StateReady && !needCert && !caaDue && len(snap.DueSets) == 0 && !snap.SignRequested &&
		now.Sub(snap.RecordsCheckedAt) < s.cfg.RecheckEvery
	recordsStep := !(snap.State == StateReady && !needCert) || caaDue || len(snap.DueSets) > 0 || snap.SignRequested || haDue
	if recordsStep {
		var sets []string
		for _, set := range dnsplan.Sets {
			switch {
			case set == dnsplan.SetAddress && s.cfg.HA:
				// haStep below.
			case set == dnsplan.SetAddress && keepRecords:
				s.logf("domain %s: the server's public IPv4 is unknown: keeping the records set for %s (records step skipped)", name, snap.AppliedIPv4)
			case set == dnsplan.SetAddress:
				sets = append(sets, set)
			case set == dnsplan.SetCAA:
				if u != nil && (s.cfg.CAA && s.cfg.CAAIssuer != "" || !s.cfg.CAA && hasCAARefs(snap)) {
					sets = append(sets, set)
				}
			case contains(snap.Sets, set) || contains(snap.DueSets, set):
				sets = append(sets, set)
			}
		}
		// Due sets this step can't apply are cleared (logged), never
		// retried every tick.
		for _, x := range snap.DueSets {
			if !contains(sets, x) {
				s.logf("domain %s: record set %s requested but not applicable now (%s): skipped", name, x, s.whyNotApplicable(x, keepRecords, snap))
			}
		}
		j.lock()
		if !s.update(name, gen, func(d *Domain) { d.State = StateRecords }) {
			j.unlock()
			return
		}
		rctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
		var written, removed []RecordRef
		var zone string
		var har haResult
		var haErr error
		if haStep {
			if zone, err = s.zoneOf(p, name); err != nil {
				haErr = fmt.Errorf("finding the DNS zone of %s: %w", name, err)
				zone = ""
			} else {
				har, haErr = s.haStep(rctx, p, snap, zone, ha, now)
				written, removed = har.written, har.removed
			}
			err = nil
		}
		if len(sets) > 0 {
			var w, r []RecordRef
			var z string
			w, r, z, err = s.applySets(rctx, p, snap, sets, uri)
			written, removed = append(written, w...), append(removed, r...)
			if z != "" {
				zone = z
			}
		}
		err = errors.Join(haErr, err)
		// CAA off: the CAA entries recorded in other zones (the zone found
		// changed) are removed there too, best effort, and dropped.
		var otherZones []string
		if err == nil && !s.cfg.CAA && contains(sets, dnsplan.SetCAA) {
			for z, refs := range snap.Records {
				var caa []RecordRef
				for _, r := range refs {
					if r.Type == "CAA" {
						caa = append(caa, r)
					}
				}
				if z == zone || len(caa) == 0 {
					continue
				}
				if derr := deleteRecords(rctx, p, z, caa); derr != nil {
					s.logf("domain %s: removing its CAA records in zone %s failed (dropped anyway): %s", name, z, redact(derr.Error(), snap.Credentials))
				}
				otherZones = append(otherZones, z)
			}
		}
		if err == nil && snap.SignRequested {
			err = s.enableSigning(rctx, snap)
		}
		cancel()
		// The cached plan predates this step's writes (records, other
		// zones' CAA, signing): dropped (the next read rebuilds it; a
		// successful step caches a fresh one below).
		if len(sets) > 0 || len(otherZones) > 0 || snap.SignRequested || haStep {
			s.mu.Lock()
			delete(s.plans, name)
			s.mu.Unlock()
		}
		// Recorded even on failure (a partial apply may have created
		// some) and while a DELETE waits, so DELETE removes them.
		if zone != "" {
			s.updateRecords(name, snap.EnrollID, func(d *Domain) {
				if d.Records == nil {
					d.Records = map[string][]RecordRef{}
				}
				d.Records[zone] = mergeRecords(dropRecords(d.Records[zone], removed), written)
				for z, refs := range har.pruneOther {
					d.Records[z] = dropRecords(d.Records[z], refs)
				}
				for _, z := range otherZones {
					var keep []RecordRef
					for _, r := range d.Records[z] {
						if r.Type != "CAA" {
							keep = append(keep, r)
						}
					}
					d.Records[z] = keep
				}
				if err == nil && contains(sets, dnsplan.SetAddress) {
					d.AppliedIPv4, d.AppliedIPv6 = addrString(s.cfg.IPv4), addrString(s.cfg.IPv6)
				}
				// An early follower error (nil maps) keeps what was stored
				// (review M1): the 60 s clock and the published set.
				if haStep && har.addrs != nil {
					d.HAAddrs, d.HAChanged = har.addrs, har.changed
				}
			})
		}
		j.unlock()
		if haStep && har.addrs != nil {
			s.haLogNotices(name)
		}
		if err != nil {
			s.update(name, gen, func(d *Domain) {
				d.RecordsOK = false
				// A zone that moved since the request is never retried:
				// signing needs a new request (and its confirmation).
				if errors.Is(err, errSignZoneChanged) && sameSignRequest(d, snap) {
					clearSignRequest(d)
				}
			})
			fail(err)
			return
		}
		requested, reqGens := snap.DueSets, snap.SetGens
		s.update(name, gen, func(d *Domain) {
			var left []string
			for _, x := range d.DueSets {
				// Requested meanwhile (a new set, or the same one again
				// after the snapshot: its generation moved): next step.
				if !contains(requested, x) || d.SetGens[x] != reqGens[x] {
					left = append(left, x)
				}
			}
			d.DueSets = left
			if snap.SignRequested && sameSignRequest(d, snap) {
				clearSignRequest(d)
			}
			if contains(sets, dnsplan.SetCAA) && !s.cfg.CAA {
				d.CAAAccountURI, d.CAAOK = "", false
			}
		})
		// Pinned: wait until every resolver lets the CA issue to this
		// account, and only then order.
		if contains(sets, dnsplan.SetCAA) && s.cfg.CAA {
			if err := s.waitCAA(ctx, name, uri); err != nil {
				s.update(name, gen, func(d *Domain) { d.CAAOK = false })
				fail(fmt.Errorf("CAA not visible at the public resolvers yet: %w", err))
				return
			}
			s.update(name, gen, func(d *Domain) { d.CAAAccountURI = uri })
		}
	}
	if needCert {
		st := StateIssuing
		if hasValid {
			st = StateRenewing
		}
		if !s.update(name, gen, func(d *Domain) { d.State = st }) {
			return
		}
		s.logf("domain %s: %s a certificate for %s and *.%s", name, map[bool]string{true: "renewing", false: "requesting"}[hasValid], name, name)
		certPEM, keyPEM, notAfter, err := s.obtain(name, p, u)
		if err != nil {
			fail(err)
			return
		}
		// Never store (and keep re-ordering) a certificate the endpoint
		// would refuse to serve.
		probe := copyDomain(snap)
		probe.CertPEM, probe.KeyPEM, probe.CertNotAfter = certPEM, keyPEM, &notAfter
		if err := servable(probe, s.cfg.MainDomain, s.cfg.MailHostname, s.cfg.Now()); err != nil {
			fail(fmt.Errorf("the issued certificate can't be served: %w", err))
			return
		}
		if !s.update(name, gen, func(d *Domain) { d.CertPEM, d.KeyPEM, d.CertNotAfter = certPEM, keyPEM, &notAfter }) {
			return
		}
		s.logf("domain %s: certificate valid until %s", name, notAfter.Format(time.RFC3339))
	}
	if haOnly {
		// The follower's change alone: no records check now (above).
		s.update(name, gen, func(d *Domain) { d.State, d.LastError, d.Failures, d.NextAttempt = StateReady, "", 0, time.Time{} })
		return
	}
	err = s.waitRecords(ctx, name)
	s.update(name, gen, func(d *Domain) { d.RecordsOK, d.RecordsCheckedAt = err == nil, s.cfg.Now() })
	if err != nil {
		fail(fmt.Errorf("records not visible at the public resolvers yet: %w", err))
		return
	}
	s.refreshChecks(ctx, name, gen, p)
	if s.update(name, gen, func(d *Domain) {
		d.State, d.LastError, d.Failures, d.NextAttempt = StateReady, "", 0, time.Time{}
	}) && snap.State != StateReady {
		s.logf("domain %s: ready", name)
	}
}

// whyNotApplicable says why a requested set isn't applied in this step.
func (s *Service) whyNotApplicable(set string, keepRecords bool, d *Domain) string {
	switch {
	case set == dnsplan.SetAddress && keepRecords:
		return "the server's public IPv4 is unknown"
	case set == dnsplan.SetCAA && s.cfg.CAA && s.cfg.CAAIssuer == "":
		return "unknown CA: set DNS_CAA_ISSUER"
	case set == dnsplan.SetCAA && !s.cfg.CAA:
		return "DNS_CAA=false and no CAA entries of Portcullis' are recorded"
	}
	return "not opted in"
}

// enableSigning turns DNSSEC signing on for d's zone (SignRequested).
func (s *Service) enableSigning(ctx context.Context, d *Domain) error {
	r, _, err := buildDNSSEC(d)
	if err != nil {
		return err
	}
	signer, ok := r.(dnssec.Signer)
	if !ok {
		return fmt.Errorf("%s can't sign the zone through its API", d.Provider)
	}
	zone, err := dnssec.FindZone(ctx, s.cfg.Resolvers, d.Name)
	if err != nil {
		return fmt.Errorf("finding the DNS zone of %s: %w", d.Name, err)
	}
	// The request judged (and, for a parent zone, confirmed) SignZone:
	// a zone found differently now is never signed in its place, and a
	// request without a judged zone is never signed (fail closed).
	if d.SignZone == "" {
		return fmt.Errorf("the request to sign %s names no zone: %w", d.Name, errSignZoneChanged)
	}
	if normZone(zone) != d.SignZone {
		return fmt.Errorf("the DNS zone of %s is %s now, not %s as requested: %w", d.Name, normZone(zone), d.SignZone, errSignZoneChanged)
	}
	// A parent zone judged signed (no confirmation) is judged again: one
	// that needs the confirmation now is never signed without it.
	if d.SignZone != d.Name && !d.SignConfirmed {
		z, need, err := s.zoneSigning(ctx, d.Name)
		if err != nil {
			return err
		}
		if need || z != d.SignZone {
			return fmt.Errorf("signing for %s turns on the whole zone %s now, which needs its confirmation: %w", d.Name, d.SignZone, errSignZoneChanged)
		}
	}
	if err := signer.EnableDNSSEC(ctx, zone); err != nil {
		return fmt.Errorf("turning on DNSSEC signing for %s: %w", strings.TrimSuffix(zone, "."), err)
	}
	s.logf("domain %s: DNSSEC signing turned on for the zone %s", d.Name, strings.TrimSuffix(zone, "."))
	return nil
}

// refreshChecks builds the domain's plan (public checks + provider view)
// and records caa_ok and dnssec from it.
func (s *Service) refreshChecks(ctx context.Context, name string, gen int, p dnsProvider) {
	s.mu.Lock()
	d, ok := s.doc.Domains[name]
	if !ok {
		s.mu.Unlock()
		return
	}
	snap := copyDomain(d)
	s.mu.Unlock()
	pctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	pl := s.finishPlan(s.buildPlan(pctx, snap, p))
	s.mu.Lock()
	s.plans[name] = cachedPlan{plan: pl, at: s.cfg.Now()}
	s.mu.Unlock()
	// caa_ok (contract §12.2): the CA would issue to the service's account.
	caaOK := s.cfg.CAA && s.cfg.CAAIssuer != "" && pl.CAA.WouldIssue
	s.update(name, gen, func(d *Domain) { d.CAAOK, d.DNSSEC = caaOK, string(pl.DNSSEC.State) })
}

// ── DNS plans (contract §12.2) ───────────────────────────

// planRefreshEvery throttles ?refresh=1: one build per name per 30 s.
const planRefreshEvery = 30 * time.Second

// planTimeout bounds one plan build.
const planTimeout = 60 * time.Second

// mainPlanKey is the main domain's key in plans (never a valid name).
const mainPlanKey = "@main"

type cachedPlan struct {
	plan dnsplan.Plan
	at   time.Time
}

// cachedLocked returns the cached plan to answer with, if any: always
// without refresh, within the throttle window with it. Caller holds mu.
func (s *Service) cachedLocked(key string, refresh bool) (dnsplan.Plan, bool) {
	c, ok := s.plans[key]
	if !ok {
		return dnsplan.Plan{}, false
	}
	if !refresh || s.cfg.Now().Sub(c.at) < planRefreshEvery {
		return c.plan, true
	}
	return dnsplan.Plan{}, false
}

// errNotEnrolled: plan() for a name the service doesn't hold.
var errNotEnrolled = errors.New("not enrolled")

// plan is the domain's plan, cached; refresh rebuilds it (throttled).
func (s *Service) plan(ctx context.Context, name string, refresh bool) (dnsplan.Plan, error) {
	s.mu.Lock()
	d, ok := s.doc.Domains[name]
	if !ok || d.Deleting {
		s.mu.Unlock()
		return dnsplan.Plan{}, errNotEnrolled
	}
	if pl, ok := s.cachedLocked(name, refresh); ok {
		s.mu.Unlock()
		return pl, nil
	}
	snap := copyDomain(d)
	s.mu.Unlock()
	p, err := buildProvider(snap)
	if err != nil {
		p = nil // read-only plan; the records step reports the error
	}
	pl := s.finishPlan(s.buildPlan(ctx, snap, p))
	s.mu.Lock()
	s.plans[name] = cachedPlan{plan: pl, at: s.cfg.Now()}
	s.mu.Unlock()
	return pl, nil
}

// mainRecheckUnhealthy bounds the age of a main plan that isn't healthy
// (planHealthy): a fix — by hand, or a resolver's negative cache of a
// fresh CAA expiring (RFC 2308, up to the SOA minimum) — shows within
// minutes, not RecheckEvery. Public lookups only: cheap.
const mainRecheckUnhealthy = 5 * time.Minute

// planHealthy: no item above Info, the CA would issue (false or unknown
// — no issuer — is not healthy: status reads it as a lost account) and
// the DNSSEC chain not broken.
func planHealthy(pl dnsplan.Plan) bool {
	if pl.DNSSEC.State == dnssec.Bogus || pl.DNSSEC.State == dnssec.DSMismatch || !pl.CAA.WouldIssue {
		return false
	}
	for _, it := range pl.Items {
		if it.Severity == dnsplan.SevWarning || it.Severity == dnsplan.SevProblem {
			return false
		}
	}
	return true
}

// mainMaxAge is how old the cached main plan may get: RecheckEvery when
// healthy, else min(RecheckEvery, mainRecheckUnhealthy).
func (s *Service) mainMaxAge(pl dnsplan.Plan) time.Duration {
	if planHealthy(pl) {
		return s.cfg.RecheckEvery
	}
	return min(s.cfg.RecheckEvery, mainRecheckUnhealthy)
}

// refreshMainPlan rebuilds the main domain's plan in the background when
// there is none or it is too old (mainMaxAge; as enrolled domains' plans
// are rebuilt by their records check), so every reader sees a fresh plan.
func (s *Service) refreshMainPlan(ctx context.Context) {
	s.mu.Lock()
	c, ok := s.plans[mainPlanKey]
	if s.mainBuilding || (ok && s.cfg.Now().Sub(c.at) < s.mainMaxAge(c.plan)) {
		s.mu.Unlock()
		return
	}
	s.mainBuilding = true
	gen := s.mainGen
	s.mu.Unlock()
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer func() {
			if r := recover(); r != nil {
				s.logf("main domain plan: panic recovered: %v", r)
			}
			s.mu.Lock()
			s.mainBuilding = false
			s.mu.Unlock()
		}()
		pctx, cancel := context.WithTimeout(ctx, planTimeout)
		defer cancel()
		if pl := s.buildMainPlan(pctx); ctx.Err() == nil {
			s.storeMainPlan(gen, pl)
		}
	}()
}

// storeMainPlan caches pl, built from generation gen, unless the main
// plan was invalidated since (a build that started before a refresh
// never overwrites the refreshed plan). Reports whether it stored.
func (s *Service) storeMainPlan(gen int, pl dnsplan.Plan) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if gen != s.mainGen {
		return false
	}
	s.plans[mainPlanKey] = cachedPlan{plan: pl, at: s.cfg.Now()}
	return true
}

// handleMainRefresh drops the cached main plan and answers a rebuilt one
// (not throttled: `./portcullis dns setup` and the CAA tighten / relax
// call it after the dns tool wrote the main domain's records, which the
// service can't see; otherwise the old plan stays up to RecheckEvery).
func (s *Service) handleMainRefresh(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.mainGen++
	delete(s.plans, mainPlanKey)
	s.mu.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), planTimeout)
	defer cancel()
	s.writeMainPlan(w, ctx, false)
}

// writeMainPlan answers the main plan, or 503 when there is none in time.
func (s *Service) writeMainPlan(w http.ResponseWriter, ctx context.Context, refresh bool) {
	pl, err := s.mainPlan(ctx, refresh)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	// The settle point is read again for every answer: a cached plan's
	// live CAA stands, but a flip that finished (or started) since shows.
	if s.cfg.RelaxDir != "" {
		pl.CAA = pl.CAA.WithSettle(dnsplan.ReadSettlePoint(s.cfg.RelaxDir))
	}
	writeJSON(w, http.StatusOK, pl)
}

// planFlight is one main-plan build shared by the requests waiting on it.
type planFlight struct {
	gen  int
	done chan struct{}
	pl   dnsplan.Plan
}

// mainPlan is the main domain's read-only plan (no credentials: public
// checks only, pinned to Traefik's account URI from main-domain.env).
// A build runs detached from ctx (single flight, planTimeout): when ctx
// ends first (a `status` that stopped waiting) the answer is the cached
// plan, and the build still finishes and is stored, so the refresh
// throttle engages for the next reader.
func (s *Service) mainPlan(ctx context.Context, refresh bool) (dnsplan.Plan, error) {
	s.mu.Lock()
	if pl, ok := s.cachedLocked(mainPlanKey, refresh); ok {
		s.mu.Unlock()
		return pl, nil
	}
	parent := s.runCtx
	if parent == nil {
		parent = context.Background()
	}
	f := s.mainFlight
	if f == nil || f.gen != s.mainGen {
		f = &planFlight{gen: s.mainGen, done: make(chan struct{})}
		s.mainFlight = f
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer close(f.done)
			defer func() {
				if r := recover(); r != nil {
					s.logf("main domain plan: panic recovered: %v", r)
				}
				s.mu.Lock()
				if s.mainFlight == f {
					s.mainFlight = nil
				}
				s.mu.Unlock()
			}()
			bctx, cancel := context.WithTimeout(parent, planTimeout)
			defer cancel()
			f.pl = s.buildMainPlan(bctx)
			// A build cut short is a plan of failed lookups: never cached.
			if bctx.Err() == nil {
				s.storeMainPlan(f.gen, f.pl)
			}
		}()
	}
	s.mu.Unlock()
	select {
	case <-f.done:
		return f.pl, nil
	case <-ctx.Done():
		s.mu.Lock()
		defer s.mu.Unlock()
		if c, ok := s.plans[mainPlanKey]; ok {
			return c.plan, nil
		}
		// Nothing to answer with: unavailable, never an empty plan that
		// could read as clean (M17).
		return dnsplan.Plan{}, errMainUnavailable
	}
}

// errMainUnavailable: no main plan in time and none cached (503).
var errMainUnavailable = errors.New("the main domain's DNS plan isn't ready yet: try again")

// buildMainPlan builds the main domain's read-only plan (no cache).
func (s *Service) buildMainPlan(ctx context.Context) dnsplan.Plan {
	sp := dnsplan.Spec{Name: s.cfg.MainDomain, IPv4: s.cfg.IPv4, IPv6: s.cfg.IPv6, CAA: s.cfg.CAA, Issuer: s.cfg.CAAIssuer,
		AccountURI: s.cfg.MainAccountURI, IODEF: s.cfg.CAAIODEF, Main: true}
	if s.cfg.HA {
		// The main domain's set is the front door's (it writes it).
		sp.HA = s.haSpecAddrs(nil)
	}
	if s.cfg.MailOn {
		sp.MailHost = s.cfg.MailHostname
		if sp.MailHost == "" {
			sp.MailHost = "mail." + s.cfg.MainDomain
		}
	}
	return s.finishPlan(dnsplan.Build(ctx, dnsplan.Input{Spec: sp, Resolvers: s.cfg.Resolvers, Now: s.cfg.Now(), RelaxDir: s.cfg.RelaxDir}))
}

// finishPlan drops the nomail recommendation for a name that sends the
// alert mail (ALERT_SMTP_FROM at it or under it, spec §3).
func (s *Service) finishPlan(pl dnsplan.Plan) dnsplan.Plan { return dropNoMailFor(pl, s.cfg.MailFrom) }

// dropNoMailFor removes the nomail recommendation when mailFrom's domain
// is the plan's name or under it (the service and the dns tool).
func dropNoMailFor(pl dnsplan.Plan, mailFrom string) dnsplan.Plan {
	_, dom, ok := strings.Cut(mailFrom, "@")
	dom = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(dom), "."))
	if !ok || dom == "" || (dom != pl.Name && !strings.HasSuffix(dom, "."+pl.Name)) {
		return pl
	}
	items := make([]dnsplan.Item, 0, len(pl.Items))
	for _, it := range pl.Items {
		if it.Set == dnsplan.SetNoMail && it.Status == dnsplan.StatusMissing && it.Severity == dnsplan.SevInfo {
			continue
		}
		items = append(items, it)
	}
	pl.Items = items
	return pl
}

func (s *Service) handlePlan(w http.ResponseWriter, r *http.Request) {
	name, ok := s.pathName(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), planTimeout)
	defer cancel()
	pl, err := s.plan(ctx, name, r.URL.Query().Get("refresh") == "1")
	if err != nil {
		writeError(w, http.StatusNotFound, name+" is not enrolled")
		return
	}
	writeJSON(w, http.StatusOK, pl)
}

func (s *Service) handleMainPlan(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), planTimeout)
	defer cancel()
	s.writeMainPlan(w, ctx, r.URL.Query().Get("refresh") == "1")
}

func (s *Service) handleAccount(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	uri := s.accountURILocked()
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]string{"ca_server": s.cfg.CAServer, "account_uri": uri, "caa_issuer": s.cfg.CAAIssuer})
}

// decodeStrict decodes exactly one JSON object with known fields only.
func decodeStrict(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	dec.DisallowUnknownFields()
	return dec.Decode(v) == nil && dec.Decode(&struct{}{}) == io.EOF
}

func (s *Service) handleApply(w http.ResponseWriter, r *http.Request) {
	name, ok := s.pathName(w, r)
	if !ok {
		return
	}
	var b struct {
		Sets []string `json:"sets"`
	}
	usage := `body must be {"sets": [...]} with sets from ` + strings.Join(dnsplan.Sets, ", ")
	if !decodeStrict(w, r, &b) || len(b.Sets) == 0 {
		writeError(w, http.StatusBadRequest, usage)
		return
	}
	for _, set := range b.Sets {
		if !contains(dnsplan.Sets, set) {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("unknown record set %q: %s", set, usage))
			return
		}
	}
	s.mu.Lock()
	d, exists := s.doc.Domains[name]
	if !exists || d.Deleting {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, name+" is not enrolled")
		return
	}
	// The mail set is written only while mail is on (PUT …/sets/mail):
	// applied with mail off it would remove the domain's own MX and SPF.
	if contains(b.Sets, dnsplan.SetMail) && !contains(d.Sets, dnsplan.SetMail) {
		s.mu.Unlock()
		writeError(w, http.StatusConflict, "mail is off for "+name+": PUT /domains/"+name+"/sets/mail turns it on")
		return
	}
	if contains(b.Sets, dnsplan.SetNoMail) && contains(d.Sets, dnsplan.SetMail) {
		s.mu.Unlock()
		writeError(w, http.StatusConflict, "mail is on for "+name+": its mail set replaces nomail (DELETE /domains/"+name+"/sets/mail first)")
		return
	}
	oldSets, oldDue, oldGens := d.Sets, d.DueSets, d.SetGens
	for _, set := range b.Sets {
		if set == dnsplan.SetNoMail && !contains(d.Sets, set) {
			d.Sets = append(append([]string(nil), d.Sets...), set)
		}
		markDue(d, set)
	}
	d.NextAttempt = time.Time{}
	err := s.store.Save(s.doc)
	if err != nil {
		d.Sets, d.DueSets, d.SetGens = oldSets, oldDue, oldGens
	}
	v := s.viewLocked(d)
	s.mu.Unlock()
	if err != nil {
		s.logf("dns apply %s: saving the store failed: %v", name, err)
		writeError(w, http.StatusInternalServerError, "saving the store failed")
		return
	}
	s.logf("domain %s: record sets due: %s", name, strings.Join(b.Sets, ", "))
	s.Kick()
	writeJSON(w, http.StatusAccepted, v)
}

func (s *Service) handleDNSSEC(w http.ResponseWriter, r *http.Request) {
	name, ok := s.pathName(w, r)
	if !ok {
		return
	}
	var b struct {
		Enable             *bool   `json:"enable"`
		ConfirmZoneSigning *string `json:"confirm_zone_signing"`
	}
	if !decodeStrict(w, r, &b) || b.Enable == nil || !*b.Enable {
		writeError(w, http.StatusBadRequest, `body must be {"enable": true[, "confirm_zone_signing": "<zone>"]} (signing is never turned off)`)
		return
	}
	s.mu.Lock()
	d, exists := s.doc.Domains[name]
	if !exists || d.Deleting {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, name+" is not enrolled")
		return
	}
	snap := copyDomain(d)
	s.mu.Unlock()
	if _, can, err := buildDNSSEC(snap); err != nil || !can {
		writeError(w, http.StatusConflict, snap.Provider+" can't sign the zone through its API")
		return
	}
	// Signing is zone-wide: when it would turn on for a zone that is not
	// the domain itself (an added subdomain: the main domain's zone, or
	// another parent) and isn't signed yet, the request must name that
	// zone (fail closed: an unreadable state counts as unsigned).
	zone, need, zerr := s.zoneSigning(r.Context(), name)
	if zerr != nil {
		writeError(w, http.StatusServiceUnavailable, zerr.Error())
		return
	}
	if need {
		got := ""
		if b.ConfirmZoneSigning != nil {
			got = normZone(*b.ConfirmZoneSigning)
		}
		if got != zone {
			msg := fmt.Sprintf("turning on DNSSEC signing for %s signs the whole zone %s, not only %s: confirm it with confirm_zone_signing %q", name, zone, name, zone)
			if got != "" {
				msg = fmt.Sprintf("confirm_zone_signing names %q, but signing for %s turns on the zone %s: confirm it with confirm_zone_signing %q", clipZone(got), name, zone, zone)
			}
			writeJSON(w, http.StatusConflict, map[string]string{"error": msg, "error_kind": ErrKindZoneSigningNeedsConfirm, "zone": zone})
			return
		}
	}
	s.mu.Lock()
	d, exists = s.doc.Domains[name]
	if !exists || d.Deleting {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, name+" is not enrolled")
		return
	}
	pr, pz, pc := d.SignRequested, d.SignZone, d.SignConfirmed
	d.SignRequested, d.SignZone, d.SignConfirmed, d.NextAttempt = true, zone, need, time.Time{}
	err := s.store.Save(s.doc)
	if err != nil {
		d.SignRequested, d.SignZone, d.SignConfirmed = pr, pz, pc
	}
	v := s.viewLocked(d)
	s.mu.Unlock()
	if err != nil {
		s.logf("dnssec %s: saving the store failed: %v", name, err)
		writeError(w, http.StatusInternalServerError, "saving the store failed")
		return
	}
	s.logf("domain %s: DNSSEC signing requested (zone %s)", name, zone)
	s.Kick()
	writeJSON(w, http.StatusAccepted, v)
}

// ErrKindZoneSigningNeedsConfirm is the 409's error_kind when signing
// would turn on for a zone other than the domain itself that isn't signed
// yet and the request didn't name it in confirm_zone_signing (contract
// §12.2).
const ErrKindZoneSigningNeedsConfirm = "zone_signing_needs_confirm"

// errSignZoneChanged: the records step found another zone than the one
// the signing request judged; the request is dropped.
var errSignZoneChanged = errors.New("request signing again")

// sameSignRequest: d still holds the signing request snap ran with (a
// newer request made meanwhile is kept for the next step).
func sameSignRequest(d, snap *Domain) bool {
	return d.SignRequested && d.SignZone == snap.SignZone && d.SignConfirmed == snap.SignConfirmed
}

func clearSignRequest(d *Domain) {
	d.SignRequested, d.SignZone, d.SignConfirmed = false, "", false
}

// zoneSigningWait bounds the request's zone lookup.
const zoneSigningWait = 20 * time.Second

// normZone is a zone as compared: lowercase, no trailing dot, trimmed.
func normZone(z string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(z)), ".")
}

// clipZone keeps an echoed confirmation short (it is the caller's text).
func clipZone(z string) string {
	if len(z) > 253 {
		return z[:253]
	}
	return z
}

// zoneSigning finds name's zone and whether turning signing on there
// needs the request to name it: the zone isn't name itself and it isn't
// signed — its state is unsigned or unknown (fail closed), or it serves
// no DNSKEY (a DS without keys is bogus, yet not signed). A zone that
// can't be found is an error (nothing is requested).
func (s *Service) zoneSigning(ctx context.Context, name string) (zone string, need bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, zoneSigningWait)
	defer cancel()
	r := dnssec.Check(ctx, s.cfg.Resolvers, name)
	zone = normZone(r.Zone)
	if zone == "" {
		return "", false, fmt.Errorf("the DNS zone of %s can't be found now: retry", name)
	}
	if zone == name {
		return zone, false, nil
	}
	return zone, r.State == dnssec.Unsigned || r.State == dnssec.Unknown || len(r.DS) == 0, nil
}

// buildPlan is d's plan (provider p may be nil: read-only).
func (s *Service) buildPlan(ctx context.Context, d *Domain, p dnsProvider) dnsplan.Plan {
	s.mu.Lock()
	// The pin wanted is the current account's (an account switch shows
	// the old pin as wrong); before any registration, the one written.
	uri := s.accountURILocked()
	if uri == "" {
		uri = d.CAAAccountURI
	}
	s.mu.Unlock()
	in := dnsplan.Input{Spec: s.spec(d, uri), ProviderName: d.Provider, NoWrite: noWrite(d.Provider), Resolvers: s.cfg.Resolvers, Now: s.cfg.Now()}
	if p != nil {
		in.Provider = p
		if zone, err := s.zoneOf(p, d.Name); err == nil {
			in.Zone = zone
		}
		if r, can, err := buildDNSSEC(d); err == nil {
			in.DNSSEC, in.CanSign = r, can
		}
	}
	return dnsplan.Build(ctx, in)
}

// wantAddrs are the addresses <name>'s records must show: the configured
// ones, or — the IPv4 unknown — the IPv4 the records were last set to
// (and the last IPv6 unless a configured one is known: a fresh IPv6
// always counts).
func (s *Service) wantAddrs(name string) (netip.Addr, netip.Addr) {
	if s.cfg.IPv4.IsValid() {
		return s.cfg.IPv4, s.cfg.IPv6
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.doc.Domains[name]
	if !ok {
		return netip.Addr{}, netip.Addr{}
	}
	v4, _ := netip.ParseAddr(d.AppliedIPv4)
	if s.cfg.IPv6.IsValid() {
		return v4, s.cfg.IPv6
	}
	v6, _ := netip.ParseAddr(d.AppliedIPv6)
	return v4, v6
}

// waitRecords polls the records check for up to RecordsWait.
func (s *Service) waitRecords(ctx context.Context, name string) error {
	deadline := time.Now().Add(s.cfg.RecordsWait)
	for {
		var err error
		if s.cfg.HA {
			err = s.checkRecordsHA(ctx, name, s.haAllowed(name))
		} else {
			v4, v6 := s.wantAddrs(name)
			err = s.checkRecords(ctx, name, v4, v6)
		}
		if err == nil || time.Now().Add(s.cfg.RecordsPoll).After(deadline) {
			return err
		}
		select {
		case <-ctx.Done():
			return errors.Join(err, ctx.Err())
		case <-time.After(s.cfg.RecordsPoll):
		}
	}
}

// dropRecords removes refs from list.
func dropRecords(list, refs []RecordRef) []RecordRef {
	var out []RecordRef
	for _, r := range list {
		if !containsRef(refs, r) {
			out = append(out, r)
		}
	}
	return out
}

func containsRef(list []RecordRef, r RecordRef) bool {
	for _, x := range list {
		if x == r {
			return true
		}
	}
	return false
}

func mergeRecords(old, add []RecordRef) []RecordRef {
	seen := map[RecordRef]bool{}
	var out []RecordRef
	for _, r := range append(append([]RecordRef(nil), old...), add...) {
		if !seen[r] {
			seen[r] = true
			out = append(out, r)
		}
	}
	return out
}

// mailBodyMax bounds PUT …/sets/mail (200 records with long DKIM TXT).
const mailBodyMax = 256 << 10

// handleMailPut is PUT /domains/{name}/sets/mail {"records": [...],
// "mail_hostname", "relay_include", "dmarc_floor", "wildcard", "draining"} (contract
// §12.2, §19.7): the set is judged by the shared mail rules
// (dnsplan.ValidateMailSet, 400 with the rule's text), then the records
// become the domain's MailWanted, mail goes into its Sets and nomail out
// of them (remembered as NoMailBeforeMail), both made due.
func (s *Service) handleMailPut(w http.ResponseWriter, r *http.Request) {
	name, ok := s.pathName(w, r)
	if !ok {
		return
	}
	var b struct {
		Records      []dnsplan.MailRecord `json:"records"`
		MailHostname *string              `json:"mail_hostname"`
		RelayInclude *string              `json:"relay_include"`
		DMARCFloor   *string              `json:"dmarc_floor"`
		Wildcard     *bool                `json:"wildcard"`
		Draining     *bool                `json:"draining"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, mailBodyMax))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil || dec.Decode(&struct{}{}) != io.EOF || b.Records == nil ||
		b.MailHostname == nil || b.RelayInclude == nil || b.DMARCFloor == nil || b.Wildcard == nil || b.Draining == nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf(`body must be {"records": [{"name", "type", "ttl", "value"}, ...], "mail_hostname", "relay_include", "dmarc_floor", "wildcard", "draining"} (at most %d KiB)`, mailBodyMax>>10))
		return
	}
	if len(b.Records) == 0 {
		writeError(w, http.StatusBadRequest, "the mail set needs records (DELETE /domains/"+name+"/sets/mail turns mail off)")
		return
	}
	// Never the main mail set's names (pathName's checkName already keeps
	// such a domain out; fail closed anyway). The Hub names MAIL_HOSTNAME;
	// it must be this service's.
	host := s.cfg.MailHostname
	if host == "" {
		host = "mail." + s.cfg.MainDomain
	}
	if !strings.EqualFold(strings.TrimSuffix(*b.MailHostname, "."), host) {
		writeError(w, http.StatusBadRequest, "mail_hostname "+*b.MailHostname+" isn't MAIL_HOSTNAME "+host)
		return
	}
	if *b.DMARCFloor != "none" && *b.DMARCFloor != "quarantine" && *b.DMARCFloor != "reject" {
		writeError(w, http.StatusBadRequest, "dmarc_floor must be none, quarantine or reject")
		return
	}
	rc := dnsplan.RuleContext{Domain: name, MailHostname: host, RelayInclude: *b.RelayInclude, DMARCFloor: *b.DMARCFloor, Wildcard: *b.Wildcard, Draining: *b.Draining}
	if err := dnsplan.ValidateMailSet(rc, b.Records); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := dnsplan.ValidateMail(name, b.Records); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if dnsplan.MailNameOwned(name, host) {
		writeError(w, http.StatusBadRequest, "MAIL_HOSTNAME "+host+" is a name of "+name+"'s mail set")
		return
	}
	for _, rec := range b.Records {
		// ValidateMail keeps every name under name.
		if n := strings.ToLower(strings.TrimSuffix(rec.Name, ".")); n == host || strings.HasSuffix(n, "."+host) {
			writeError(w, http.StatusBadRequest, rec.Type+" "+n+": at or under MAIL_HOSTNAME "+host+" (the main domain's mail)")
			return
		}
	}
	s.updateMailSet(w, name, func(d *Domain) {
		if contains(d.Sets, dnsplan.SetNoMail) {
			d.NoMailBeforeMail = true
		}
		d.Sets = withSet(without(d.Sets, dnsplan.SetNoMail), dnsplan.SetMail)
		markDue(d, dnsplan.SetNoMail)
		markDue(d, dnsplan.SetMail)
		d.MailWanted = b.Records
	}, fmt.Sprintf("mail set wanted (%d records)", len(b.Records)))
}

// handleMailDelete is DELETE /domains/{name}/sets/mail: mail leaves Sets
// and is made due (its records are removed); nomail comes back, made due,
// when it was on before mail.
func (s *Service) handleMailDelete(w http.ResponseWriter, r *http.Request) {
	name, ok := s.pathName(w, r)
	if !ok {
		return
	}
	s.updateMailSet(w, name, func(d *Domain) {
		d.Sets = without(d.Sets, dnsplan.SetMail)
		markDue(d, dnsplan.SetMail)
		if d.NoMailBeforeMail {
			d.Sets = withSet(d.Sets, dnsplan.SetNoMail)
			markDue(d, dnsplan.SetNoMail)
		}
		d.NoMailBeforeMail, d.MailWanted = false, nil
	}, "mail set off")
}

// updateMailSet applies f to the enrolled domain name and saves (on a
// failed save nothing changes), then kicks the worker: 202 with the view.
func (s *Service) updateMailSet(w http.ResponseWriter, name string, f func(d *Domain), what string) {
	s.mu.Lock()
	d, exists := s.doc.Domains[name]
	if !exists || d.Deleting {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, name+" is not enrolled")
		return
	}
	old := *d
	f(d)
	d.NextAttempt = time.Time{}
	err := s.store.Save(s.doc)
	if err != nil {
		*d = old
	}
	v := s.viewLocked(d)
	s.mu.Unlock()
	if err != nil {
		s.logf("mail set %s: saving the store failed: %v", name, err)
		writeError(w, http.StatusInternalServerError, "saving the store failed")
		return
	}
	s.logf("domain %s: %s", name, what)
	s.Kick()
	writeJSON(w, http.StatusAccepted, v)
}

// markDue makes set due on d's next records step and counts the request
// (SetGens, a fresh map: snapshots share none).
func markDue(d *Domain, set string) {
	d.DueSets = withSet(d.DueSets, set)
	g := maps.Clone(d.SetGens)
	if g == nil {
		g = map[string]int{}
	}
	g[set]++
	d.SetGens = g
}

// withSet / without return a new list with / without x.
func withSet(list []string, x string) []string {
	if contains(list, x) {
		return list
	}
	return append(append([]string(nil), list...), x)
}

func without(list []string, x string) []string {
	var out []string
	for _, y := range list {
		if y != x {
			out = append(out, y)
		}
	}
	return out
}
