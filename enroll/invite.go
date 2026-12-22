package main

// One-time invite links: the only way a user gets a first passkey (there are
// no passwords in the browser flow).
//
//	Hub:  POST http://enroll:8444/internal/invites  (Bearer <shared secret file>,
//	      {"username"} → 201 {"url","expires_at"}; refuses admin and
//	      portcullis-hub with 409 — integration contract §9.4)
//	Hub:  GET  http://enroll:8444/internal/certificates (same bearer) → 200
//	      {"certificates":[{"user","serial","kind","not_before","not_after",
//	      "revoked"}]} for both mounts, 503 when Vault (revocation state
//	      included) can't be read
//	Hub:  the certificate actions on the same listener and bearer
//	      (certapi.go): browser certificates, YubiKey issue / renew, revoke
//	CLI:  portcullis invite <user> → `enroll invite <user>` in this container
//	      → POST http://127.0.0.1:8446/internal/invites (loopback, no secret:
//	      reachable only through docker exec; the one way to get a link for
//	      the bootstrap `admin`)
//	      ← https://enroll.<domain>/invite/<token>     (single use, 72 h)
//
//	GET  /invite/<token>     public page "Set up your passkey" (does NOT use the
//	                         token: link previews / scanners must not burn it)
//	POST /invite/<token>     same-origin form: adds the required action
//	                         webauthn-register-passwordless to the Keycloak user
//	                         (service account portcullis-enroll, manage-users),
//	                         then consumes the token, sets a 10-minute
//	                         redemption cookie, 303 to oauth2-proxy with
//	                         kc_idp_hint=portcullis-invite, prompt=login
//	GET  /invite/authorize   Keycloak's identity provider "portcullis-invite"
//	                         sends the browser here; with the redemption cookie
//	                         we answer with a one-time code for that user
//	POST :8445/oidc/token    Keycloak exchanges the code (client secret + PKCE)
//	GET  :8445/oidc/jwks     for an ES256 id_token: sub = preferred_username = user
//
// Keycloak links the identity to the existing LLDAP user (first broker
// login: detect existing user + auto link, never create), its post-broker
// flow records the session with amr `inv` and ends with portcullis-template
// (contract §8 "Invite links"), and the required action makes the user
// register a passkey before the session exists. The browser then lands
// on the invite's landing page.
//
// Security: 256-bit tokens, stored as SHA-256 only, single use, expiry
// (default 72h, max 7d), bound to one LLDAP user, a new invite revokes the
// user's older ones; the redemption cookie is
// HttpOnly/Secure/SameSite=Lax, scoped to /invite/ and single use; codes live
// 60 s, are single use and bound to client, redirect URI, nonce and the PKCE
// challenge. All state is in memory: restarting enroll invalidates pending
// invites (issue a new one). Failed attempts are rate limited per client IP
// and every step is logged (INVITE ...; never the token or link).

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	inviteIdPAlias    = "portcullis-invite"
	inviteClientID    = "keycloak"
	inviteCookie      = "portcullis_invite"
	inviteDefaultTTL  = 72 * time.Hour
	inviteMaxTTL      = 7 * 24 * time.Hour
	redemptionTTL     = 10 * time.Minute
	codeTTL           = 60 * time.Second
	idTokenTTL        = 5 * time.Minute
	inviteAPIAddr     = ":8444"          // Hub, bearer secret
	inviteLocalAddr   = "127.0.0.1:8446" // `enroll invite` via docker exec
	hubServiceAccount = "portcullis-hub"
	// readinessUser: the name LLDAP's Kubernetes readiness probe logs in as
	// (charts/portcullis/templates/lldap.yaml): it must never exist, so no
	// invite is ever made for it (Task 33b ruling).
	readinessUser      = "portcullis-readiness-none"
	bootstrapAdmin     = "admin"
	inviteFailPerMin   = 20
	inviteTokenPattern = `^[A-Za-z0-9_-]{43}$`
)

var inviteTokenRe = regexp.MustCompile(inviteTokenPattern)

// APICreated: made through the Hub's API (not the server's CLI). Such an
// invite must never hand over an administrator, so the user's groups are
// checked again at every later step (the user may have been added to
// lldap_admin after the invite was created).
//
// Authenticator: the Hub asked for the authenticator-app step too (only an
// API invite; the server's CLI never sets it): the redeem adds
// CONFIGURE_TOTP after the passkey action.
type invite struct {
	User          string
	Landing       string
	Expires       time.Time
	APICreated    bool
	Authenticator bool
}

type redemption struct {
	User          string
	Landing       string
	Expires       time.Time
	APICreated    bool
	Authenticator bool
}

type authCode struct {
	APICreated  bool
	User        string
	Nonce       string
	RedirectURI string
	Challenge   string
	Expires     time.Time
}

var (
	errNoUser     = errors.New("no such LLDAP user")
	errProtected  = errors.New("protected account: administrators are recovered from the server only (./portcullis invite <user>)")
	errGroupCheck = errors.New("cannot verify the user's groups in LLDAP; refusing the invite")
	// errNameNotEligible: a username outside usernameRe (the LLDAP
	// grammar), refused before any lookup at every checkNotProtected step
	// (ruling 2026-12-22: its own 403, never errGroupCheck's "directory
	// not reachable" 503). The text never names the account.
	errNameNotEligible = errors.New("this account can't use a setup link; ask an administrator")
)

type inviteService struct {
	domain       string
	clientSecret string // Keycloak ⇄ enroll OIDC client secret
	apiSecret    string // Hub ⇄ enroll invite API bearer secret
	// nodeadmSecret (HA, §17.5): nodeadm's own bearer; it signs and revokes
	// only nodeadm's three pki_node roles (nodes.go), nothing else.
	nodeadmSecret string
	lookupUser    func(string) (*User, error)
	// userGroups lists the LLDAP groups of a user; protectedGroups are the
	// groups whose members only the server may invite (lldap_admin & co.).
	userGroups      func(string) ([]string, error)
	protectedGroups map[string]bool
	// requirePasskey adds webauthn-register-passwordless to the Keycloak user.
	requirePasskey func(string) error
	// requireTotp adds CONFIGURE_TOTP to the Keycloak user (an invite with
	// Authenticator, after requirePasskey); nil = such invites are refused.
	requireTotp func(string) error
	// listCertificates lists the issued client certificates of both
	// mounts with their revocation state (GET /internal/certificates,
	// contract §9.4).
	listCertificates func(context.Context) ([]certRecord, error)
	// The certificate actions (certapi.go, contract §9.4), injected by
	// main like listCertificates; nil = 503.
	issueBrowser func(ctx context.Context, user string, days, maxDays, maxActive int) (*browserCertResult, error)
	issueYubiKey func(ctx context.Context, user, csrPEM string) (*yubiKeyCertResult, error)
	renewYubiKey func(ctx context.Context, user, presentedPEM, csrPEM string) (*yubiKeyCertResult, error)
	revoke       func(ctx context.Context, user, serial string) error
	// SSH (ssh.go, contract §18.8): Vault's SSH mounts (*Config) and the
	// LLDAP lookup a user certificate needs; nil = 503.
	ssh           sshBackend
	sshUserExists func(string) error
	// Node certificates (nodes.go, contract §17); nil = 503.
	signNode   func(ctx context.Context, role, cn, csrPEM string, nodeadm bool) (*nodeCertResult, error)
	revokeNode func(ctx context.Context, serial string, nodeadm bool) error
	now        func() time.Time

	mu          sync.Mutex
	invites     map[string]*invite     // sha256(token) → invite
	redemptions map[string]*redemption // sha256(cookie) → redemption
	codes       map[string]*authCode   // sha256(code) → code
	fails       map[string][]time.Time // client IP → recent failures

	key *ecdsa.PrivateKey
	kid string
}

func newInviteService(domain, clientSecret, apiSecret string, lookupUser func(string) (*User, error), requirePasskey, requireTotp func(string) error) (*inviteService, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return &inviteService{
		domain: domain, clientSecret: clientSecret, apiSecret: apiSecret, lookupUser: lookupUser,
		requirePasskey: requirePasskey, requireTotp: requireTotp, now: clockNow,
		invites: map[string]*invite{}, redemptions: map[string]*redemption{},
		codes: map[string]*authCode{}, fails: map[string][]time.Time{},
		key: key, kid: randomToken(9),
	}, nil
}

func randomToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func hashKey(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func (s *inviteService) issuer() string { return "https://enroll." + s.domain + "/invite" }
func (s *inviteService) redirectURI() string {
	return "https://auth." + s.domain + "/realms/portcullis/broker/" + inviteIdPAlias + "/endpoint"
}

// validLanding: https on the domain or one of its subdomains, no userinfo.
// A host with any non-ASCII byte (after url.Parse's unescaping) is refused
// before folding: strings.ToLower maps U+0130 to "i" and U+212A to "k",
// browsers' IDNA doesn't, so "https://p\u0130xel.com/" matched pixel.com
// but landed on xn--pixel-8fd.com (an open redirect).
func (s *inviteService) validLanding(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Host == "" || u.Port() != "" {
		return false
	}
	h := u.Hostname()
	for i := 0; i < len(h); i++ {
		if h[i] >= 0x80 {
			return false
		}
	}
	h = strings.ToLower(h)
	return h == s.domain || strings.HasSuffix(h, "."+s.domain)
}

// gc drops expired state; callers hold s.mu.
func (s *inviteService) gc() {
	now := s.now()
	for k, v := range s.invites {
		if now.After(v.Expires) {
			delete(s.invites, k)
		}
	}
	for k, v := range s.redemptions {
		if now.After(v.Expires) {
			delete(s.redemptions, k)
		}
	}
	for k, v := range s.codes {
		if now.After(v.Expires) {
			delete(s.codes, k)
		}
	}
	for ip, ts := range s.fails {
		keep := ts[:0]
		for _, t := range ts {
			if now.Sub(t) < time.Minute {
				keep = append(keep, t)
			}
		}
		if len(keep) == 0 {
			delete(s.fails, ip)
		} else {
			s.fails[ip] = keep
		}
	}
}

// limited reports whether the client IP exceeded the failure budget.
func (s *inviteService) limited(ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gc()
	return len(s.fails[ip]) >= inviteFailPerMin
}

func (s *inviteService) fail(ip string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fails[ip] = append(s.fails[ip], s.now())
}

// inviteOptions are a Hub invite's options (POST /internal/invites).
type inviteOptions struct {
	// Authenticator: also set up an authenticator app (CONFIGURE_TOTP on
	// redeem, after the passkey). Never from the loopback (CLI) path.
	Authenticator bool
}

// errAuthenticatorCLI: the loopback path never asks for the authenticator
// step (the Hub's invite does, contract §9.4).
var errAuthenticatorCLI = errors.New("the authenticator-app step is only for setup links made in the Hub")

// errAuthenticatorUnavailable: this enroll has no way to add CONFIGURE_TOTP
// (requireTotp not wired): the option is refused (503), never dropped.
var errAuthenticatorUnavailable = errors.New("the authenticator-app step isn't available on this server")

// Create registers a new invite and returns its token. allowAdmin is true
// only for the loopback (docker exec) path.
func (s *inviteService) Create(user, landing string, ttl time.Duration, allowAdmin bool, opt inviteOptions) (string, time.Time, error) {
	if reservedUser(user) || (strings.EqualFold(user, bootstrapAdmin) && !allowAdmin) {
		return "", time.Time{}, errProtected
	}
	if opt.Authenticator && allowAdmin {
		return "", time.Time{}, errAuthenticatorCLI
	}
	if opt.Authenticator && s.requireTotp == nil {
		return "", time.Time{}, errAuthenticatorUnavailable
	}
	if !allowAdmin {
		if err := s.checkNotProtected(user, "create"); err != nil {
			return "", time.Time{}, err
		}
	}
	if ttl <= 0 {
		ttl = inviteDefaultTTL
	}
	if ttl > inviteMaxTTL {
		return "", time.Time{}, fmt.Errorf("ttl above %s", inviteMaxTTL)
	}
	if landing == "" {
		landing = "https://" + s.domain + "/"
	}
	if !s.validLanding(landing) {
		return "", time.Time{}, fmt.Errorf("landing URL must be https://%s or a subdomain", s.domain)
	}
	u, err := s.lookupUser(user)
	if err != nil || u == nil || u.Username != user {
		return "", time.Time{}, errNoUser
	}
	token := randomToken(32)
	exp := s.now().Add(ttl)
	s.mu.Lock()
	s.gc()
	revoked := 0
	for k, v := range s.invites {
		if v.User == u.Username {
			delete(s.invites, k)
			revoked++
		}
	}
	s.invites[hashKey(token)] = &invite{User: u.Username, Landing: landing, Expires: exp, APICreated: !allowAdmin,
		Authenticator: opt.Authenticator}
	s.mu.Unlock()
	log.Printf("INVITE created user=%s expires=%s landing=%s authenticator=%t revoked=%d", u.Username,
		exp.UTC().Format(time.RFC3339), landing, opt.Authenticator, revoked)
	return token, exp, nil
}

// reservedUser: the Hub's account or LLDAP's readiness name, compared
// case-insensitively as LLDAP does (final review M6).
func reservedUser(user string) bool {
	return strings.EqualFold(user, hubServiceAccount) || strings.EqualFold(user, readinessUser)
}

// checkNotProtected: nil unless the user is (now) in a protected group
// (errProtected; the user's outstanding API invites, redemptions and codes
// are cancelled) or the lookup fails (errGroupCheck, fail closed). An invite
// hands over the account: whoever holds the API secret must not be able to
// take over an administrator.
//
// A name outside usernameRe (the Hub's LLDAP grammar) is refused as
// errNameNotEligible before any lookup: the group check can't vouch for it
// (LLDAP's member search answers no groups for DN-special characters),
// so it fails closed with its own 403 rather than errProtected, which
// would claim the account is an administrator's (and cancel its API
// invites by a name that may not be anyone's), or errGroupCheck, which
// says the directory is down. The log line leaves the name out.
func (s *inviteService) checkNotProtected(user, step string) error {
	if reservedUser(user) || strings.EqualFold(user, bootstrapAdmin) {
		s.cancelAPI(user)
		return errProtected
	}
	if !usernameRe.MatchString(user) {
		log.Printf("INVITE refused step=%s: the username is outside the LLDAP username grammar; its groups can't be verified", step)
		return errNameNotEligible
	}
	if s.userGroups == nil {
		return errGroupCheck
	}
	groups, err := s.userGroups(user)
	if err != nil {
		log.Printf("INVITE refused user=%s step=%s: group lookup: %v", user, step, err)
		return errGroupCheck
	}
	for _, g := range groups {
		if s.protectedGroups[g] {
			n := s.cancelAPI(user)
			log.Printf("INVITE refused user=%s step=%s: member of protected group %s (API invite); cancelled %d pending", user, step, g, n)
			return errProtected
		}
	}
	return nil
}

// cancelAPI drops every API-created invite, redemption and code of a user.
func (s *inviteService) cancelAPI(user string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for k, v := range s.invites {
		if v.User == user && v.APICreated {
			delete(s.invites, k)
			n++
		}
	}
	for k, v := range s.redemptions {
		if v.User == user && v.APICreated {
			delete(s.redemptions, k)
			n++
		}
	}
	for k, v := range s.codes {
		if v.User == user && v.APICreated {
			delete(s.codes, k)
			n++
		}
	}
	return n
}

func (s *inviteService) peek(token string) *invite {
	if !inviteTokenRe.MatchString(token) {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gc()
	if inv := s.invites[hashKey(token)]; inv != nil {
		c := *inv
		return &c
	}
	return nil
}

// consume removes the invite (single use) and returns it.
func (s *inviteService) consume(token string) *invite {
	if !inviteTokenRe.MatchString(token) {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gc()
	k := hashKey(token)
	inv := s.invites[k]
	delete(s.invites, k)
	return inv
}

func clientIP(r *http.Request) string {
	// Traefik is the only peer that reaches the public port; it appends the
	// client address as the last X-Forwarded-For entry.
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		return strings.TrimSpace(parts[len(parts)-1])
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func noStore(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Robots-Tag", "noindex")
}

func (s *inviteService) page(w http.ResponseWriter, status int, data map[string]any) {
	noStore(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	data["Domain"] = s.domain
	render(w, "invite.html", data)
}

func (s *inviteService) refuseProtected(w http.ResponseWriter, err error) {
	if errors.Is(err, errNameNotEligible) {
		s.page(w, http.StatusForbidden, map[string]any{
			"Error": "This account can't use a setup link. Ask an administrator.",
		})
		return
	}
	if errors.Is(err, errGroupCheck) {
		s.page(w, http.StatusServiceUnavailable, map[string]any{
			"Error": "The directory is not reachable right now. Try the same link again in a minute.",
		})
		return
	}
	s.page(w, http.StatusForbidden, map[string]any{
		"Error": "This link can no longer be used: the account is now an administrator account. Administrators get their setup link from the server (./portcullis invite).",
	})
}

func (s *inviteService) gone(w http.ResponseWriter, r *http.Request, why string) {
	ip := clientIP(r)
	s.fail(ip)
	log.Printf("INVITE rejected ip=%s reason=%q", ip, why) // never the token
	s.page(w, http.StatusNotFound, map[string]any{
		"Error": "This setup link is invalid, expired or already used. Ask an administrator for a new one.",
	})
}

// GET /invite/{token}
func (s *inviteService) handleShow(w http.ResponseWriter, r *http.Request) {
	if s.limited(clientIP(r)) {
		http.Error(w, "too many attempts, try again in a minute", http.StatusTooManyRequests)
		return
	}
	inv := s.peek(r.PathValue("token"))
	if inv == nil {
		s.gone(w, r, "unknown or expired token (show)")
		return
	}
	log.Printf("INVITE opened user=%s ip=%s", inv.User, clientIP(r))
	s.page(w, http.StatusOK, map[string]any{"User": inv.User, "Expires": inv.Expires.UTC().Format("2006-01-02 15:04 MST")})
}

// POST /invite/{token} — same-origin only (http.CrossOriginProtection wraps
// the mux), so a third-party page cannot log a victim into an attacker's
// invite (login CSRF).
func (s *inviteService) handleRedeem(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if s.limited(ip) {
		http.Error(w, "too many attempts, try again in a minute", http.StatusTooManyRequests)
		return
	}
	inv := s.peek(r.PathValue("token"))
	if inv == nil {
		s.gone(w, r, "unknown, expired or used token (redeem)")
		return
	}
	if inv.APICreated {
		if err := s.checkNotProtected(inv.User, "redeem"); err != nil {
			s.refuseProtected(w, err)
			return
		}
	}
	// Keycloak first: if it is down the link stays usable. The
	// authenticator step only after the passkey's, and a failure of either
	// leaves the link unused (P35); both actions are added once.
	err := s.requirePasskey(inv.User)
	if err == nil && inv.Authenticator {
		if s.requireTotp == nil {
			err = errAuthenticatorUnavailable
		} else {
			err = s.requireTotp(inv.User)
		}
	}
	if err != nil {
		log.Printf("INVITE redeem failed user=%s: keycloak: %v", inv.User, err)
		s.page(w, http.StatusServiceUnavailable, map[string]any{
			"Error": "The sign-in service is not reachable right now. Try the same link again in a minute.",
		})
		return
	}
	if inv = s.consume(r.PathValue("token")); inv == nil {
		s.gone(w, r, "token used concurrently (redeem)")
		return
	}
	cookie := randomToken(32)
	s.mu.Lock()
	s.redemptions[hashKey(cookie)] = &redemption{User: inv.User, Landing: inv.Landing, Expires: s.now().Add(redemptionTTL),
		APICreated: inv.APICreated, Authenticator: inv.Authenticator}
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name: inviteCookie, Value: cookie, Path: "/invite/", MaxAge: int(redemptionTTL.Seconds()),
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
	log.Printf("INVITE redeemed user=%s ip=%s authenticator=%t", inv.User, ip, inv.Authenticator)
	q := url.Values{
		"rd":          {inv.Landing},
		"kc_idp_hint": {inviteIdPAlias},
		// Skip an SSO cookie of whoever used this browser before.
		"prompt": {"login"},
	}
	noStore(w)
	http.Redirect(w, r, "https://auth."+s.domain+"/oauth2/start?"+q.Encode(), http.StatusSeeOther)
}

// GET /invite/authorize — the OIDC authorization endpoint Keycloak's
// identity provider redirects to. Never redirects anywhere but the exact
// broker endpoint.
func (s *inviteService) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if s.limited(ip) {
		http.Error(w, "too many attempts, try again in a minute", http.StatusTooManyRequests)
		return
	}
	q := r.URL.Query()
	if q.Get("client_id") != inviteClientID || q.Get("redirect_uri") != s.redirectURI() ||
		q.Get("response_type") != "code" || q.Get("state") == "" ||
		q.Get("code_challenge") == "" || q.Get("code_challenge_method") != "S256" {
		s.gone(w, r, "bad authorization request")
		return
	}
	c, err := r.Cookie(inviteCookie)
	if err != nil {
		s.gone(w, r, "no redemption cookie (open the setup link in this browser)")
		return
	}
	s.mu.Lock()
	s.gc()
	k := hashKey(c.Value)
	red := s.redemptions[k]
	delete(s.redemptions, k)
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: inviteCookie, Value: "", Path: "/invite/", MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	if red == nil {
		s.gone(w, r, "unknown, expired or used redemption")
		return
	}
	if red.APICreated {
		if err := s.checkNotProtected(red.User, "authorize"); err != nil {
			s.refuseProtected(w, err)
			return
		}
	}
	code := randomToken(32)
	s.mu.Lock()
	s.codes[hashKey(code)] = &authCode{
		User: red.User, Nonce: q.Get("nonce"), RedirectURI: s.redirectURI(),
		Challenge: q.Get("code_challenge"), Expires: s.now().Add(codeTTL), APICreated: red.APICreated,
	}
	s.mu.Unlock()
	log.Printf("INVITE authorize user=%s ip=%s", red.User, ip)
	noStore(w)
	http.Redirect(w, r, s.redirectURI()+"?"+url.Values{"code": {code}, "state": {q.Get("state")}}.Encode(), http.StatusFound)
}

func oidcError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"error": code})
}

// POST /oidc/token (internal port; Keycloak only).
func (s *inviteService) handleToken(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		oidcError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	id, secret, basic := r.BasicAuth()
	if !basic {
		id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	if s.clientSecret == "" || id != inviteClientID ||
		subtle.ConstantTimeCompare([]byte(secret), []byte(s.clientSecret)) != 1 {
		log.Printf("INVITE token rejected: client authentication failed")
		oidcError(w, http.StatusUnauthorized, "invalid_client")
		return
	}
	if r.PostForm.Get("grant_type") != "authorization_code" {
		oidcError(w, http.StatusBadRequest, "unsupported_grant_type")
		return
	}
	s.mu.Lock()
	s.gc()
	k := hashKey(r.PostForm.Get("code"))
	ac := s.codes[k]
	delete(s.codes, k)
	s.mu.Unlock()
	if ac == nil || r.PostForm.Get("redirect_uri") != ac.RedirectURI {
		log.Printf("INVITE token rejected: unknown, expired or used code")
		oidcError(w, http.StatusBadRequest, "invalid_grant")
		return
	}
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if subtle.ConstantTimeCompare([]byte(base64.RawURLEncoding.EncodeToString(sum[:])), []byte(ac.Challenge)) != 1 {
		log.Printf("INVITE token rejected: PKCE verifier mismatch user=%s", ac.User)
		oidcError(w, http.StatusBadRequest, "invalid_grant")
		return
	}
	if ac.APICreated {
		if err := s.checkNotProtected(ac.User, "token"); err != nil {
			status := http.StatusBadRequest
			if errors.Is(err, errNameNotEligible) {
				// Its own status; the token endpoint's body shape and
				// fixed code stay (never the name).
				status = http.StatusForbidden
			}
			oidcError(w, status, "invalid_grant")
			return
		}
	}
	now := s.now()
	claims := map[string]any{
		"iss": s.issuer(), "sub": ac.User, "aud": inviteClientID,
		"iat": now.Unix(), "exp": now.Add(idTokenTTL).Unix(), "auth_time": now.Unix(),
		"preferred_username": ac.User,
	}
	if ac.Nonce != "" {
		claims["nonce"] = ac.Nonce
	}
	idt, err := s.signJWT(claims)
	if err != nil {
		oidcError(w, http.StatusInternalServerError, "server_error")
		return
	}
	log.Printf("INVITE token issued user=%s", ac.User)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(map[string]any{
		"access_token": randomToken(32), "token_type": "Bearer", "expires_in": 60, "id_token": idt,
	})
}

// signJWT signs the id_token (ES256, kid = the JWKS key's id).
func (s *inviteService) signJWT(claims map[string]any) (string, error) {
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: s.key, KeyID: s.kid}},
		(&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		return "", err
	}
	return jwt.Signed(signer).Claims(claims).Serialize()
}

// GET /oidc/jwks (internal port).
func (s *inviteService) handleJWKS(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
		Key: &s.key.PublicKey, KeyID: s.kid, Algorithm: string(jose.ES256), Use: "sig",
	}}})
}

// inviteRequest is POST /internal/invites' body, strict (P13): exactly
// these keys, anything else is a 400. The CLI never sends authenticator.
type inviteRequest struct {
	Username      string `json:"username"`
	TTL           string `json:"ttl,omitempty"`
	Landing       string `json:"landing,omitempty"`
	Authenticator bool   `json:"authenticator,omitempty"`
}

func jsonError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

// apiAuthorized checks the Hub's bearer secret (constant time) and answers
// 401 when it is missing, empty, under another scheme or wrong.
func (s *inviteService) apiAuthorized(w http.ResponseWriter, r *http.Request) bool {
	h := r.Header.Get("Authorization")
	got, ok := strings.CutPrefix(h, "Bearer ")
	if s.apiSecret == "" || !ok || got == "" ||
		subtle.ConstantTimeCompare([]byte(got), []byte(s.apiSecret)) != 1 {
		log.Printf("INVITE api rejected: bad or missing bearer secret (%s %s, remote=%s)", r.Method, r.URL.Path, r.RemoteAddr)
		jsonError(w, http.StatusUnauthorized, "invalid invite API secret")
		return false
	}
	return true
}

// certListTimeout bounds one GET /internal/certificates, under the Hub's
// 20 s client timeout (a var for the tests).
var certListTimeout = 15 * time.Second

// GET /internal/certificates (contract §9.4): the issued YubiKey (pki_int)
// and browser (pki_file) client certificates, for the Hub's sign-in inventory. Same bearer as the
// invite API. Any failure, revocation state included, is a 503: the Hub
// then treats every certificate as unknown — never a guessed revoked:false.
// The whole listing runs on the request's context with a certListTimeout
// deadline; past it the answer is a 503 whatever the listing is doing.
func (s *inviteService) handleAPICertificates(w http.ResponseWriter, r *http.Request) {
	if !s.apiAuthorized(w, r) {
		return
	}
	list := s.listCertificates
	if list == nil {
		jsonError(w, http.StatusServiceUnavailable, "certificates unavailable")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), certListTimeout)
	defer cancel()
	type result struct {
		certs []certRecord
		err   error
	}
	done := make(chan result, 1)
	go func() {
		c, err := list(ctx)
		done <- result{c, err}
	}()
	var res result
	select {
	case res = <-done:
	case <-ctx.Done():
		res.err = fmt.Errorf("listing the certificates: %w", ctx.Err())
	}
	certs, err := res.certs, res.err
	if err == nil && ctx.Err() != nil {
		err = fmt.Errorf("listing the certificates: %w", ctx.Err())
	}
	if err != nil {
		log.Printf("CERTIFICATES api: %v", err)
		jsonError(w, http.StatusServiceUnavailable, "cannot read the issued certificates from Vault")
		return
	}
	if certs == nil {
		certs = []certRecord{}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(map[string]any{"certificates": certs})
}

// POST /internal/invites. local = the loopback listener (docker exec): no
// secret, may invite the bootstrap admin. Otherwise Bearer <apiSecret>.
func (s *inviteService) handleAPICreate(local bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !local && !s.apiAuthorized(w, r) {
			return
		}
		var req inviteRequest
		dec := json.NewDecoder(io.LimitReader(r.Body, 4096))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil || dec.More() {
			jsonError(w, http.StatusBadRequest, "body must be JSON {\"username\", \"ttl\", \"landing\", \"authenticator\"}")
			return
		}
		var ttl time.Duration
		if req.TTL != "" {
			d, err := time.ParseDuration(req.TTL)
			if err != nil {
				jsonError(w, http.StatusBadRequest, "bad ttl")
				return
			}
			ttl = d
		}
		token, exp, err := s.Create(strings.TrimSpace(req.Username), req.Landing, ttl, local,
			inviteOptions{Authenticator: req.Authenticator})
		switch {
		case errors.Is(err, errProtected):
			jsonError(w, http.StatusConflict, err.Error())
			return
		case errors.Is(err, errNameNotEligible):
			jsonError(w, http.StatusForbidden, err.Error())
			return
		case errors.Is(err, errNoUser):
			jsonError(w, http.StatusNotFound, err.Error())
			return
		case errors.Is(err, errGroupCheck), errors.Is(err, errAuthenticatorUnavailable):
			jsonError(w, http.StatusServiceUnavailable, err.Error())
			return
		case err != nil:
			jsonError(w, http.StatusBadRequest, err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(map[string]string{
			"url": "https://enroll." + s.domain + "/invite/" + token, "expires_at": exp.UTC().Format(time.RFC3339),
		})
	}
}

func (s *inviteService) register(public *http.ServeMux) {
	public.HandleFunc("GET /invite/authorize", s.handleAuthorize)
	public.HandleFunc("GET /invite/{token}", s.handleShow)
	public.HandleFunc("POST /invite/{token}", s.handleRedeem)
}

func (s *inviteService) internalHandler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("POST /oidc/token", s.handleToken)
	m.HandleFunc("GET /oidc/jwks", s.handleJWKS)
	return m
}

func (s *inviteService) apiHandler(local bool) http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("POST /internal/invites", s.handleAPICreate(local))
	if !local {
		// The Hub's listener only: the loopback one takes no secret.
		m.HandleFunc("GET /internal/certificates", s.handleAPICertificates)
		m.HandleFunc("POST /internal/browser-certificates", s.handleBrowserCert)
		m.HandleFunc("POST /internal/yubikey-certificates", s.handleYubiKeyIssue)
		m.HandleFunc("POST /internal/yubikey-certificates/renew", s.handleYubiKeyRenew)
		m.HandleFunc("POST /internal/certificates/revoke", s.handleRevoke)
		s.registerSSH(m)
		m.HandleFunc("POST /internal/nodes/sign", s.handleNodeSign)
		m.HandleFunc("POST /internal/nodes/revoke", s.handleNodeRevoke)
	}
	return m
}

// runInviteCommand implements `enroll invite <user> [-ttl 24h] [-landing URL]`:
// asks the running server (same container, loopback) for an invite and prints
// the JSON answer.
func runInviteCommand(args []string) int {
	fs := flag.NewFlagSet("invite", flag.ContinueOnError)
	ttl := fs.String("ttl", "", "lifetime (Go duration, default 72h, max 168h)")
	landing := fs.String("landing", "", "https URL to land on after the passkey registration (default https://<domain>/)")
	// Accept the user before or after the flags.
	var user string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		user, args = args[0], args[1:]
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if user == "" && fs.NArg() == 1 {
		user = fs.Arg(0)
	} else if fs.NArg() != 0 || user == "" {
		fmt.Fprintln(os.Stderr, "usage: enroll invite <user> [-ttl 24h] [-landing https://...]")
		return 2
	}
	resp, err := http.Post("http://"+inviteLocalAddr+"/internal/invites", "application/json", bytes.NewReader(inviteCommandBody(user, *ttl, *landing)))
	if err != nil {
		fmt.Fprintln(os.Stderr, "enroll is not running in this container:", err)
		return 1
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusCreated {
		fmt.Fprintf(os.Stderr, "invite refused: %s", out)
		return 1
	}
	os.Stdout.Write(out)
	return 0
}

// inviteCommandBody is the CLI's POST /internal/invites body: never the
// authenticator option (TestCLINeverAuthenticator).
func inviteCommandBody(user, ttl, landing string) []byte {
	body, _ := json.Marshal(inviteRequest{Username: user, TTL: ttl, Landing: landing})
	return body
}

var errNoSecret = errors.New("invite client secret not configured")

func readInviteSecret(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	s := strings.TrimSpace(string(b))
	if len(s) < 32 {
		return "", errNoSecret
	}
	return s, nil
}

// protectedGroupSet: lldap_admin, lldap_password_manager, INVITE_PROTECTED_GROUPS
// (space/comma separated) and the groups of the core subdomains in
// group-gate-map.conf (consoles), if the file is readable.
func protectedGroupSet(extra, mapFile string) map[string]bool {
	set := map[string]bool{"lldap_admin": true, "lldap_password_manager": true}
	for _, g := range strings.FieldsFunc(extra, func(r rune) bool { return r == ',' || r == ' ' }) {
		set[g] = true
	}
	core := map[string]bool{"auth": true, "traefik": true, "hub": true, "directory": true, "enroll": true, "metrics": true}
	if b, err := os.ReadFile(mapFile); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			k, v, ok := strings.Cut(line, "=")
			if ok && core[strings.ToLower(strings.TrimSpace(k))] && strings.TrimSpace(v) != "" {
				set[strings.TrimSpace(v)] = true
			}
		}
	}
	return set
}
