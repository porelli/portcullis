package main

// HA follow-ups 3, item B: a new site's first node with no forwarded
// endpoint (a 1:1-NAT cloud server: its interface holds no public address,
// its egress address is its public one). Its code says probe_public; its
// enrolment's observed source address (the rightmost X-Forwarded-For the
// edge router appended) is a candidate on UDP 51830, verified before
// anything is spent: an established node at another site (its nodeagent,
// POST /v1/mesh/probe) sends a random challenge there from an ephemeral
// port, and the joiner — which binds UDP 51830 itself while it enrols,
// before pcmesh — answers HMAC-SHA256(probe key, label ‖ challenge) with
// the key it sent inside the enrolment (TLS, the pinned pki_node CA). The
// prober never holds the key; the target is never the caller's choice
// (only its own observed address); verified, the candidate becomes the
// node's forward (the Hub plans it reachable, as --public-endpoint).
// Anything else — no key, a source that isn't a public IPv4 address, no
// Ready node at another site, no answer, a wrong answer, an endpoint
// another node holds — refuses the enrolment with the R36-14 text and the
// reason (409); the code isn't burnt, so a retry may follow. Fail closed:
// an endpoint is never trusted without the check.

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"time"
)

const (
	probeLabel = "portcullis-mesh-probe-v1"
	meshPort   = 51830
	// maxProbers: the established nodes at other sites asked in turn.
	maxProbers = 2
	probeWait  = 8 * time.Second
)

// refusalNoGateway is the R36-14 refusal's first sentence (the Hub's text
// before item B), kept for every unverified case.
func refusalNoGateway(site string) string {
	return fmt.Sprintf("site %s has no node reachable on UDP %d: add its first node with --public-endpoint <public ipv4>:<port> (a UDP port forwarded to it)", site, meshPort)
}

// probeAnswerOK: answer is HMAC-SHA256(key, label ‖ challenge), base64url.
func probeAnswerOK(key, challenge []byte, answer string) bool {
	got, err := base64.RawURLEncoding.DecodeString(answer)
	if err != nil {
		return false
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte(probeLabel))
	m.Write(challenge)
	return hmac.Equal(got, m.Sum(nil))
}

// forwardHolder: the node or live code (other than id) whose forward is ep.
func forwardHolder(st *nodeadmState, ep, id string) string {
	for other, n := range st.Nodes {
		if other != id && !n.Removed && (n.Forward == ep || (n.Mesh.Public != nil && *n.Mesh.Public == ep)) {
			return other
		}
	}
	for other, c := range st.Codes {
		if other != id && c.KeySHA256 != "" && c.Forward == ep {
			return other
		}
	}
	return ""
}

// verifyPublic: the joiner's verified forward ("<ip>:51830"), else the
// refusal (409).
func (s *Server) verifyPublic(ctx context.Context, r *http.Request, c *codeRecord, keyB64 string, cl []clusterNode, st *nodeadmState) (string, error) {
	refuse := func(why string, args ...any) error {
		w := fmt.Sprintf(why, args...)
		s.log.Warn("enrolment refused: its public endpoint unverified", "site", c.Site, "why", w)
		return errPlain(http.StatusConflict, "%s: %s", refusalNoGateway(c.Site), w)
	}
	key, err := base64.RawURLEncoding.DecodeString(keyB64)
	if err != nil || len(key) != 32 {
		return "", refuse("the joining node sent no probe key (it couldn't open UDP %d?)", meshPort)
	}
	ip := sourceIP(r)
	if !ip.Is4() || s.publicPolicy().Check(ip.String()) != nil {
		return "", refuse("its observed address %s isn't a public IPv4 address", ip)
	}
	cand := netip.AddrPortFrom(ip, meshPort).String()
	if id := forwardHolder(st, cand, ""); id != "" {
		return "", errPlain(http.StatusConflict, "%s: its observed endpoint %s is already node %s's", refusalNoGateway(c.Site), cand, id)
	}
	cut := map[string]bool{}
	for _, n := range meshCutNames(st) {
		cut[n] = true
	}
	var probers []clusterNode
	for _, n := range cl {
		rec := st.Nodes[n.Name]
		if n.Site == c.Site || !n.Ready || !meshAddrOK(n.Mesh) || cut[n.Name] || st.RemovedNames[n.Name] != nil || (rec != nil && rec.Removed) {
			continue
		}
		probers = append(probers, n)
	}
	if len(probers) == 0 {
		return "", refuse("no Ready node at another site can check %s", cand)
	}
	if len(probers) > maxProbers {
		probers = probers[:maxProbers]
	}
	ch := make([]byte, 32)
	if _, err := io.ReadFull(s.rand, ch); err != nil {
		return "", err
	}
	q := MeshProbe{Target: cand, Challenge: base64.RawURLEncoding.EncodeToString(ch)}
	var asked []string
	for _, p := range probers {
		pctx, cancel := context.WithTimeout(ctx, probeWait)
		ans, err := s.agents.MeshProbe(pctx, p.Name, p.Mesh, q)
		cancel()
		asked = append(asked, p.Name)
		if err == nil && probeAnswerOK(key, ch, ans) {
			s.log.Info("public endpoint verified", "site", c.Site, "endpoint", cand, "prober", p.Name)
			return cand, nil
		}
	}
	return "", refuse("its observed endpoint %s didn't answer the check from %v (open UDP %d to it, or forward a port)", cand, asked, meshPort)
}
