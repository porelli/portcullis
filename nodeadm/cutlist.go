package main

// HA follow-ups 3, item C: GET /node/v1/cut-list (contract §20.2), the
// nodes nodeadm cut off the mesh, signed with its own node-nodeadm key. A
// node offline during a revoke misses POST /v1/mesh/revoke and, back up,
// would keep the revoked peer until the Hub pushes a plan: its nodeagent
// fetches this list at every start and only ever removes from it (by key).
// The request is signed by a node's node-cluster certificate (as
// /node/v1/join; the first node by a serial its ConfigMap lists); the
// answer by nodeadm, whose certificate the node checks against the
// pki_node CA it pinned at enrolment or adoption. Replay: a monotonic
// generation (CutGen, bumped with every new entry; a node refuses one
// older than it has applied) and a 10-minute expiry. An entry stays as
// long as its revoked name is listed (revoked names never leave); the pod
// network is named only while no live Node holds it again, so a later node
// reusing it (or the mesh address: a node removes by key only) is never
// cut.

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/netip"
	"sort"
	"time"
)

const (
	cutListLabel = "portcullis-cut-list-v1\n"
	cutListTTL   = 10 * time.Minute
)

type cutEntry struct {
	Node      string  `json:"node"`
	MeshIP    string  `json:"mesh_ip"`
	MeshPub   string  `json:"mesh_pub"`
	PodCIDR   *string `json:"pod_cidr"`
	RevokedAt string  `json:"revoked_at"`
}

type cutListDoc struct {
	V          int        `json:"v"`
	Generation uint64     `json:"generation"`
	IssuedAt   string     `json:"issued_at"`
	ExpiresAt  string     `json:"expires_at"`
	Cuts       []cutEntry `json:"cuts"`
}

// cutListOf: the document of st (the pod networks live Nodes hold left out).
func cutListOf(st *nodeadmState, cl []clusterNode, now time.Time) cutListDoc {
	held := map[string]bool{}
	for _, c := range cl {
		if c.Node != nil && c.Node.Spec.PodCIDR != "" {
			held[c.Node.Spec.PodCIDR] = true
		}
	}
	doc := cutListDoc{V: 1, Generation: st.CutGen, IssuedAt: rfc3339(now), ExpiresAt: rfc3339(now.Add(cutListTTL)), Cuts: []cutEntry{}}
	for _, name := range meshCutNames(st) {
		rn := st.RemovedNames[name]
		if rn == nil || rn.MeshPub == "" {
			continue // nothing known to cut it by
		}
		e := cutEntry{Node: name, MeshIP: rn.MeshIP, MeshPub: rn.MeshPub, RevokedAt: rfc3339(rn.At)}
		if pf, err := netip.ParsePrefix(rn.PodCIDR); err == nil && pf.Masked() == pf && !held[rn.PodCIDR] {
			p := rn.PodCIDR
			e.PodCIDR = &p
		}
		doc.Cuts = append(doc.Cuts, e)
	}
	sort.Slice(doc.Cuts, func(i, j int) bool { return doc.Cuts[i].Node < doc.Cuts[j].Node })
	return doc
}

// GET /node/v1/cut-list
func (s *Server) handleCutList(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	st, err := s.load(ctx)
	if err != nil {
		return errUnavailable
	}
	if _, err := s.verifySignedAs(r, nil, st, true); err != nil {
		return err
	}
	own := s.pki.ownCert()
	if own == nil || len(own.Certificate) == 0 {
		return errUnavailable
	}
	key, ok := own.PrivateKey.(*ecdsa.PrivateKey)
	if !ok {
		return errUnavailable
	}
	cl, err := s.clusterNodes(ctx)
	if err != nil {
		return errUnavailable
	}
	doc, _ := json.Marshal(cutListOf(st, cl, s.now()))
	d := sha256.Sum256(append([]byte(cutListLabel), doc...))
	sig, err := key.Sign(rand.Reader, d[:], crypto.SHA256)
	if err != nil {
		return errUnavailable
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]string{"document": base64.RawURLEncoding.EncodeToString(doc),
		"signature": base64.RawURLEncoding.EncodeToString(sig), "certificate": base64.StdEncoding.EncodeToString(own.Certificate[0])})
	return nil
}
