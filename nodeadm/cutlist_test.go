package main

// HA follow-ups 3, item C: GET /node/v1/cut-list, nodeadm's signed list of
// the nodes it cut off the mesh, which a nodeagent fetches at its start.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// withOwnCert: nodeadm's node-nodeadm certificate from the test CA.
func withOwnCert(t *testing.T, h *harness) *x509.Certificate {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, leaf := h.ca.sign(clientNodeadm, &k.PublicKey, []string{"nodeadm.portcullis-nodeadm.svc"})
	h.s.pki.mu.Lock()
	h.s.pki.own = &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k, Leaf: leaf}
	h.s.pki.mu.Unlock()
	return leaf
}

// enrolledNode: n5 enrolled by nodeadm (its record holds the serial), its
// certificate and key.
func enrolledNode(t *testing.T, h *harness, id string) (*x509.Certificate, *ecdsa.PrivateKey) {
	c, k := h.ca.client(id + "." + clusterDomain)
	h.putState(t, func(st *nodeadmState) {
		st.Nodes[id] = &nodeRecord{Role: "agent", Site: "main", MeshIP: "10.215.0.5", Serial: certSerial(c), JoinedAt: ptr(vecNow)}
	})
	return c, k
}

func (h *harness) cutList(c *x509.Certificate, k *ecdsa.PrivateKey, id string) *httptest.ResponseRecorder {
	hdr := map[string]string{}
	if c != nil {
		hdr = signedHeadersM(c, k, id, "GET", "/node/v1/cut-list", nil, h.s.now())
	}
	return h.public("GET", "/node/v1/cut-list", nil, hdr)
}

type cutAnswer struct {
	Document, Signature, Certificate string
}

// openCutList: the answer's signature checked with its certificate, the
// document decoded.
func openCutList(t *testing.T, body []byte) (cutListDoc, *x509.Certificate) {
	t.Helper()
	var a cutAnswer
	if err := json.Unmarshal(body, &a); err != nil {
		t.Fatalf("answer: %v %s", err, body)
	}
	doc, _ := base64.RawURLEncoding.DecodeString(a.Document)
	sig, _ := base64.RawURLEncoding.DecodeString(a.Signature)
	der, _ := base64.StdEncoding.DecodeString(a.Certificate)
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	d := sha256.Sum256(append([]byte(cutListLabel), doc...))
	if !ecdsa.VerifyASN1(cert.PublicKey.(*ecdsa.PublicKey), d[:], sig) {
		t.Fatal("the signature doesn't verify")
	}
	var out cutListDoc
	if err := json.Unmarshal(doc, &out); err != nil {
		t.Fatal(err)
	}
	return out, cert
}

func TestCutListSigned(t *testing.T) {
	h := newHarness(t)
	own := withOwnCert(t, h)
	h.putState(t, func(st *nodeadmState) {
		st.CutGen = 7
		st.RemovedNames["n9"] = &removedName{At: vecNow, Revoked: true, MeshPub: "47iJcR3LLHiqWFVZTK1jQtJAZoLg2WT5srm2F2V3Nsw=", MeshIP: "10.215.0.9", PodCIDR: "10.42.9.0/24"}
		st.RemovedNames["n8"] = &removedName{At: vecNow, Revoked: true}                                           // no key known: nothing to cut by
		st.RemovedNames["n7"] = &removedName{At: vecNow, MeshPub: "c1wVmg+oSgt7CNxscBVVhrNfF8ov37hpOdtk57TYzxI="} // removed, not revoked
	})
	c, k := enrolledNode(t, h, "n5")
	w := h.cutList(c, k, "n5")
	if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("cut list: %d %s", w.Code, w.Body)
	}
	doc, cert := openCutList(t, w.Body.Bytes())
	if !cert.Equal(own) {
		t.Fatal("not signed by nodeadm's own certificate")
	}
	if doc.V != 1 || doc.Generation != 7 || doc.IssuedAt != rfc3339(vecNow) || doc.ExpiresAt != rfc3339(vecNow.Add(cutListTTL)) {
		t.Fatalf("doc %+v", doc)
	}
	if len(doc.Cuts) != 1 || doc.Cuts[0].Node != "n9" || doc.Cuts[0].MeshPub != "47iJcR3LLHiqWFVZTK1jQtJAZoLg2WT5srm2F2V3Nsw=" ||
		doc.Cuts[0].MeshIP != "10.215.0.9" || doc.Cuts[0].PodCIDR == nil || *doc.Cuts[0].PodCIDR != "10.42.9.0/24" {
		t.Fatalf("cuts %+v", doc.Cuts)
	}
}

// TestCutListPodCIDRReused: a pod network a live Node holds again is no
// longer named (the node holding it now is never cut by it).
func TestCutListPodCIDRReused(t *testing.T) {
	h := newHarness(t)
	withOwnCert(t, h)
	ctx := context.Background()
	n, _ := h.kube.CoreV1().Nodes().Get(ctx, "n2", metav1.GetOptions{})
	n.Spec.PodCIDR = "10.42.9.0/24"
	h.kube.CoreV1().Nodes().Update(ctx, n, metav1.UpdateOptions{})
	h.putState(t, func(st *nodeadmState) {
		st.CutGen = 1
		st.RemovedNames["n9"] = &removedName{At: vecNow, Revoked: true, MeshPub: "47iJcR3LLHiqWFVZTK1jQtJAZoLg2WT5srm2F2V3Nsw=", MeshIP: "10.215.0.9", PodCIDR: "10.42.9.0/24"}
	})
	c, k := enrolledNode(t, h, "n5")
	doc, _ := openCutList(t, h.cutList(c, k, "n5").Body.Bytes())
	if len(doc.Cuts) != 1 || doc.Cuts[0].PodCIDR != nil {
		t.Fatalf("a reused pod network is still named: %+v", doc.Cuts)
	}
}

func TestCutListRefusals(t *testing.T) {
	h := newHarness(t)
	withOwnCert(t, h)
	if w := h.cutList(nil, nil, ""); w.Code != 403 {
		t.Fatalf("unsigned: %d", w.Code)
	}
	c, k := enrolledNode(t, h, "n5")
	// Another serial recorded (an older certificate), a removed node.
	h.putState(t, func(st *nodeadmState) { st.Nodes["n5"].Serial = "de:ad" })
	if w := h.cutList(c, k, "n5"); w.Code != 403 {
		t.Fatalf("another serial: %d", w.Code)
	}
	h.putState(t, func(st *nodeadmState) { st.Nodes["n5"].Serial, st.Nodes["n5"].Removed = certSerial(c), true })
	if w := h.cutList(c, k, "n5"); w.Code != 403 {
		t.Fatalf("a removed node: %d", w.Code)
	}
	// Another CA's certificate.
	other := newTestCA(t, "another CA")
	oc, ok := other.client("n6." + clusterDomain)
	if w := h.cutList(oc, ok, "n6"); w.Code != 403 {
		t.Fatalf("another CA: %d", w.Code)
	}
	// No certificate of its own yet: can't sign, 503.
	h2 := newHarness(t)
	c2, k2 := enrolledNode(t, h2, "n5")
	if w := h2.cutList(c2, k2, "n5"); w.Code != 503 {
		t.Fatalf("no own certificate: %d %s", w.Code, w.Body)
	}
}

// TestCutListFirstNode: the first node (adopted by the CLI, no nodeadm
// record) asks with a serial its ConfigMap lists.
func TestCutListFirstNode(t *testing.T) {
	h := newHarness(t)
	withOwnCert(t, h)
	c, k := h.ca.client("n1." + clusterDomain)
	doc := `{"v":1,"id":"n1","serials":[{"serial":"` + certSerial(c) + `","not_after":"` + rfc3339(vecNow.Add(time.Hour)) + `"}]}`
	h.kube.CoreV1().ConfigMaps(coreNS).Create(context.Background(), &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: firstNodeCM, Namespace: coreNS},
		Data: map[string]string{firstNodeKey: doc}}, metav1.CreateOptions{})
	if w := h.cutList(c, k, "n1"); w.Code != 200 {
		t.Fatalf("the first node: %d %s", w.Code, w.Body)
	}
	// Another first-node certificate (its serial unlisted): refused.
	c3, k3 := h.ca.client("n1." + clusterDomain)
	if w := h.cutList(c3, k3, "n1"); w.Code != 403 {
		t.Fatalf("an unlisted first-node serial: %d", w.Code)
	}
}

// TestMeshCutRecordsTheKey: the revoke's mesh cut records the revoked
// node's key, mesh address and pod network on its removed name, and bumps
// the generation once.
func TestMeshCutRecordsTheKey(t *testing.T) {
	h := revokeHarness(t, 0, time.Second)
	h.putState(t, func(st *nodeadmState) {
		st.NodeNet = map[string]*nodeNet{"n2": {PodCIDR: "10.42.2.0/24", At: vecNow}}
	})
	g0 := h.state(t).CutGen
	h.internal(clientHub, "DELETE", "/v1/nodes/n2?mode=revoke", nil)
	for i := 0; i < 5; i++ {
		if op := h.state(t).Ops["n2"]; op == nil || op.MeshCut {
			break
		}
		<-h.s.driveOp("n2")
	}
	st := h.state(t)
	rn := st.RemovedNames["n2"]
	if rn == nil || rn.MeshPub == "" || rn.MeshIP != "10.215.0.2" {
		t.Fatalf("the removed name after the cut: %+v", rn)
	}
	if st.CutGen != g0+1 {
		t.Fatalf("generation %d → %d (want one bump)", g0, st.CutGen)
	}
}
