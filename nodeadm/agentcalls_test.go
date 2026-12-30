package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
)

type seenCall struct{ method, path, body, clientCN string }

// agentServer: a nodeagent stand-in for node id (its certificate from the
// test CA), requiring a client certificate.
func agentServer(t *testing.T, h *harness, id string) (*httptest.Server, *x509.Certificate, *[]seenCall) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, leaf := h.ca.sign(id+"."+clusterDomain, &k.PublicKey, []string{id + "." + clusterDomain})
	var mu sync.Mutex
	seen := &[]seenCall{}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		cn := ""
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			cn = r.TLS.PeerCertificates[0].Subject.CommonName
		}
		mu.Lock()
		*seen = append(*seen, seenCall{r.Method, r.URL.Path, string(b), cn})
		mu.Unlock()
		if r.URL.Path == "/v1/mesh/probe" {
			w.Write([]byte(`{"answer":"the-answer"}`))
		}
		if r.URL.Path == "/v1/agent/upgrade" {
			w.Write([]byte(`{"state":"current"}`))
		}
		if r.URL.Path == "/v1/health" {
			w.Write([]byte(`{"id":"` + id + `","version":"1","mesh_ip":"10.215.0.1","mesh_pub":"x","k3s":"running","time":"2026-11-18T10:00:00Z"}`))
		}
	}))
	pool := x509.NewCertPool()
	pool.AddCert(h.ca.cert)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k, Leaf: leaf}},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	// nodeadm's own node-nodeadm certificate.
	ok, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	oder, oleaf := h.ca.sign(clientNodeadm, &ok.PublicKey, []string{"nodeadm.portcullis-nodeadm.svc"})
	h.s.pki.mu.Lock()
	h.s.pki.own = &tls.Certificate{Certificate: [][]byte{oder}, PrivateKey: ok, Leaf: oleaf}
	h.s.pki.mu.Unlock()
	return srv, leaf, seen
}

// TestNodeagentCallVectors (review I6, M12): the exact requests nodeadm
// sends a nodeagent, over mTLS as nodeadm.control; a nodeagent whose
// certificate isn't the recorded serial, or a removed node, gets nothing.
func TestNodeagentCallVectors(t *testing.T) {
	b, err := os.ReadFile("testdata/nodeagent_call_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Calls []struct {
			Name, Call, Via, ViaMesh, Node, NodeMesh, Token, Step, Method, Path, Body string
			AMD64, ARM64                                                              string
			MeshPub, PodCIDR                                                          string
			Target, Challenge                                                         string
		} `json:"calls"`
	}
	dec := json.NewDecoder(strings.NewReader(strings.NewReplacer(`"via_mesh"`, `"viamesh"`, `"node_mesh"`, `"nodemesh"`,
		`"mesh_pub"`, `"meshpub"`, `"pod_cidr"`, `"podcidr"`).Replace(string(b))))
	if err := dec.Decode(&f); err != nil || len(f.Calls) == 0 {
		t.Fatalf("vectors: %v", err)
	}
	ctx := context.Background()
	hcAMD, hcARM := strings.Repeat("3", 64), strings.Repeat("4", 64)
	for _, c := range f.Calls {
		t.Run(c.Name, func(t *testing.T) {
			h := newHarness(t)
			srv, leaf, seen := agentServer(t, h, c.Via)
			a := agentClient{s: h.s, base: func(string) string { return srv.URL }}
			// The via node enrolled by nodeadm with this very certificate.
			h.putState(t, func(st *nodeadmState) {
				st.Nodes[c.Via] = &nodeRecord{Role: "server", Serial: certSerial(leaf), MeshIP: c.ViaMesh}
			})
			call := func() error {
				switch c.Call {
				case "etcd_remove_member":
					return a.EtcdRemoveMember(ctx, c.Via, c.ViaMesh, c.Node, c.NodeMesh)
				case "token_rotate":
					return a.TokenRotate(ctx, c.Via, c.ViaMesh, c.Token, c.Step)
				case "mesh_revoke":
					pc := c.PodCIDR
					return a.MeshRevoke(ctx, c.Via, c.ViaMesh, MeshRevoke{Node: c.Node, MeshIP: c.NodeMesh, MeshPub: c.MeshPub, PodCIDR: &pc})
				case "agent_upgrade":
					_, err := a.UpgradeAgent(ctx, c.Via, c.ViaMesh, map[string]string{"amd64": c.AMD64, "arm64": c.ARM64, "hostcare_amd64": hcAMD, "hostcare_arm64": hcARM})
					return err
				case "mesh_probe":
					ans, err := a.MeshProbe(ctx, c.Via, c.ViaMesh, MeshProbe{Target: c.Target, Challenge: c.Challenge})
					if err == nil && ans != "the-answer" {
						return fmt.Errorf("answer %q", ans)
					}
					return err
				default:
					_, err := a.Health(ctx, c.Via, c.ViaMesh)
					return err
				}
			}
			if err := call(); err != nil {
				t.Fatalf("call: %v", err)
			}
			if len(*seen) != 1 {
				t.Fatalf("%d requests", len(*seen))
			}
			got := (*seen)[0]
			want := c.Body
			if c.Call == "agent_upgrade" {
				// §20.4 adds the hostcare sums. The vector file is a byte copy
				// of the Hub's and still has the two-key body: this fails once
				// it is updated, and the appending goes then.
				if strings.Contains(c.Body, "hostcare_") {
					t.Fatal("the vector has the hostcare sums now: compare its body as it is")
				}
				want = strings.TrimSuffix(c.Body, "}") + `,"hostcare_amd64":"` + hcAMD + `","hostcare_arm64":"` + hcARM + `"}`
			}
			if got.method != c.Method || got.path != c.Path || got.body != want || got.clientCN != clientNodeadm {
				t.Fatalf("sent %+v, want %s %s %s as %s", got, c.Method, c.Path, want, clientNodeadm)
			}
			// Another serial recorded (a re-enrolment): refused before any request.
			h.putState(t, func(st *nodeadmState) { st.Nodes[c.Via].Serial = "de:ad" })
			if err := call(); err == nil || len(*seen) != 1 {
				t.Fatalf("a nodeagent with another serial was called: %v", err)
			} else if c.Token != "" && strings.Contains(err.Error(), c.Token) {
				t.Fatal("the error carries the token")
			}
			// A removed node: nothing.
			h.putState(t, func(st *nodeadmState) { st.Nodes[c.Via].Serial, st.Nodes[c.Via].Removed = "", true })
			if err := call(); err == nil || len(*seen) != 1 {
				t.Fatal("a removed node's nodeagent was called")
			}
		})
	}
}
