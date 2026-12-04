package main

// etcd's quorum before a revoke's restart or its mesh cut (Task 33b ruling
// A; VM run 46508865403). The token apply restarted two servers' k3s 11 s
// apart and the revoked server — still an etcd member — was cut off the
// mesh 9 s after the second: the API lost quorum, Self Node Remediation
// rebooted both survivors and the revoke never finished. Now every
// surviving server's API server must answer GET /readyz/etcd "ok" (only a
// positive answer counts: an error, a timeout or any other answer is not
// ready) before each restart and before the cut. Each wait has its own
// budget (Timing.Quorum) and, while the node isn't cut yet, never runs past
// revokeMeshMax after the revoke's start: at the cap the cut is made anyway
// (ensureMeshCut: logged as an ERROR and recorded on the op).

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

// QuorumProbe asks one API server (host:port) for /readyz/etcd: nil only
// on HTTP 200 with the body "ok".
type QuorumProbe interface {
	EtcdReady(ctx context.Context, server string) error
}

// EtcdReady with nodeadm's own client (its ServiceAccount; RBAC: the
// non-resource URL /readyz/etcd, get) against that server's address.
func (p *apiProbe) EtcdReady(ctx context.Context, server string) error {
	cfg := rest.CopyConfig(p.base)
	cfg.Host = "https://" + server
	cfg.Timeout = 5 * time.Second
	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return err
	}
	b, err := cs.CoreV1().RESTClient().Get().AbsPath("/readyz/etcd").DoRaw(ctx)
	if err != nil {
		return fmt.Errorf("no ready answer (%s)", redact(err.Error()))
	}
	if strings.TrimSpace(string(b)) != "ok" {
		return errors.New("its /readyz/etcd doesn't answer ok")
	}
	return nil
}

// quorumWaitError: the wait's budget ran out with these servers not ready.
type quorumWaitError struct {
	why      string
	notReady []string
}

func (e *quorumWaitError) Error() string {
	return "waiting for etcd's quorum before " + e.why + ": not ready: " + strings.Join(e.notReady, "; ")
}

// quorumBudget: one wait's budget — Timing.Quorum, and while the node
// isn't cut off yet no more than what is left of revokeMeshMax (meshCutAt;
// none once it is reached).
func (s *Server) quorumBudget(op *revokeOp) time.Duration {
	b := s.timing.Quorum
	if !op.MeshCut {
		if left := s.meshCutAt(op).Sub(s.now()); left < b {
			b = max(left, 0)
		}
	}
	return b
}

// waitQuorum: nil once every server of servers answers /readyz/etcd "ok"
// in one round; asked at least once, then every Timing.Poll for up to
// budget; else a *quorumWaitError naming the ones that didn't. Fail
// closed: no probe, or no server to ask, is never ready.
func (s *Server) waitQuorum(ctx context.Context, why string, servers []clusterNode, budget time.Duration) error {
	if s.quorum == nil {
		return &quorumWaitError{why: why, notReady: []string{"no etcd quorum check"}}
	}
	if len(servers) == 0 {
		return &quorumWaitError{why: why, notReady: []string{"no surviving server"}}
	}
	// The server's clock (final review M7: the budget comes from s.now()
	// too), and never more rounds than the budget holds polls: a frozen or
	// stepped clock can't stretch the wait.
	deadline := s.now().Add(budget)
	rounds := 0
	for {
		rounds++
		var down []string
		for _, n := range servers {
			if n.Mesh == "" {
				down = append(down, n.Name+": no mesh address")
				continue
			}
			pc, cancel := context.WithTimeout(ctx, 10*time.Second)
			err := s.quorum.EtcdReady(pc, net.JoinHostPort(n.Mesh, "6443"))
			cancel()
			if err != nil {
				down = append(down, n.Name+": "+err.Error())
			}
		}
		if len(down) == 0 {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("stopped: %w", err)
		}
		if !s.now().Add(s.timing.Poll).Before(deadline) || time.Duration(rounds)*s.timing.Poll >= budget {
			return &quorumWaitError{why: why, notReady: down}
		}
		s.log.Info("revocation: waiting for etcd's quorum", "before", why, "not_ready", strings.Join(down, "; "))
		if err := sleepCtx(ctx, s.timing.Poll); err != nil {
			return err
		}
	}
}
