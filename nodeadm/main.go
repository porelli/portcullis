// nodeadm (contract §20.1, §20.2): the only holder of the k3s server token
// and the only cluster-scoped actor besides the CLI. It runs node
// enrolment (join codes, the public /node/ paths, join.sh) and the
// internal cluster API for the Hub and the front door, Lease-guarded
// (portcullis-nodeadm), on server nodes only.
package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"syscall"
	"time"

	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

//go:embed join.sh
var joinScript []byte

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "serve":
		default:
			fmt.Fprintln(os.Stderr, "usage: nodeadm [serve]")
			os.Exit(2)
		}
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if err := run(log); err != nil {
		log.Error("nodeadm stopped", "err", redact(err.Error()))
		os.Exit(1)
	}
}

// loadBinaries finds the binaries nodeadm serves in dir (the image's
// /usr/local/lib/portcullis): nodeagent-<arch> and hostcare-<arch>, each
// summed once here. A file that can't be read fails the start (fail
// closed: no sum is ever advertised for a file nodeadm couldn't read).
func loadBinaries(cfg *Config, dir string) error {
	cfg.HostcareFiles, cfg.HostcareSHA256 = map[string]string{}, map[string]string{}
	for _, b := range []struct {
		name        string
		files, sums map[string]string
	}{{"nodeagent", cfg.AgentFiles, cfg.AgentSHA256}, {"hostcare", cfg.HostcareFiles, cfg.HostcareSHA256}} {
		for _, arch := range []string{"amd64", "arm64"} {
			p := filepath.Join(dir, b.name+"-"+arch)
			h, err := sha256File(p)
			if err != nil {
				return fmt.Errorf("the %s binary for %s: %w", b.name, arch, err)
			}
			b.files[arch], b.sums[arch] = p, h
		}
	}
	return nil
}

func sha256File(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// voterCount reads a configured voter count (the chart sets it from the
// StatefulSet's replicas): required, 0–9 (fail closed: no guessed total).
func voterCount(k string) (int, error) {
	n, err := strconv.Atoi(os.Getenv(k))
	if err != nil || n < 0 || n > 9 {
		return 0, fmt.Errorf("%s must be the configured voter count (0-9)", k)
	}
	return n, nil
}

func run(log *slog.Logger) error {
	core := env("NODEADM_CORE_NAMESPACE", "portcullis")
	cfg := Config{
		Domain:      os.Getenv("PORTCULLIS_DOMAIN"),
		CoreNS:      core,
		NodeadmNS:   env("POD_NAMESPACE", "portcullis-nodeadm"),
		IngressNS:   env("NODEADM_INGRESS_NAMESPACE", "portcullis-ingress"),
		FencingNS:   env("NODEADM_FENCING_NAMESPACE", "portcullis-fencing"),
		LonghornNS:  env("NODEADM_LONGHORN_NAMESPACE", "longhorn-system"),
		ClusterCIDR: os.Getenv("NODEADM_CLUSTER_CIDR"),
		ServiceCIDR: os.Getenv("NODEADM_SERVICE_CIDR"),
		EgressHost:  os.Getenv("NODEADM_PROBE_EGRESS_HOST"),
		PodName:     os.Getenv("POD_NAME"),
		Script:      joinScript,
		AgentFiles:  map[string]string{}, AgentSHA256: map[string]string{},
		// Only the testprovider build (testbuild.go): CI's TEST-NET nodes.
		AllowDocAddrs: testProviderBuild,
	}
	if cfg.Domain == "" || cfg.PodName == "" || cfg.ClusterCIDR == "" || cfg.ServiceCIDR == "" {
		return errors.New("PORTCULLIS_DOMAIN, POD_NAME, NODEADM_CLUSTER_CIDR and NODEADM_SERVICE_CIDR are required")
	}
	var err error
	if cfg.VaultVoters, err = voterCount("NODEADM_VAULT_VOTERS"); err != nil {
		return err
	}
	if cfg.SentinelVoters, err = voterCount("NODEADM_SENTINEL_VOTERS"); err != nil {
		return err
	}
	sum := sha256.Sum256(joinScript)
	cfg.ScriptSHA256 = hex.EncodeToString(sum[:])
	if err := loadBinaries(&cfg, env("NODEADM_AGENT_DIR", "/usr/local/lib/portcullis")); err != nil {
		return err
	}

	rc, err := rest.InClusterConfig()
	if err != nil {
		return err
	}
	rc = boundKubeLocal(rc, localAPIAddr(os.Getenv("HOST_IP"), os.Getenv("NODEADM_LOCAL_API_PORT")))
	// client-go's own rate limiter waits, counted (snaptrace.go).
	registerThrottleCount()
	kube, err := kubernetes.NewForConfig(rc)
	if err != nil {
		return err
	}
	dyn, err := dynamic.NewForConfig(rc)
	if err != nil {
		return err
	}
	s := newServer(cfg)
	s.log, s.kube, s.dyn, s.rand = log, kube, dyn, rand.Reader
	s.store = &secretStore{kube: kube, ns: core}
	s.enroll = &enrollClient{base: env("NODEADM_ENROLL_URL", "http://enroll."+core+".svc:8444"),
		bearerFile: env("NODEADM_ENROLL_BEARER_FILE", "/run/portcullis/nodeadm/enroll-bearer"),
		http:       &http.Client{Timeout: 30 * time.Second}}
	s.agents = agentClient{s: s}
	s.bootstrap = k3sBootstrap{}
	s.probe = &apiProbe{base: rc, kube: kube}
	s.quorum = &apiProbe{base: rc, kube: kube}
	// The state must load (strictly) before anything starts: an older or
	// foreign format refuses the start with a clear error.
	if err := loadAtStart(context.Background(), s.store, log, 2*time.Minute, 2*time.Second); err != nil {
		log.Error("nodeadm can't start: its state is refused", "err", err.Error())
		os.Exit(1)
	}
	fence := NewFence(kube, core, cfg.PodName)
	s.leader = fence

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	errc := make(chan error, 4)
	serve := func(name string, srv *http.Server, tlsOn bool) {
		var err error
		if tlsOn {
			err = srv.ListenAndServeTLS("", "")
		} else {
			err = srv.ListenAndServe()
		}
		errc <- fmt.Errorf("%s listener: %w", name, err)
	}
	pub := &http.Server{Addr: ":8080", Handler: s.PublicHandler(), ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: 30 * time.Second, WriteTimeout: 2 * time.Minute}
	mm := http.NewServeMux()
	mm.Handle("GET /metrics", s.metrics.Handler())
	mm.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"leading": fence.Leading(), "serving": s.pki.ownCert() != nil})
	})
	// The readiness probe (flaky-tests row 6): Ready only once the internal
	// listener accepts, so the Service never routes the Hub's and the front
	// door's :8443 calls to a nodeadm still waiting for its certificate
	// (connection refused). /healthz stays the liveness probe.
	var internalUp atomic.Bool
	mm.Handle("GET /readyz", readyz(&internalUp))
	met := &http.Server{Addr: ":9105", Handler: mm, ReadHeaderTimeout: 10 * time.Second}
	go serve("public", pub, false)
	go serve("metrics", met, false)
	go func() {
		// The internal listener needs nodeadm's own certificate first.
		for {
			err := s.ensureOwnCert(ctx)
			if err == nil {
				break
			}
			// The reason (enroll's errors are redacted) is what `up`'s
			// health report shows when helm times out on nodeadm.
			log.Warn("waiting for enroll to sign the node-nodeadm certificate", "err", err)
			if sleepCtx(ctx, 5*time.Second) != nil {
				return
			}
		}
		in := &http.Server{Addr: ":8443", Handler: s.InternalHandler(), ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout: 30 * time.Second, WriteTimeout: 15 * time.Minute,
			TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequestClientCert,
				GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return s.pki.ownCert(), nil }}}
		ln, err := net.Listen("tcp", in.Addr)
		if err != nil {
			errc <- fmt.Errorf("internal listener: %w", err)
			return
		}
		internalUp.Store(true)
		errc <- fmt.Errorf("internal listener: %w", in.ServeTLS(ln, "", ""))
	}()
	go func() {
		for {
			if sleepCtx(ctx, 10*time.Minute) != nil {
				return
			}
			if err := s.ensureOwnCert(ctx); err != nil {
				log.Warn("renewing the node-nodeadm certificate", "err", redact(err.Error()))
			}
		}
	}()
	go func() {
		for {
			if _, err := s.snapshot(ctx); err != nil {
				log.Warn("snapshot", "err", redact(err.Error()))
			}
			if sleepCtx(ctx, 30*time.Second) != nil {
				return
			}
		}
	}()
	go func() { errc <- fence.Run(ctx) }()
	go func() {
		// Standing by is final: the process exits and campaigns afresh.
		<-fence.Lost()
		errc <- errors.New("the Lease portcullis-nodeadm was lost: standing by")
	}()
	go func() {
		for s.pki.ownCert() == nil {
			if sleepCtx(ctx, time.Second) != nil {
				return
			}
		}
		s.loop(ctx)
	}()
	// Node remediation (plan Task 24 fix round 1: nodeadm replaces NHC).
	go s.remediateLoop(ctx)
	select {
	case <-ctx.Done():
		return nil
	case err := <-errc:
		return err
	}
}

// readyz answers 200 once up holds (the internal listener accepts), else
// 503.
func readyz(up *atomic.Bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !up.Load() {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"serving": false})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"serving": true})
	})
}
