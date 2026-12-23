package link

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"
	"google.golang.org/protobuf/proto"

	"github.com/portcullis/wg/internal/linkdoc"
)

// NodeDomain: a worker's certificate names <server id>.node.portcullis.internal.
const NodeDomain = "node.portcullis.internal"

// Now is the time source for peerCollector.Collect (handshake age). It
// defaults to time.Now, so the production behaviour is unchanged.
// diffharness.go (under the diffharness build tag) points it at a
// file-backed clock.
var Now = time.Now

var (
	handshakeDesc = prometheus.NewDesc("wg_link_peer_handshake_age_seconds",
		"Seconds since the server's last WireGuard handshake (+Inf: none yet).", []string{"server"}, nil)
	rxDesc   = prometheus.NewDesc("wg_link_peer_rx_bytes_total", "Bytes received from the server.", []string{"server"}, nil)
	txDesc   = prometheus.NewDesc("wg_link_peer_tx_bytes_total", "Bytes sent to the server.", []string{"server"}, nil)
	openDesc = prometheus.NewDesc("wg_link_open_streams", "Open CONNECT streams.", nil, nil)
	// readyDesc: the server enrolled (link.json state ready) — 0 while it is
	// still enrolling. PortcullisServerDown fires only for ready servers: a
	// server added but never joined isn't down (server_enrol reports it).
	readyDesc = prometheus.NewDesc("wg_link_peer_ready",
		"1 when the server is ready in link.json (enrolled), 0 while it is enrolling.", []string{"server"}, nil)
)

// Collectors are the role's own metrics.
func (l *Link) Collectors() []prometheus.Collector {
	return []prometheus.Collector{l.rejected, l.closed, peerCollector{l}}
}

type peerCollector struct{ l *Link }

func (c peerCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- handshakeDesc
	ch <- rxDesc
	ch <- txDesc
	ch <- openDesc
	ch <- readyDesc
}

func (c peerCollector) Collect(ch chan<- prometheus.Metric) {
	now := Now()
	ch <- prometheus.MustNewConstMetric(openDesc, prometheus.GaugeValue, float64(c.l.OpenStreams()))
	for _, p := range c.l.Peers() {
		age := math.Inf(1)
		if p.Handshake != nil {
			age = now.Sub(*p.Handshake).Seconds()
		}
		ch <- prometheus.MustNewConstMetric(handshakeDesc, prometheus.GaugeValue, age, p.ID)
		ch <- prometheus.MustNewConstMetric(rxDesc, prometheus.CounterValue, float64(p.Rx), p.ID)
		ch <- prometheus.MustNewConstMetric(txDesc, prometheus.CounterValue, float64(p.Tx), p.ID)
	}
	c.l.mu.Lock()
	d := c.l.cur
	c.l.mu.Unlock()
	if d != nil {
		for i := range d.Peers {
			v := 0.0
			if d.Peers[i].State == linkdoc.StateReady {
				v = 1
			}
			ch <- prometheus.MustNewConstMetric(readyDesc, prometheus.GaugeValue, v, d.Peers[i].ID)
		}
	}
}

// Agent scrape caps.
const (
	maxAgentBody     = 4 << 20
	maxAgentFamilies = 2000
	maxAgentMetrics  = 20000
	agentTimeout     = 5 * time.Second
)

// AgentGatherer fetches each ready agent's GET /v1/metrics over the
// tunnel with the link.control client certificate, verifying the agent's
// certificate for <id>.node.portcullis.internal under the pki_node CA,
// and re-labels every sample server=<id>. The files are read on every
// gather (the CLI renews the certificate in place). A missing or empty
// file means no agent is scraped; a failed agent only reports
// wg_link_agent_scrape_ok{server} 0. Families named wg_* are dropped (an
// agent can't shadow link's own metrics). It never returns an error.
type AgentGatherer struct {
	Link              *Link
	CertFile, KeyFile string
	CAFile            string
	Timeout           time.Duration

	// dial overrides the tunnel dial (tests).
	dial func(ctx context.Context, to netip.AddrPort) (net.Conn, error)
}

func (g *AgentGatherer) tlsConfig() (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(g.CertFile, g.KeyFile)
	if err != nil {
		return nil, errors.New("link: the link.control certificate is unreadable")
	}
	ca, err := os.ReadFile(g.CAFile)
	if err != nil {
		return nil, errors.New("link: the node CA is unreadable")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("link: the node CA holds no certificate")
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}, RootCAs: pool, MinVersion: tls.VersionTLS13}, nil
}

// Gather implements prometheus.Gatherer.
func (g *AgentGatherer) Gather() ([]*dto.MetricFamily, error) {
	l := g.Link
	l.mu.Lock()
	live, cur := l.docsLocked()
	var targets []*linkdoc.Peer
	if cur != nil && live == cur {
		for i := range cur.Peers {
			if cur.Peers[i].State == linkdoc.StateReady {
				targets = append(targets, &cur.Peers[i])
			}
		}
	}
	l.mu.Unlock()
	if len(targets) == 0 {
		return nil, nil
	}
	base, err := g.tlsConfig()
	if err != nil {
		return nil, nil // not set up yet: nothing to scrape
	}
	timeout := g.Timeout
	if timeout <= 0 {
		timeout = agentTimeout
	}
	dial := g.dial
	if dial == nil {
		dial = l.stack.DialTCP
	}
	type result struct {
		id   string
		fams map[string]*dto.MetricFamily
	}
	results := make([]result, len(targets))
	var wg sync.WaitGroup
	for i, p := range targets {
		wg.Add(1)
		go func(i int, id string, addr netip.Addr) {
			defer wg.Done()
			fams, err := scrape(base, dial, id, addr, timeout)
			if err != nil {
				fams = nil
			}
			results[i] = result{id, fams}
		}(i, p.ID, p.Addr())
	}
	wg.Wait()

	okFam := &dto.MetricFamily{Name: proto.String("wg_link_agent_scrape_ok"), Help: proto.String("1 when the server's agent metrics were read."), Type: dto.MetricType_GAUGE.Enum()}
	merged := map[string]*dto.MetricFamily{}
	for _, r := range results {
		v := 0.0
		if r.fams != nil {
			v = 1
		}
		okFam.Metric = append(okFam.Metric, &dto.Metric{Label: []*dto.LabelPair{{Name: proto.String("server"), Value: proto.String(r.id)}}, Gauge: &dto.Gauge{Value: proto.Float64(v)}})
		for name, f := range r.fams {
			// An agent is untrusted: only its own families pass (an
			// allowlist), never one the primary's alerts read.
			if !strings.HasPrefix(name, AgentMetricPrefix) {
				continue
			}
			kept := f.Metric[:0]
			for _, m := range f.Metric {
				if forgedServer(m, r.id) {
					continue
				}
				relabel(m, r.id)
				kept = append(kept, m)
			}
			f.Metric = kept
			if len(kept) == 0 {
				continue
			}
			if have, ok := merged[name]; ok {
				if have.GetType() != f.GetType() {
					continue
				}
				have.Metric = append(have.Metric, f.Metric...)
				continue
			}
			merged[name] = f
		}
	}
	out := []*dto.MetricFamily{okFam}
	names := make([]string, 0, len(merged))
	for n := range merged {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		out = append(out, merged[n])
	}
	return out, nil
}

// AgentMetricPrefix is the only family prefix wg passes from an agent
// (contract §17.2 Metrics).
const AgentMetricPrefix = "portcullis_agent_"

// forgedServer reports a series carrying a server label other than the
// agent's own id (dropped, not relabelled).
func forgedServer(m *dto.Metric, id string) bool {
	for _, lp := range m.Label {
		if lp.GetName() == "server" && lp.GetValue() != id {
			return true
		}
	}
	return false
}

func relabel(m *dto.Metric, id string) {
	ls := m.Label[:0]
	for _, lp := range m.Label {
		if lp.GetName() != "server" {
			ls = append(ls, lp)
		}
	}
	ls = append(ls, &dto.LabelPair{Name: proto.String("server"), Value: proto.String(id)})
	sort.Slice(ls, func(i, j int) bool { return ls[i].GetName() < ls[j].GetName() })
	m.Label = ls
}

func scrape(base *tls.Config, dial func(context.Context, netip.AddrPort) (net.Conn, error), id string, addr netip.Addr, timeout time.Duration) (map[string]*dto.MetricFamily, error) {
	cfg := base.Clone()
	cfg.ServerName = id + "." + NodeDomain
	to := netip.AddrPortFrom(addr, ControlPort)
	tr := &http.Transport{
		DialContext:       func(ctx context.Context, _, _ string) (net.Conn, error) { return dial(ctx, to) },
		TLSClientConfig:   cfg,
		DisableKeepAlives: true,
		Proxy:             nil,
	}
	defer tr.CloseIdleConnections()
	cl := &http.Client{Transport: tr, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, _ := http.NewRequest(http.MethodGet, "https://"+cfg.ServerName+":"+fmt.Sprint(ControlPort)+"/v1/metrics", nil)
	req.Header.Set("Accept", string(expfmt.NewFormat(expfmt.TypeTextPlain)))
	resp, err := cl.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxAgentBody+1))
	if err != nil || len(b) > maxAgentBody {
		return nil, errors.New("body unreadable or too large")
	}
	p := expfmt.NewTextParser(model.UTF8Validation)
	fams, err := p.TextToMetricFamilies(strings.NewReader(string(b)))
	if err != nil {
		return nil, err
	}
	n := 0
	for _, f := range fams {
		n += len(f.Metric)
	}
	if len(fams) > maxAgentFamilies || n > maxAgentMetrics {
		return nil, errors.New("too many metrics")
	}
	return fams, nil
}
