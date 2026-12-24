package main

// prom_oracle_test.go: the prom_expose vector (Task 14) — wg's /metrics
// as client_golang v1.25.0 + common v0.74.0 serve it:
//
//   - cases: wg's exact registry (the edge's collectors from edge.New, the
//     four gauges of main.go's run — checked against main.go's source —,
//     a real link.Link on a real tunnel stack for the link families) filled
//     by an op script with +Inf, NaN, -0 and escapes, optionally merged with
//     agent-like families through prometheus.Gatherers (main.go's
//     Gatherers{reg, lr.gatherer}), served by
//     promhttp.HandlerFor(…, ContinueOnError) for each Accept /
//     Accept-Encoding / query → status, the header map, the handler's write
//     sizes (identity only) and the decompressed body (D3: gzip bytes are
//     not pinned; prototext bodies with runs of spaces collapsed, because
//     protobuf-go's detrand makes them unstable per binary);
//   - negotiate / encoding: random Accept and Accept-Encoding headers →
//     Content-Type / Content-Encoding (goautoneg + Go's unstable sort.Sort,
//     gddo's header parser).
//
// Counter vectors carry their creation time in the protobuf formats, so
// protobuf requests are only made in cases without counter-vector ops.

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	dto "github.com/prometheus/client_model/go"
	"google.golang.org/protobuf/proto"

	"github.com/portcullis/wg/internal/edge"
	"github.com/portcullis/wg/internal/link"
	"github.com/portcullis/wg/internal/linkdoc"
	"github.com/portcullis/wg/internal/oracle"
	"github.com/portcullis/wg/internal/tunnel"
	"github.com/portcullis/wg/internal/vpndoc"
)

// The four gauges of main.go's run, copied; promMainGauges checks that
// main.go still has these exact literals.
var promMainGaugeLines = []string{
	`prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "wg_provider_stale", Help: "1 while a wired provider's device map is stale."}, []string{"provider"})`,
	`prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "wg_role_up", Help: "1 while the role is up."}, []string{"role"})`,
	`prometheus.NewGauge(prometheus.GaugeOpts{Name: "wg_people_peers", Help: "Configured built-in peers."})`,
	`prometheus.NewGauge(prometheus.GaugeOpts{Name: "wg_mode_restricted", Help: "1 when the VPN mode isn't apps."})`,
}

type promOp struct {
	F  string   `json:"f"`
	L  []string `json:"l"`
	Do string   `json:"do"`
	V  string   `json:"v,omitempty"`
}

type promPeer struct {
	ID    string `json:"id"`
	State string `json:"state"`
}

type promBucket struct {
	Count *uint64 `json:"count"`
	Upper *string `json:"upper"`
}

type promMetric struct {
	Kind     string       `json:"kind"`
	Label    [][2]string  `json:"label"`
	V        *string      `json:"v"`
	TS       *int64       `json:"ts"`
	Count    *uint64      `json:"count"`
	Sum      *string      `json:"sum"`
	Quantile [][2]string  `json:"quantile"`
	Bucket   []promBucket `json:"bucket"`
}

type promFam struct {
	Name   string       `json:"name"`
	Help   *string      `json:"help"`
	Type   string       `json:"type"`
	Metric []promMetric `json:"metric"`
}

type promReq struct {
	Accept         []string       `json:"accept"`
	AcceptEncoding []string       `json:"accept_encoding"`
	Query          string         `json:"query"`
	Want           map[string]any `json:"want"`
}

type promCase struct {
	Name      string     `json:"name"`
	Mode      string     `json:"mode"`
	Ops       []promOp   `json:"ops"`
	Link      []promPeer `json:"link"`
	Gatherers []string   `json:"gatherers"`
	Single    bool       `json:"single"`
	Extra     []promFam  `json:"extra,omitempty"`
	ExtraErr  string     `json:"extra_err,omitempty"`
	Extra2    []promFam  `json:"extra2,omitempty"`
	Extra2Err string     `json:"extra2_err,omitempty"`
	Requests  []*promReq `json:"requests"`
}

func pf(v float64) string { return strconv.FormatFloat(v, 'g', -1, 64) }

func pfp(v float64) *string { s := pf(v); return &s }

func pu(v uint64) *uint64 { return &v }

func pi(v int64) *int64 { return &v }

func ps(s string) *string { return &s }

func parseF(t *testing.T, s string) float64 {
	t.Helper()
	v, err := strconv.ParseFloat(s, 64)
	if err != nil {
		t.Fatalf("float %q: %v", s, err)
	}
	return v
}

// promWG is main.go's registry with every family of the inventory.
type promWG struct {
	reg                         *prometheus.Registry
	edgeRej, edgeAcc, edgeClose *prometheus.CounterVec
	stale, roleUp               *prometheus.GaugeVec
	peers, restricted           prometheus.Gauge
	linkRej, linkClosed         *prometheus.CounterVec
}

func newPromWG(t *testing.T, c *promCase) *promWG {
	t.Helper()
	w := &promWG{reg: prometheus.NewRegistry()}
	e := edge.New(netip.MustParseAddrPort("10.43.0.21:8444"), netip.MustParseAddr("172.31.254.67"), func() *vpndoc.Doc { return nil }, time.Now)
	cs := e.Collectors()
	w.reg.MustRegister(cs...)
	w.edgeRej, w.edgeAcc, w.edgeClose = cs[0].(*prometheus.CounterVec), cs[1].(*prometheus.CounterVec), cs[2].(*prometheus.CounterVec)
	w.stale = prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "wg_provider_stale", Help: "1 while a wired provider's device map is stale."}, []string{"provider"})
	w.roleUp = prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "wg_role_up", Help: "1 while the role is up."}, []string{"role"})
	w.peers = prometheus.NewGauge(prometheus.GaugeOpts{Name: "wg_people_peers", Help: "Configured built-in peers."})
	w.restricted = prometheus.NewGauge(prometheus.GaugeOpts{Name: "wg_mode_restricted", Help: "1 when the VPN mode isn't apps."})
	w.reg.MustRegister(w.stale, w.roleUp, w.peers, w.restricted)
	if c.Mode != "apps" {
		w.restricted.Set(1)
	}
	if c.Link != nil {
		k, err := tunnel.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		st, err := tunnel.New(tunnel.Config{PrivateKey: k, ListenPort: 0, Address: linkdoc.LinkAddr, MTU: link.MTU})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(st.Close)
		peers := []any{}
		for i, p := range c.Link {
			key := bytes.Repeat([]byte{byte(i + 1)}, 32)
			peers = append(peers, map[string]any{"id": p.ID, "public_key": base64.StdEncoding.EncodeToString(key), "ip": fmt.Sprintf("10.214.0.%d", 10+i), "state": p.State})
		}
		b, _ := json.Marshal(map[string]any{"version": 1, "written_at": "2026-11-15T10:00:00Z", "subnet": "10.214.0.0/24", "peers": peers, "relays": []any{}})
		doc, err := linkdoc.Parse(b)
		if err != nil {
			t.Fatalf("link doc: %v", err)
		}
		l := link.New(st, func() *linkdoc.Doc { return doc })
		l.Reload(doc)
		lc := l.Collectors()
		w.reg.MustRegister(lc...)
		w.linkRej, w.linkClosed = lc[0].(*prometheus.CounterVec), lc[1].(*prometheus.CounterVec)
	} else {
		// Not registered (link off), as main.go: ops on them change nothing served.
		w.linkRej = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "unused_a", Help: "x"}, []string{"path", "reason"})
		w.linkClosed = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "unused_b", Help: "x"}, []string{"path"})
	}
	for _, op := range c.Ops {
		switch op.F {
		case "edge_rejected", "edge_accepted", "edge_closed", "link_rejected", "link_closed":
			cv := map[string]*prometheus.CounterVec{"edge_rejected": w.edgeRej, "edge_accepted": w.edgeAcc, "edge_closed": w.edgeClose, "link_rejected": w.linkRej, "link_closed": w.linkClosed}[op.F]
			switch op.Do {
			case "inc":
				cv.WithLabelValues(op.L...).Inc()
			case "add":
				cv.WithLabelValues(op.L...).Add(parseF(t, op.V))
			default:
				t.Fatalf("op %+v", op)
			}
		case "stale", "role_up":
			gv := w.stale
			if op.F == "role_up" {
				gv = w.roleUp
			}
			switch op.Do {
			case "set":
				gv.WithLabelValues(op.L...).Set(parseF(t, op.V))
			case "reset":
				gv.Reset()
			default:
				t.Fatalf("op %+v", op)
			}
		case "peers":
			w.peers.Set(parseF(t, op.V))
		case "restricted":
			w.restricted.Set(parseF(t, op.V))
		default:
			t.Fatalf("op %+v", op)
		}
	}
	return w
}

// promDTO builds fresh dto families (Gatherers sorts labels in place).
func promDTO(t *testing.T, fams []promFam) []*dto.MetricFamily {
	t.Helper()
	optF := func(s *string) *float64 {
		if s == nil {
			return nil
		}
		v := parseF(t, *s)
		return &v
	}
	var out []*dto.MetricFamily
	for _, f := range fams {
		mf := &dto.MetricFamily{Name: proto.String(f.Name), Help: f.Help, Type: dto.MetricType(dto.MetricType_value[f.Type]).Enum()}
		for _, m := range f.Metric {
			dm := &dto.Metric{TimestampMs: m.TS}
			for _, l := range m.Label {
				dm.Label = append(dm.Label, &dto.LabelPair{Name: proto.String(l[0]), Value: proto.String(l[1])})
			}
			switch m.Kind {
			case "counter":
				dm.Counter = &dto.Counter{Value: optF(m.V)}
			case "gauge":
				dm.Gauge = &dto.Gauge{Value: optF(m.V)}
			case "untyped":
				dm.Untyped = &dto.Untyped{Value: optF(m.V)}
			case "summary":
				s := &dto.Summary{SampleCount: m.Count, SampleSum: optF(m.Sum)}
				for _, q := range m.Quantile {
					s.Quantile = append(s.Quantile, &dto.Quantile{Quantile: proto.Float64(parseF(t, q[0])), Value: proto.Float64(parseF(t, q[1]))})
				}
				dm.Summary = s
			case "histogram":
				h := &dto.Histogram{SampleCount: m.Count, SampleSum: optF(m.Sum)}
				for _, b := range m.Bucket {
					h.Bucket = append(h.Bucket, &dto.Bucket{CumulativeCount: b.Count, UpperBound: optF(b.Upper)})
				}
				dm.Histogram = h
			default:
				t.Fatalf("kind %q", m.Kind)
			}
			mf.Metric = append(mf.Metric, dm)
		}
		out = append(out, mf)
	}
	return out
}

// promRec records what the handler wrote: the header map at the first
// WriteHeader / Write, the status and each Write's size. Like
// *http.response it is an io.StringWriter but not an expfmt
// enhancedWriter, so MetricFamilyToText buffers each family the same way.
type promRec struct {
	h      http.Header
	snap   http.Header
	code   int
	body   bytes.Buffer
	writes []int
}

func (w *promRec) Header() http.Header { return w.h }

func (w *promRec) WriteHeader(c int) {
	if w.code == 0 {
		w.code = c
		w.snap = w.h.Clone()
	}
}

func (w *promRec) Write(p []byte) (int, error) {
	w.WriteHeader(200)
	w.writes = append(w.writes, len(p))
	return w.body.Write(p)
}

func (w *promRec) WriteString(s string) (int, error) { return w.Write([]byte(s)) }

var promSpaces = regexp.MustCompile(` +`)

// promServe runs one request through promhttp.HandlerFor(g,
// ContinueOnError) and fills r.Want.
func promServe(t *testing.T, g prometheus.Gatherer, r *promReq) {
	t.Helper()
	h := promhttp.HandlerFor(g, promhttp.HandlerOpts{ErrorHandling: promhttp.ContinueOnError})
	req := httptest.NewRequest("GET", "/metrics", nil)
	req.URL.RawQuery = r.Query
	for _, v := range r.Accept {
		req.Header.Add("Accept", v)
	}
	for _, v := range r.AcceptEncoding {
		req.Header.Add("Accept-Encoding", v)
	}
	w := &promRec{h: http.Header{}}
	h.ServeHTTP(w, req)
	if w.code == 0 {
		w.code = 200
		w.snap = w.h.Clone()
	}
	hdr := map[string][]string{}
	for k, v := range w.snap {
		hdr[k] = v
	}
	want := map[string]any{"status": w.code, "header": hdr}
	body := w.body.Bytes()
	if w.snap.Get("Content-Encoding") == "gzip" {
		zr, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if body, err = io.ReadAll(zr); err != nil {
			t.Fatal(err)
		}
	} else {
		want["writes"] = append([]int{}, w.writes...)
	}
	ct := w.snap.Get("Content-Type")
	switch {
	case strings.Contains(ct, "encoding=delimited"):
		want["body_b64"] = base64.StdEncoding.EncodeToString(body)
	case strings.Contains(ct, "encoding=text"), strings.Contains(ct, "encoding=compact-text"):
		want["body"] = promSpaces.ReplaceAllString(string(body), " ")
		// detrand's spaces change the write sizes too: only their count
		// (one Fprintln per family) is stable.
		if ws, ok := want["writes"]; ok {
			delete(want, "writes")
			want["write_count"] = len(ws.([]int))
		}
	default:
		want["body"] = string(body)
	}
	r.Want = want
}

func promGatherer(t *testing.T, c *promCase, w *promWG) prometheus.Gatherer {
	t.Helper()
	extra := func(fams []promFam, e string) prometheus.Gatherer {
		return prometheus.GathererFunc(func() ([]*dto.MetricFamily, error) {
			var err error
			if e != "" {
				err = errors.New(e)
			}
			return promDTO(t, fams), err
		})
	}
	var gs prometheus.Gatherers
	for _, n := range c.Gatherers {
		switch n {
		case "reg":
			gs = append(gs, w.reg)
		case "extra":
			gs = append(gs, extra(c.Extra, c.ExtraErr))
		case "extra2":
			gs = append(gs, extra(c.Extra2, c.Extra2Err))
		default:
			t.Fatalf("gatherer %q", n)
		}
	}
	if c.Single {
		return gs[0]
	}
	return gs
}

// Prometheus v3's Accept for its default scrape_protocols (scrape.go
// acceptHeader: weight = len(ScrapeProtocolsHeaders)+1 = 7) and for the
// proto-first set; Accept-Encoding gzip (enable_compression default).
const (
	promAcceptDefault    = "application/openmetrics-text;version=1.0.0;escaping=allow-utf-8;q=0.7,application/openmetrics-text;version=0.0.1;q=0.6,text/plain;version=1.0.0;escaping=allow-utf-8;q=0.5,text/plain;version=0.0.4;q=0.4,*/*;q=0.3"
	promAcceptProtoFirst = "application/vnd.google.protobuf;proto=io.prometheus.client.MetricFamily;encoding=delimited;q=0.7,application/openmetrics-text;version=1.0.0;escaping=allow-utf-8;q=0.6,application/openmetrics-text;version=0.0.1;q=0.5,text/plain;version=1.0.0;escaping=allow-utf-8;q=0.4,text/plain;version=0.0.4;q=0.3,*/*;q=0.2"
)

func promBasicReqs() []*promReq {
	return []*promReq{
		{Accept: []string{promAcceptDefault}, AcceptEncoding: []string{"gzip"}},
		{Accept: []string{promAcceptDefault}, AcceptEncoding: []string{"identity"}},
		{},
		{AcceptEncoding: []string{"gzip"}},
		{Accept: []string{"text/plain;version=0.0.4"}},
		{Accept: []string{"text/plain; version=1.0.0; escaping=underscores"}},
		{Accept: []string{"text/plain;version=1.0.0;escaping=dots"}},
		{Accept: []string{"text/plain;version=1.0.0;escaping=values"}},
		{Accept: []string{"text/plain;version=1.0.0;escaping=allow-utf-8"}},
		{Accept: []string{"*/*"}, AcceptEncoding: []string{"deflate, gzip;q=0"}},
	}
}

func promProtoReqs() []*promReq {
	return []*promReq{
		{Accept: []string{promAcceptProtoFirst}, AcceptEncoding: []string{"gzip"}},
		{Accept: []string{"application/vnd.google.protobuf;proto=io.prometheus.client.MetricFamily;encoding=delimited;escaping=allow-utf-8"}},
		{Accept: []string{"application/vnd.google.protobuf;proto=io.prometheus.client.MetricFamily;encoding=delimited"}},
		{Accept: []string{"application/vnd.google.protobuf;proto=io.prometheus.client.MetricFamily;encoding=text;escaping=allow-utf-8"}},
		{Accept: []string{"application/vnd.google.protobuf;proto=io.prometheus.client.MetricFamily;encoding=compact-text"}},
		{Accept: []string{"application/vnd.google.protobuf;proto=io.prometheus.client.MetricFamily;encoding=compact-text;escaping=allow-utf-8"}},
	}
}

func promQueryReqs() []*promReq {
	var out []*promReq
	for _, q := range []string{"name[]=wg_role_up", "name[]=wg_role_up&name[]=wg_people_peers", "name[]=nope", "name%5B%5D=wg_people_peers", "name[]=", "a=%zz&name[]=wg_people_peers", "name=wg_people_peers", "name[]=wg_edge_accepted_total;x=y"} {
		out = append(out, &promReq{Query: q}, &promReq{Query: q, Accept: []string{promAcceptDefault}, AcceptEncoding: []string{"gzip"}})
	}
	return out
}

// promAgentFams: agent-like families of every type (Gatherers' second
// member, as AgentGatherer's relabelled output).
func promAgentFams() []promFam {
	srv := func(id string, more ...[2]string) [][2]string { return append([][2]string{{"server", id}}, more...) }
	return []promFam{
		{Name: "wg_link_agent_scrape_ok", Help: ps("1 when the server's agent metrics were read."), Type: "GAUGE", Metric: []promMetric{
			{Kind: "gauge", Label: srv("pi"), V: pfp(0)}, {Kind: "gauge", Label: srv("nas"), V: pfp(1)}}},
		{Name: "portcullis_agent_disk_free_ratio", Help: ps("Free disk, \\ and \n \"quoted\"."), Type: "GAUGE", Metric: []promMetric{
			{Kind: "gauge", Label: srv("nas", [2]string{"mount", "/data"}), V: ps("0.25")},
			{Kind: "gauge", Label: srv("nas", [2]string{"mount", "/"}), V: ps("NaN"), TS: pi(1765432100123)},
			{Kind: "gauge", Label: srv("nas", [2]string{"mount", "/x"}), V: ps("-0"), TS: pi(-5)},
			{Kind: "gauge", Label: [][2]string{{"mount", "/y"}, {"server", "nas"}}, V: nil}}},
		{Name: "portcullis_agent_requests_total", Type: "COUNTER", Metric: []promMetric{
			{Kind: "counter", Label: srv("nas", [2]string{"code", "200"}), V: ps("12345678901234567890")},
			{Kind: "counter", Label: srv("nas", [2]string{"code", "500"}), V: ps("+Inf")}}},
		{Name: "portcullis_agent_untyped", Help: ps(""), Type: "UNTYPED", Metric: []promMetric{
			{Kind: "untyped", Label: srv("nas"), V: ps("-1")}, {Kind: "untyped", V: ps("1e-07")}}},
		{Name: "portcullis_agent_latency_seconds", Help: ps("Latency."), Type: "SUMMARY", Metric: []promMetric{
			{Kind: "summary", Label: srv("nas"), Count: pu(7), Sum: ps("1.5"), Quantile: [][2]string{{"0.5", "0.1"}, {"0.99", "+Inf"}}},
			{Kind: "summary", Label: srv("pi"), Sum: nil, Quantile: nil}}},
		{Name: "portcullis_agent_size_bytes", Help: ps("Sizes."), Type: "HISTOGRAM", Metric: []promMetric{
			{Kind: "histogram", Label: srv("nas"), Count: pu(10), Sum: ps("123456789"), Bucket: []promBucket{{Count: pu(1), Upper: ps("100")}, {Count: pu(5), Upper: ps("1e+06")}, {Count: pu(10), Upper: ps("+Inf")}}},
			{Kind: "histogram", Label: srv("pi"), Count: pu(3), Sum: ps("0.5"), Bucket: []promBucket{{Count: pu(2), Upper: ps("0.25")}}, TS: pi(1)}}},
		{Name: "portcullis_agent_ü.temp", Help: ps("UTF-8 name."), Type: "GAUGE", Metric: []promMetric{
			{Kind: "gauge", Label: [][2]string{{"a.b", "1"}, {"ok", "2"}, {"server", "nas"}}, V: ps("36.6")},
			{Kind: "gauge", Label: [][2]string{{"__name__", "x.y"}}, V: ps("1")}}},
		{Name: "portcullis_agent_empty", Help: ps("none"), Type: "GAUGE"},
	}
}

func generatePromExpose(t *testing.T, ctx *oracle.Context) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range promMainGaugeLines {
		if !bytes.Contains(src, []byte(l)) {
			t.Fatalf("main.go no longer has %s: update prom_oracle_test.go and the Rust families", l)
		}
	}
	r := ctx.Rand("prom_expose")

	full := []promOp{
		{F: "edge_rejected", L: []string{"gw1", "no_device"}, Do: "inc"},
		{F: "edge_rejected", L: []string{"gw1", "no_device"}, Do: "inc"},
		{F: "edge_rejected", L: []string{"gw1", "slow_header"}, Do: "add", V: "0.5"},
		{F: "edge_rejected", L: []string{"builtin", "cap_user"}, Do: "add", V: "+Inf"},
		{F: "edge_accepted", L: []string{"gw1"}, Do: "inc"},
		{F: "edge_accepted", L: []string{"gw1"}, Do: "add", V: "2.25"},
		{F: "edge_accepted", L: []string{"builtin"}, Do: "add", V: "0"},
		{F: "edge_closed", L: []string{"gw1", "revoked"}, Do: "add", V: "3"},
		{F: "edge_closed", L: []string{"gw1", "pressure"}, Do: "add", V: "1e+15"},
		{F: "stale", L: []string{"gw1"}, Do: "set", V: "0"},
		{F: "stale", L: []string{"gw2"}, Do: "set", V: "1"},
		{F: "role_up", L: []string{"edge"}, Do: "set", V: "1"},
		{F: "role_up", L: []string{"people"}, Do: "set", V: "-0"},
		{F: "role_up", L: []string{"link"}, Do: "set", V: "NaN"},
		{F: "peers", Do: "set", V: "1234567"},
		{F: "link_rejected", L: []string{"control", "bad_token"}, Do: "inc"},
		{F: "link_rejected", L: []string{"data", "bad_target"}, Do: "add", V: "4"},
		{F: "link_closed", L: []string{"data"}, Do: "inc"},
	}
	floats := []string{"+Inf", "-Inf", "NaN", "-0", "0", "1", "-1", "0.1", "1e-07", "123456", "1e+06", "1234567", "1e+21", "1e+20", "5e-324", "1.7976931348623157e+308", "100000", "2.5", "-3.75e-05", "0.000123", "9.007199254740993e+15", "0.30000000000000004", "1e-05", "0.0001", "999999", "1e+100"}
	var floatOps []promOp
	for i, v := range floats {
		floatOps = append(floatOps, promOp{F: "stale", L: []string{fmt.Sprintf("p%02d", i)}, Do: "set", V: v})
	}
	escapes := []string{`a"b`, `back\slash`, "new\nline", "tab\tx", "ü-ñ", "emoji😀", "", `%q{}=,`, "\\n literal", "trailing\\"}
	var escOps []promOp
	for _, v := range escapes {
		escOps = append(escOps, promOp{F: "edge_accepted", L: []string{v}, Do: "inc"}, promOp{F: "stale", L: []string{v}, Do: "set", V: "1"})
	}
	var largeOps []promOp
	for i := range 300 {
		largeOps = append(largeOps, promOp{F: "edge_accepted", L: []string{fmt.Sprintf("provider-%03d", i)}, Do: "add", V: strconv.Itoa(i)})
	}
	long := strings.Repeat("x", 5000)
	tie := promFam{Name: "portcullis_agent_tie", Help: ps("ties"), Type: "GAUGE"}
	for i := range 20 {
		n := "a"
		if i%2 == 1 {
			n = "b"
		}
		tie.Metric = append(tie.Metric, promMetric{Kind: "gauge", Label: [][2]string{{n, fmt.Sprintf("v%d", i%3)}}, V: pfp(float64(i))})
	}
	tie.Metric = append(tie.Metric,
		promMetric{Kind: "gauge", Label: [][2]string{{"z", "1"}, {"a", "2"}}, V: pfp(100)},
		promMetric{Kind: "gauge", Label: [][2]string{{"a", "1"}, {"b", "2"}, {"a", "3"}}, V: pfp(101)},
		promMetric{Kind: "gauge", Label: [][2]string{{"a", "1"}, {"b", "2"}, {"a", "3"}}, V: pfp(102), TS: pi(5)},
		promMetric{Kind: "gauge", Label: [][2]string{{"a", "1"}, {"b", "2"}, {"a", "3"}}, V: pfp(103), TS: pi(4)},
	)
	conflicts := []promFam{
		// Same name as the registry's, other help / type: skipped whole.
		{Name: "wg_people_peers", Help: ps("other help"), Type: "GAUGE", Metric: []promMetric{{Kind: "gauge", V: pfp(9)}}},
		{Name: "wg_role_up", Help: ps("1 while the role is up."), Type: "COUNTER", Metric: []promMetric{{Kind: "counter", Label: [][2]string{{"role", "x"}}, V: pfp(9)}}},
		// Same name, help and type: merged; a duplicate series dropped.
		{Name: "wg_provider_stale", Help: ps("1 while a wired provider's device map is stale."), Type: "GAUGE", Metric: []promMetric{
			{Kind: "gauge", Label: [][2]string{{"provider", "gw1"}}, V: pfp(7)},
			{Kind: "gauge", Label: [][2]string{{"provider", "agent"}}, V: pfp(8)}}},
		// Per-metric refusals.
		{Name: "portcullis_agent_bad", Help: ps("bad"), Type: "GAUGE", Metric: []promMetric{
			{Kind: "gauge", Label: [][2]string{{"__reserved", "1"}}, V: pfp(1)},
			{Kind: "gauge", Label: [][2]string{{"a", "1"}, {"a", "2"}}, V: pfp(2)},
			{Kind: "counter", Label: [][2]string{{"k", "wrong kind"}}, V: pfp(3)},
			{Kind: "gauge", Label: [][2]string{{"", "empty name"}}, V: pfp(4)},
			{Kind: "gauge", Label: [][2]string{{"k", "kept"}}, V: pfp(5)},
			{Kind: "gauge", Label: [][2]string{{"k", "kept"}}, V: pfp(6)}}},
		{Name: "portcullis_agent_q", Help: ps("q"), Type: "SUMMARY", Metric: []promMetric{
			{Kind: "summary", Label: [][2]string{{"quantile", "0.5"}}, Count: pu(1)},
			{Kind: "summary", Label: [][2]string{{"x", "1"}}, Count: pu(2)}}},
		// Suffix collisions.
		{Name: "portcullis_agent_h", Help: ps("h"), Type: "HISTOGRAM", Metric: []promMetric{{Kind: "histogram", Count: pu(1)}}},
		{Name: "portcullis_agent_h_bucket", Help: ps("b"), Type: "GAUGE", Metric: []promMetric{{Kind: "gauge", V: pfp(1)}}},
		{Name: "portcullis_agent_s_count", Help: ps("c"), Type: "GAUGE", Metric: []promMetric{{Kind: "gauge", V: pfp(1)}}},
		{Name: "portcullis_agent_s", Help: ps("s"), Type: "SUMMARY", Metric: []promMetric{{Kind: "summary", Count: pu(1)}}},
		{Name: "portcullis_agent_t", Help: ps("t"), Type: "SUMMARY", Metric: []promMetric{{Kind: "summary", Count: pu(1)}}},
		{Name: "portcullis_agent_t_bucket", Help: ps("tb"), Type: "GAUGE", Metric: []promMetric{{Kind: "gauge", V: pfp(1)}}},
		{Name: "portcullis_agent_t_sum", Help: ps("ts"), Type: "GAUGE", Metric: []promMetric{{Kind: "gauge", V: pfp(1)}}},
	}
	link := []promPeer{{"nas", "ready"}, {"pi", "enrolling"}, {"zz-last", "ready"}}
	all := func(rs ...[]*promReq) []*promReq {
		var out []*promReq
		for _, x := range rs {
			out = append(out, x...)
		}
		return out
	}
	cases := []*promCase{
		{Name: "empty_apps", Mode: "apps", Gatherers: []string{"reg"}, Single: true, Requests: all(promBasicReqs(), promProtoReqs(), promQueryReqs())},
		{Name: "empty_server", Mode: "server", Gatherers: []string{"reg"}, Single: true, Requests: promBasicReqs()},
		{Name: "full", Mode: "admin", Ops: full, Link: link, Gatherers: []string{"reg", "extra"}, Extra: promAgentFams(), Requests: all(promBasicReqs(), promQueryReqs())},
		{Name: "floats", Mode: "apps", Ops: floatOps, Gatherers: []string{"reg"}, Single: true, Requests: all(promBasicReqs(), promProtoReqs())},
		{Name: "escapes", Mode: "apps", Ops: escOps, Gatherers: []string{"reg"}, Single: true, Requests: promBasicReqs()},
		{Name: "stale_reset", Mode: "apps", Ops: []promOp{
			{F: "stale", L: []string{"a"}, Do: "set", V: "1"}, {F: "stale", L: []string{"b"}, Do: "set", V: "0"},
			{F: "stale", Do: "reset"}, {F: "stale", L: []string{"c"}, Do: "set", V: "1"}}, Gatherers: []string{"reg"}, Single: true, Requests: promBasicReqs()[:3]},
		{Name: "link_off_link_ops", Mode: "apps", Ops: []promOp{{F: "link_rejected", L: []string{"control", "x"}, Do: "inc"}}, Gatherers: []string{"reg"}, Single: true, Requests: promBasicReqs()[:3]},
		{Name: "link_no_agent", Mode: "apps", Link: link, Gatherers: []string{"reg"}, Single: true, Requests: all(promBasicReqs(), promProtoReqs())},
		{Name: "agent_proto", Mode: "server", Link: link[:1], Gatherers: []string{"reg", "extra"}, Extra: promAgentFams(), Requests: all(promBasicReqs(), promProtoReqs())},
		{Name: "large", Mode: "apps", Ops: largeOps, Gatherers: []string{"reg", "extra"}, Extra: []promFam{{Name: "portcullis_agent_long", Help: ps(long), Type: "GAUGE", Metric: []promMetric{
			{Kind: "gauge", Label: [][2]string{{"v", long}}, V: pfp(1)}, {Kind: "gauge", Label: [][2]string{{"v", "short"}}, V: pfp(2)}}}}, Requests: promBasicReqs()},
		{Name: "ties", Mode: "apps", Gatherers: []string{"reg", "extra"}, Extra: []promFam{tie}, Requests: all(promBasicReqs(), promProtoReqs())},
		{Name: "conflicts", Mode: "apps", Ops: []promOp{{F: "stale", L: []string{"gw1"}, Do: "set", V: "1"}}, Gatherers: []string{"reg", "extra"}, Extra: conflicts, Requests: promBasicReqs()},
		{Name: "two_agents", Mode: "apps", Gatherers: []string{"extra", "extra2"}, Extra: promAgentFams()[:3], Extra2: promAgentFams()[1:4], Requests: promBasicReqs()[:4]},
		{Name: "error_only", Mode: "apps", Gatherers: []string{"extra"}, Extra: []promFam{
			{Name: "x_s", Help: ps("s"), Type: "SUMMARY"}, {Name: "x_s_count", Help: ps("c"), Type: "COUNTER", Metric: []promMetric{{Kind: "counter", V: pfp(1)}}}}, Requests: promBasicReqs()[:4]},
		{Name: "errors_multi", Mode: "apps", Gatherers: []string{"extra"}, ExtraErr: "agent scrape: boom", Extra: []promFam{
			{Name: "x_s", Help: ps("s"), Type: "SUMMARY"}, {Name: "x_s_count", Help: ps("c"), Type: "COUNTER", Metric: []promMetric{{Kind: "counter", V: pfp(1)}}}}, Requests: promBasicReqs()[:4]},
		{Name: "gatherer_error_with_reg", Mode: "apps", Gatherers: []string{"reg", "extra"}, ExtraErr: "agent scrape: boom", Requests: promBasicReqs()[:4]},
		{Name: "nothing_at_all", Mode: "apps", Gatherers: []string{"extra"}, Requests: promBasicReqs()[:4]},
	}
	for _, c := range cases {
		w := newPromWG(t, c)
		g := promGatherer(t, c, w)
		for _, rq := range c.Requests {
			promServe(t, g, rq)
		}
	}

	// The negotiation tables, on a one-gauge gatherer.
	probe := promFam{Name: "probe", Help: ps("p"), Type: "GAUGE", Metric: []promMetric{{Kind: "gauge", V: pfp(1)}}}
	pg := prometheus.GathererFunc(func() ([]*dto.MetricFamily, error) { return promDTO(t, []promFam{probe}), nil })
	type row struct {
		Accept         []string `json:"accept"`
		AcceptEncoding []string `json:"accept_encoding"`
		Want           string   `json:"want"`
	}
	serveHdr := func(acc, ae []string, key string) string {
		rq := &promReq{Accept: acc, AcceptEncoding: ae}
		promServe(t, pg, rq)
		return http.Header(rq.Want["header"].(map[string][]string)).Get(key)
	}
	var negotiate, encoding []row
	for range 1500 {
		acc := []string{promRandAccept(r)}
		if r.IntN(10) == 0 {
			acc = append(acc, promRandAccept(r))
		}
		negotiate = append(negotiate, row{Accept: acc, Want: serveHdr(acc, nil, "Content-Type")})
	}
	for range 800 {
		var ae []string
		for range 1 + r.IntN(3) {
			ae = append(ae, promRandAE(r))
		}
		encoding = append(encoding, row{AcceptEncoding: ae, Want: serveHdr(nil, ae, "Content-Encoding")})
	}
	ctx.WriteVectors(t, "prom_expose", map[string]any{
		"client_golang": "v1.25.0",
		"common":        "v0.74.0",
		"cases":         cases,
		"probe":         probe,
		"negotiate":     negotiate,
		"encoding":      encoding,
	})
}

func promPick(r *rand.Rand, xs []string) string { return xs[r.IntN(len(xs))] }

func promSp(r *rand.Rand) string { return promPick(r, []string{"", "", "", " ", "  ", "\t"}) }

func promRandAccept(r *rand.Rand) string {
	types := []string{"text/plain", "text/plain", "application/openmetrics-text", "application/vnd.google.protobuf", "application/vnd.google.protobuf", "*/*", "text/*", "application/*", "*", "text", "a/b/c", "", "TEXT/PLAIN", " text/plain ", "text/ plain", "*/plain"}
	params := []string{"version=0.0.4", "version=1.0.0", "version=1.0.0", "version=2.0.0", "version=", "charset=utf-8", "charset=latin1",
		"proto=io.prometheus.client.MetricFamily", "proto=io.prometheus.client.MetricFamily", "encoding=delimited", "encoding=text", "encoding=compact-text", "encoding=x",
		"escaping=allow-utf-8", "escaping=underscores", "escaping=dots", "escaping=values", "escaping=bogus", "escaping=",
		"q=0.5", "q=1", "q=0", "q=abc", "q=1e-1", "q=0x1p-1", "q=0X1.8P-1", "q=nan", "q=NaN", "q=+inf", "q=-Inf", "q=1e40", "q=-0.5", "q=0.30000001", "q=.5", "q=5.",
		"q=1_0", "q=0x_1p-2", "q=0x1_0p-5", "q=0x1p", "q=+nan", "q=infinity", "q=infin", "q=0.25", "q=0.7", "q=0.3", " q = 0.3", "q=0.3=x", "noeq", "=v", "k=v", " version = 1.0.0 ", "Q=0.9", "q=1e-50", "q=3.4028236e38"}
	n := r.IntN(19)
	if r.IntN(8) == 0 {
		n = 0
	}
	var parts []string
	for range n {
		c := promPick(r, types)
		for range r.IntN(4) {
			c += promSp(r) + ";" + promSp(r) + promPick(r, params)
		}
		if r.IntN(15) == 0 {
			c = ""
		}
		parts = append(parts, c)
	}
	sep := promPick(r, []string{",", ", ", " ,", ",  "})
	return strings.Join(parts, sep)
}

func promRandAE(r *rand.Rand) string {
	toks := []string{"gzip", "gzip", "identity", "*", "deflate", "zstd", "br", "GZIP", "x/y", "gzip/x", "", "g\u00e9", "gzip\"", "gz(ip)"}
	qs := []string{"", "", "q=0", "q=1", "q=0.5", "q=0.123456789012345678901234567", "q=1.0", "q=2", "q=.5", "q=-1", "q=", "q=0.", "q=1.5", "Q=0.5", "q =0.5", "level=1", "q=0.0000000000000000000001", "q=0.99999999999999999999"}
	var parts []string
	for range 1 + r.IntN(5) {
		p := promPick(r, toks)
		if q := promPick(r, qs); q != "" {
			p += promSp(r) + ";" + promSp(r) + q
		}
		parts = append(parts, p)
	}
	return strings.Join(parts, promPick(r, []string{",", ", ", " , ", ",\t"}))
}
