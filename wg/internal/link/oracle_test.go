package link

// oracle_test.go: the in-package oracle of the agent metrics for the Rust
// port (wg/src/goport/{expfmt,http1}.rs, wg/src/link/agent/). It writes
// wg/tests/vectors/expfmt_parse.json, agent_tls.json and agent_gather.json
// (oracle.InPackage; the frame in wg/oracle_test.go lists the three in
// oracleInPackage), replayed by wg/tests/agent.rs.
//
//   - expfmt_parse: expfmt.NewTextParser(model.UTF8Validation)'s
//     TextToMetricFamilies (common v0.74.0) over a hand-written corpus (every
//     state of the parser, UTF-8 and quoted names, escapes, HELP / TYPE
//     conflicts, NaN / Inf forms, timestamps, summaries and histograms with
//     their _sum / _count / _bucket lines, stale summary state across lines)
//     and 4000 seeded mutations of a few documents. Each case: the input
//     ("in", or "in_b64" when not UTF-8) and Go's answer "out": "E <error>",
//     "P" (Go panics: the parser writes into a nil map), or the families in
//     a canonical text (canonFams; a HELP text that isn't UTF-8 is written
//     "~" + its quoted bytes instead of "\"" + the text). Inputs whose answer depends on GOARCH
//     (Go's float64 → uint64 conversion of a summary / histogram count that
//     is NaN, ±Inf, ≤ -1 or ≥ 2^64) are left out: the committed file must
//     be the same on amd64 and arm64.
//   - agent_tls: the scrape (scrape + AgentGatherer.tlsConfig) against
//     TLS servers whose certificate (EKU, SAN, name, expiry, key type,
//     chain, a CA-signed certificate for another id, name constraints, path
//     lengths) or parameters (TLS 1.2 only, key-exchange groups, client
//     authentication) vary, and against client-side files (certificate,
//     key and CA file variants) → "ok", "fail" (scraped, refused) or
//     "no_config" (tlsConfig fails: nothing is scraped). Plus the request
//     head Go's Transport sends, its SNI and ALPN as the server saw them,
//     and the PEM files the cases share (ca, other_ca, intermediate,
//     client_cert, client_key).
//   - agent_gather: AgentGatherer.Gather through
//     promhttp.HandlerFor(prometheus.Gatherers{reg, g}, ContinueOnError)
//     (main.go) for link.json states and agent responses (raw HTTP/1
//     response bytes: status lines, headers, Content-Length / chunked /
//     close-delimited bodies, gzip, 1xx, caps; Review Focus 5's forged
//     agents) → status, Content-Type and body for three Accept headers.
//     Plus three lists without TLS: "framing" (a raw response through
//     http.ReadResponse + the scrape's body read → "ok" + the body (or
//     its sha256) or the error), "gzip" (gzip.Reader over bytes) and
//     "deflate" (flate.NewReader over bytes), mutated from valid streams.
//
// Certificates are made from a fixed seed (testing/cryptotest) with fixed
// validity dates, so the committed files are stable.

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/cryptotest"
	"time"
	"unicode/utf8"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	dto "github.com/prometheus/client_model/go"
	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"

	"github.com/portcullis/wg/internal/linkdoc"
	"github.com/portcullis/wg/internal/oracle"
)

func TestOracle(t *testing.T) {
	ctx := oracle.InPackage(t, filepath.Join("..", ".."))
	// The certificates and keys: one fixed stream, whatever the seed.
	cryptotest.SetGlobalRandom(t, 1)
	p := newOraclePKI(t)
	t.Run("expfmt_parse", func(t *testing.T) { generateExpfmt(t, ctx) })
	t.Run("agent_tls", func(t *testing.T) { generateAgentTLS(t, ctx, p) })
	t.Run("agent_gather", func(t *testing.T) { generateAgentGather(t, ctx, p) })
	if len(ctx.Written) != 3 {
		t.Fatalf("oracle: wrote %d vector files, want 3", len(ctx.Written))
	}
}

// ---------------------------------------------------------------- expfmt

// canonFams is the parse result as one text: families by name, each
// "F <name> <type> <help>" then its metrics in order, "M <labels> | <value>
// [ts=<ms>]"; floats as their IEEE bits in hex, strings Go-quoted.
func canonFams(fams map[string]*dto.MetricFamily) string {
	names := make([]string, 0, len(fams))
	for n := range fams {
		names = append(names, n)
	}
	sort.Strings(names)
	fb := func(p *float64) string {
		if p == nil {
			return "-"
		}
		return fmt.Sprintf("%016x", math.Float64bits(*p))
	}
	ub := func(p *uint64) string {
		if p == nil {
			return "-"
		}
		return strconv.FormatUint(*p, 10)
	}
	var b strings.Builder
	for _, n := range names {
		f := fams[n]
		help := "-"
		if f.Help != nil {
			help = strconv.Quote(*f.Help)
			if !utf8.ValidString(*f.Help) {
				// Rust refuses the body (accepted/expfmt_help_not_utf8.json).
				help = "~" + help
			}
		}
		typ := "-"
		if f.Type != nil {
			typ = f.Type.String()
		}
		fmt.Fprintf(&b, "F %s %s %s\n", strconv.Quote(f.GetName()), typ, help)
		for _, m := range f.Metric {
			b.WriteString("M")
			for _, lp := range m.Label {
				fmt.Fprintf(&b, " %s=%s", strconv.Quote(lp.GetName()), strconv.Quote(lp.GetValue()))
			}
			b.WriteString(" |")
			switch {
			case m.Counter != nil:
				fmt.Fprintf(&b, " c=%s", fb(m.Counter.Value))
			case m.Gauge != nil:
				fmt.Fprintf(&b, " g=%s", fb(m.Gauge.Value))
			case m.Untyped != nil:
				fmt.Fprintf(&b, " u=%s", fb(m.Untyped.Value))
			case m.Summary != nil:
				fmt.Fprintf(&b, " s cnt=%s sum=%s q=", ub(m.Summary.SampleCount), fb(m.Summary.SampleSum))
				for _, q := range m.Summary.Quantile {
					fmt.Fprintf(&b, "(%s,%s)", fb(q.Quantile), fb(q.Value))
				}
			case m.Histogram != nil:
				h := m.Histogram
				fmt.Fprintf(&b, " h cnt=%s cntf=%s sum=%s b=", ub(h.SampleCount), fb(h.SampleCountFloat), fb(h.SampleSum))
				for _, bk := range h.Bucket {
					fmt.Fprintf(&b, "(%s,%s,%s)", fb(bk.UpperBound), ub(bk.CumulativeCount), fb(bk.CumulativeCountFloat))
				}
			default:
				b.WriteString(" none")
			}
			if m.TimestampMs != nil {
				fmt.Fprintf(&b, " ts=%d", *m.TimestampMs)
			}
			b.WriteString("\n")
		}
	}
	return b.String()
}

// parseOutcome runs the parser the agent scrape uses.
func parseOutcome(in string) (out string) {
	defer func() {
		if r := recover(); r != nil {
			out = "P"
		}
	}()
	p := expfmt.NewTextParser(model.UTF8Validation)
	fams, err := p.TextToMetricFamilies(strings.NewReader(in))
	if err != nil {
		return "E " + err.Error()
	}
	return canonFams(fams)
}

// archDependent: Go converts a summary's _count (and a histogram's counts)
// with uint64(f), whose result for NaN, ±Inf, f ≤ -1 and f ≥ 2^64 differs
// between amd64 and arm64. Conservatively: the input names a summary or a
// histogram and holds such a number anywhere.
func archDependent(in string) bool {
	up := strings.ToUpper(in)
	if !strings.Contains(up, "SUMMARY") && !strings.Contains(up, "HISTOGRAM") {
		return false
	}
	for _, tok := range strings.FieldsFunc(in, func(r rune) bool { return strings.ContainsRune(" \t\n{},=\"", r) }) {
		if strings.ContainsAny(tok, "pP_") {
			continue
		}
		v, err := strconv.ParseFloat(tok, 64)
		if err != nil && !errors.Is(err, strconv.ErrRange) {
			continue
		}
		if math.IsNaN(v) || math.IsInf(v, 0) || v <= -1 || v >= 18446744073709551616.0 {
			return true
		}
	}
	return false
}

func expfmtCorpus() []string {
	return []string{
		"", "\n", "  \n\t\n", "# a comment\n", "#\n", "#   \n", "# HELP\n", "# HELP \n", "# TYPE\n",
		"# HELP x\n", "# HELP x \n", "# HELP x help text\nx 1\n", "# HELP x a\\\\b\\nc\\\"d\nx 1\n",
		"# HELP x bad\\t\nx 1\n", "# HELP x trailing\\", "# HELP x one\n# HELP x two\nx 1\n",
		"# HELP x h\n# TYPE x gauge\nx 1\n", "# TYPE x gauge\n# HELP x h\nx 1\n",
		"# TYPE x counter\nx 1\n", "# TYPE x COUNTER\nx 1\n", "# TYPE x Gauge\nx -1.5\n",
		"# TYPE x untyped\nx 3\n", "# TYPE x bogus\nx 1\n", "# TYPE x\nx 1\n", "# TYPE x  gauge  \nx 1\n",
		"# TYPE x gauge\n# TYPE x counter\nx 1\n", "x 1\n# TYPE x gauge\n", "x 1\n# HELP x late\n",
		"# TYPE x gauge_histogram\nx_bucket{le=\"1\"} 2\nx_count 2\nx_sum 3\n",
		"# TYPE x gaugehistogram\nx_bucket{le=\"+Inf\"} 2\n", "# TYPE x stateset\nx 1\n",
		"# TYPE x summary\nx{quantile=\"0.5\"} 1\nx{quantile=\"0.9\"} 2\nx_sum 3\nx_count 4\n",
		"# TYPE x summary\nx{a=\"1\",quantile=\"0.5\"} 1\nx{a=\"2\",quantile=\"0.5\"} 2\nx_sum{a=\"1\"} 3\nx_count{a=\"2\"} 4\n",
		"# TYPE x summary\nx{quantile=\"bad\"} 1\n", "# TYPE x summary\nx{quantile=\"NaN\"} 1\n",
		"# TYPE x summary\nx 7\n", "# TYPE x summary\nx_count 1.7\n", "# TYPE x summary\nx_sum NaN\n",
		"# TYPE x summary\nx{le=\"1\"} 1\n", "# TYPE x summary\nx_bucket 1\n",
		"# TYPE x histogram\nx_bucket{le=\"0.5\"} 1\nx_bucket{le=\"+Inf\"} 3\nx_sum 4\nx_count 3\n",
		"# TYPE x histogram\nx_bucket{le=\"1\"} 1.5\nx_count 2\n", "# TYPE x histogram\nx_count 2.5\nx_bucket{le=\"1\"} 1\n",
		"# TYPE x histogram\nx_bucket{le=\"1\"} -1\n", "# TYPE x histogram\nx_count -2\n",
		"# TYPE x histogram\nx_bucket{le=\"x\"} 1\n", "# TYPE x histogram\nx{le=\"1\"} 1\n", "# TYPE x histogram\nx 5\n",
		"# TYPE x histogram\nx_bucket{a=\"1\",le=\"1\"} 1\nx_bucket{a=\"2\",le=\"1\"} 2\nx_bucket{le=\"1\",a=\"1\"} 3\n",
		"# TYPE x histogram\nx_bucket{quantile=\"1\"} 1\n",
		"x_count 1\n# TYPE x summary\nx_count 2\n", "# TYPE x summary\nx_count 1\nx_count 2\nx_sum 1\n",
		"# TYPE x summary\n# TYPE y gauge\ny 1\nx_count 3\n",
		// Stale summary / histogram state across lines (Go keeps
		// currentLabels and currentMF from the previous line).
		"# TYPE s summary\ns{a=\"1\",quantile=\"0.5\"} 1\n{\"s\",a=\"1\",quantile=\"0.9\"} 2\n",
		"# TYPE s summary\ns{quantile=\"0.5\"} 1\n{quantile=\"0.9\",\"s\"} 2\n",
		"# TYPE s summary\n{quantile=\"0.5\",\"g\"} 1\n",
		"# TYPE s summary\n# TYPE g gauge\n{\"s\",b=\"1\"} 1\n",
		"# TYPE h histogram\n# TYPE g gauge\n{\"h_bucket\",le=\"1\",b=\"2\"} 1\n",
		"# TYPE s summary\ns{a=\"1\"} 1\n# TYPE g gauge\n{\"s\",quantile=\"0.5\",b=\"1\"} 1\n",
		"x 1 123\n", "x 1 -5\n", "x 1 +5\n", "x 1 1.5\n", "x 1 123 junk\n", "x 1 123 \n", "x 1 9223372036854775808\n",
		"x 1  \t 77\n", "x 1 0x10\n", "x 1\t2\n",
		"x NaN\n", "x nan\n", "x +Inf\n", "x -Inf\n", "x inf\n", "x Infinity\n", "x +infinity\n", "x infinit\n",
		"x -nan\n", "x 1e400\n", "x -1e400\n", "x 1e-400\n", "x 0x10\n", "x 1_000\n", "x 1p2\n", "x .5\n", "x 5.\n",
		"x .\n", "x +\n", "x 1e\n", "x 1e+3\n", "x -0\n", "x 0e999999999\n", "x 123456789012345678901234567890\n",
		"x 4.9e-324\n", "x 2.2250738585072011e-308\n", "x 1.7976931348623157e308\n", "x 1.7976931348623159e308\n",
		"x{a=\"b\"} 1\n", "x{a=\"b\",} 1\n", "x{,} 1\n", "x{} 1\n", "x{a=\"b\" ,c=\"d\"} 1\n", "x{ a = \"b\" } 1\n",
		"x{a=\"\\\"\\\\\\n\"} 1\n", "x{a=\"\t\"} 1\n", "x{a=\"b\\x\"} 1\n", "x{a=\"b} 1\n", "x{a=\"b\"}1\n",
		"x {a=\"b\"} 1\n", "x\t{a=\"b\"} 1\n", "x{__name__=\"y\"} 1\n", "x{a=\"1\",a=\"2\"} 1\n", "x{a=b} 1\n",
		"x{\"a.b\"=\"c\"} 1\n", "x{\"a\\\"b\"=\"c\"} 1\n", "x{\"a\\nb\"=\"c\"} 1\n", "x{\"a\\qb\"=\"c\"} 1\n",
		"x{\"\"=\"c\"} 1\n", "x{\"a\" = \"c\"} 1\n", "x{\"a\nb\"=\"c\"} 1\n", "x{a=\"x\ny\"} 1\n",
		"{\"x.y\"} 1\n", "{\"x.y\",a=\"b\"} 1\n", "{a=\"b\",\"x.y\"} 1\n", "{a=\"b\"} 1\n", "{} 1\n", "{\"x\"} 1\n",
		"{\"x\",\"y\"} 1\n", "{\"x\" } 1\n", "{ \"x\"} 1\n", "{x} 1\n", "{x,a=\"b\"} 1\n", "{\"x\";} 1\n",
		"\"x\" 1\n", "\"x.y\" 1\n", "\"x\"{a=\"b\"} 1\n", "\"x\\\"y\" 1\n", "\"x\\ty\" 1\n", "\"x\ny\" 1\n",
		"# HELP \"x.y\" quoted help\n# TYPE \"x.y\" gauge\n{\"x.y\"} 1\n", "# TYPE \"x.y\"gauge\n", "# HELP \"x\n",
		"x{a=\"ü\"} 1\n", "{\"ü.temp\",\"ä\"=\"ö\"} 1\n", "x{a=\"\xff\"} 1\n", "{\"\xff\"} 1\n", "x{\"\xc3\"=\"a\"} 1\n",
		"# HELP x bad \xff utf8\nx 1\n", "# \xff comment\nx 1\n", "x\xff 1\n",
		"x 1", "x", "x ", "x{", "x{a", "x{a=", "x{a=\"b\"", "x{a=\"b\"}", "x{a=\"b\"} ", "# HELP x", "# TYPE x gauge",
		"x 1\r\n", "x 1\ry 2\n", " x 1\n", "\tx 1\n", "  # HELP x h\nx 1\n", ":x 1\n", "_x 1\n", "0x 1\n",
		"x:y 1\n", "x-y 1\n", "x.y 1\n", "x 1\nx 1\nx 2\n", "x{a=\"1\"} 1\nx{a=\"1\"} 2\n", "# TYPE x gauge\n\n\nx 1\n",
		"x{a=\"1\"} 1 1\nx{a=\"1\"} 2 1\n", strings.Repeat("x 1\n", 3), "portcullis_agent_up 1\n",
		"# TYPE portcullis_agent_up gauge\nportcullis_agent_up{server=\"forged\"} 1\n",
		"#TYPE x gauge\nx 1\n", "#HELP x h\nx 1\n", "# type x gauge\nx 1\n", "# HELP\tx\th\nx 1\n",
		"# TYPE x gauge\nx_count 1\nx_sum 2\nx_bucket 3\n", "# TYPE x counter\nx_total 1\n",
	}
}

const expfmtMutations = 4000

func mutateDoc(r interface {
	IntN(int) int
}, base []byte) []byte {
	alphabet := []byte("{}=\",\\\n #\t\"_:aZ0.9eE+-pxNIquantile\xff\xc3")
	b := append([]byte(nil), base...)
	ops := 1 + r.IntN(3)
	for range ops {
		if len(b) == 0 {
			b = append(b, alphabet[r.IntN(len(alphabet))])
			continue
		}
		i := r.IntN(len(b))
		switch r.IntN(7) {
		case 0: // delete a byte
			b = append(b[:i], b[i+1:]...)
		case 1: // insert a byte
			b = append(b[:i], append([]byte{alphabet[r.IntN(len(alphabet))]}, b[i:]...)...)
		case 2: // replace a byte
			b[i] = alphabet[r.IntN(len(alphabet))]
		case 3: // duplicate a span
			j := i + r.IntN(min(16, len(b)-i))
			b = append(b[:j], append(append([]byte(nil), b[i:j]...), b[j:]...)...)
		case 4: // truncate
			b = b[:i]
		case 5: // delete a span
			j := i + r.IntN(min(12, len(b)-i))
			b = append(b[:i], b[j:]...)
		case 6: // swap two bytes
			k := r.IntN(len(b))
			b[i], b[k] = b[k], b[i]
		}
	}
	return b
}

func expfmtBases() [][]byte {
	return [][]byte{
		[]byte("# HELP portcullis_agent_up Up.\n# TYPE portcullis_agent_up gauge\nportcullis_agent_up{server=\"a\",x=\"1\"} 1 1700000000000\n"),
		[]byte("# TYPE s summary\ns{a=\"1\",quantile=\"0.5\"} 1\ns{a=\"1\",quantile=\"0.9\"} 2\ns_sum{a=\"1\"} 3\ns_count{a=\"1\"} 4\n"),
		[]byte("# TYPE h histogram\nh_bucket{le=\"0.5\"} 1\nh_bucket{le=\"+Inf\"} 3\nh_sum 4.5\nh_count 3\n"),
		[]byte("# HELP \"ü.temp\" UTF-8 \\\\ name\\n\n{\"ü.temp\",\"a.b\"=\"c\\\"d\"} -Inf\nc_total{k=\"v\"} NaN\n"),
		[]byte("# TYPE c counter\nc 1e3\n# TYPE g gauge\ng{a=\"x\",b=\"y\"} -0.5 -12\nu 7\n"),
	}
}

type expfmtCase struct {
	Name  string `json:"name"`
	In    string `json:"in,omitempty"`
	InB64 string `json:"in_b64,omitempty"`
	Out   string `json:"out"`
}

func generateExpfmt(t *testing.T, ctx *oracle.Context) {
	var cases []expfmtCase
	seen := map[string]bool{}
	skipped := 0
	add := func(name string, in []byte) {
		s := string(in)
		if seen[s] {
			return
		}
		seen[s] = true
		if archDependent(s) {
			skipped++
			return
		}
		c := expfmtCase{Name: name, Out: parseOutcome(s)}
		if utf8.Valid(in) {
			c.In = s
		} else {
			c.InB64 = base64.StdEncoding.EncodeToString(in)
		}
		cases = append(cases, c)
	}
	for i, s := range expfmtCorpus() {
		add(fmt.Sprintf("corpus %d", i), []byte(s))
	}
	r := ctx.Rand("expfmt_parse")
	bases := expfmtBases()
	for i := range bases {
		add(fmt.Sprintf("base %d", i), bases[i])
	}
	for i := 0; len(cases) < len(expfmtCorpus())+len(bases)+expfmtMutations && i < 50*expfmtMutations; i++ {
		add(fmt.Sprintf("mutation %d", i), mutateDoc(r, bases[r.IntN(len(bases))]))
	}
	t.Logf("expfmt_parse: %d cases, %d arch-dependent inputs left out", len(cases), skipped)
	ctx.WriteVectors(t, "expfmt_parse", map[string]any{"cases": cases})
}

// ---------------------------------------------------------------- PKI

var (
	tValid0 = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	tValid1 = time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)
)

type ocert struct {
	der  []byte
	cert *x509.Certificate
	key  crypto.Signer
}

func (c *ocert) pem() string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.der}))
}

type oraclePKI struct {
	serial          int64
	root, other     *ocert
	inter           *ocert
	clientCert      *ocert
	clientKeyPEM    string
	ok              *ocert // a.node.portcullis.internal under root
	okKeyPEM        string
	byID            map[string]*ocert // gather agents' certificates
	byIDKey         map[string]string
	certFile        string
	keyFile         string
	caFile          string
	dir             string
	clientChainPEMs string
}

func keyOf(t *testing.T, kind string) crypto.Signer {
	t.Helper()
	var k crypto.Signer
	var err error
	switch kind {
	case "p256":
		k, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "p384":
		k, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "p521":
		k, err = ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	case "rsa1024":
		k, err = rsa.GenerateKey(rand.Reader, 1024)
	case "rsa2048":
		k, err = rsa.GenerateKey(rand.Reader, 2048)
	case "rsa3072":
		k, err = rsa.GenerateKey(rand.Reader, 3072)
	case "ed25519":
		_, k, err = ed25519.GenerateKey(rand.Reader)
	default:
		t.Fatalf("key kind %q", kind)
	}
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func keyPEM(t *testing.T, k crypto.Signer, form string) string {
	t.Helper()
	var b *pem.Block
	switch form {
	case "pkcs8":
		der, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		b = &pem.Block{Type: "PRIVATE KEY", Bytes: der}
	case "pkcs1":
		b = &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k.(*rsa.PrivateKey))}
	case "sec1":
		der, err := x509.MarshalECPrivateKey(k.(*ecdsa.PrivateKey))
		if err != nil {
			t.Fatal(err)
		}
		b = &pem.Block{Type: "EC PRIVATE KEY", Bytes: der}
	default:
		t.Fatalf("key form %q", form)
	}
	return string(pem.EncodeToMemory(b))
}

// mk signs tpl with parent (nil: self-signed with key).
func (p *oraclePKI) mk(t *testing.T, tpl *x509.Certificate, parent *ocert, key crypto.Signer) *ocert {
	t.Helper()
	p.serial++
	if tpl.SerialNumber == nil {
		tpl.SerialNumber = big.NewInt(p.serial)
	}
	if tpl.NotBefore.IsZero() {
		tpl.NotBefore, tpl.NotAfter = tValid0, tValid1
	}
	pt, pk := tpl, key
	if parent != nil {
		pt, pk = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, pt, key.Public(), pk)
	if err != nil {
		t.Fatalf("create %s: %v", tpl.Subject.CommonName, err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &ocert{der: der, cert: c, key: key}
}

func caTpl(cn string) *x509.Certificate {
	return &x509.Certificate{Subject: pkix.Name{CommonName: cn}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
}

func leafTpl(cn string, dns []string, eku ...x509.ExtKeyUsage) *x509.Certificate {
	return &x509.Certificate{Subject: pkix.Name{CommonName: cn}, DNSNames: dns, ExtKeyUsage: eku, KeyUsage: x509.KeyUsageDigitalSignature}
}

func newOraclePKI(t *testing.T) *oraclePKI {
	p := &oraclePKI{dir: t.TempDir(), byID: map[string]*ocert{}, byIDKey: map[string]string{}}
	p.root = p.mk(t, caTpl("Node CA"), nil, keyOf(t, "p256"))
	p.other = p.mk(t, caTpl("Other CA"), nil, keyOf(t, "p256"))
	p.inter = p.mk(t, caTpl("Node Intermediate"), p.root, keyOf(t, "p256"))
	p.clientCert = p.mk(t, leafTpl("link.control", nil, x509.ExtKeyUsageClientAuth), p.root, keyOf(t, "p256"))
	p.clientKeyPEM = keyPEM(t, p.clientCert.key, "pkcs8")
	p.ok = p.mk(t, leafTpl("a.node.portcullis.internal", []string{"a.node.portcullis.internal"}, x509.ExtKeyUsageServerAuth), p.root, keyOf(t, "p256"))
	p.okKeyPEM = keyPEM(t, p.ok.key, "pkcs8")
	for _, id := range []string{"b", "c"} {
		name := id + ".node.portcullis.internal"
		c := p.mk(t, leafTpl(name, []string{name}, x509.ExtKeyUsageServerAuth), p.root, keyOf(t, "p256"))
		p.byID[id], p.byIDKey[id] = c, keyPEM(t, c.key, "pkcs8")
	}
	p.byID["a"], p.byIDKey["a"] = p.ok, p.okKeyPEM
	p.certFile = filepath.Join(p.dir, "link.crt")
	p.keyFile = filepath.Join(p.dir, "link.key")
	p.caFile = filepath.Join(p.dir, "ca.crt")
	writeFile(t, p.certFile, p.clientCert.pem())
	writeFile(t, p.keyFile, p.clientKeyPEM)
	writeFile(t, p.caFile, p.root.pem())
	return p
}

func writeFile(t *testing.T, path, s string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
}

// ---------------------------------------------------------------- servers

// agentSrv is one TLS agent on loopback.
type agentSrv struct {
	ln       net.Listener
	wg       sync.WaitGroup
	mu       sync.Mutex
	request  []byte
	sni      string
	alpn     []string
	hangDone chan struct{}
}

// serveAgent answers each connection: handshake, read the request head,
// then mode: "resp" writes resp and closes (close_notify), "eof" writes
// resp and closes the TCP connection without close_notify, "hang" never
// answers, "close" closes before the handshake, "alert12" is a TLS 1.2
// only server (cfg.MaxVersion).
func serveAgent(t *testing.T, cfg *tls.Config, mode string, resp []byte) *agentSrv {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &agentSrv{ln: ln, hangDone: make(chan struct{})}
	cfg = cfg.Clone()
	cfg.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		s.mu.Lock()
		s.sni, s.alpn = h.ServerName, append([]string{}, h.SupportedProtos...)
		s.mu.Unlock()
		return nil, nil
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				defer c.Close()
				if mode == "close" {
					return
				}
				tc := tls.Server(c, cfg)
				c.SetDeadline(time.Now().Add(20 * time.Second))
				if err := tc.Handshake(); err != nil {
					return
				}
				br := bufio.NewReader(tc)
				var head []byte
				for {
					line, err := br.ReadSlice('\n')
					head = append(head, line...)
					if err != nil || bytes.Equal(line, []byte("\r\n")) {
						break
					}
				}
				s.mu.Lock()
				s.request = head
				s.mu.Unlock()
				switch mode {
				case "hang":
					select {
					case <-s.hangDone:
					case <-time.After(20 * time.Second):
					}
					return
				case "eof":
					tc.Write(resp)
					c.Close()
					return
				}
				tc.Write(resp)
				tc.Close()
			}()
		}
	}()
	t.Cleanup(func() {
		close(s.hangDone)
		ln.Close()
		s.wg.Wait()
	})
	return s
}

const agentOKBody = "# TYPE portcullis_agent_up gauge\nportcullis_agent_up 1\n"

func httpOK(body string) []byte {
	return []byte(fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: %d\r\n\r\n%s", len(body), body))
}

// ---------------------------------------------------------------- agent_tls

type tlsCase struct {
	Name string `json:"name"`
	// The server: its chain (leaf first) and key, and its parameters.
	Chain   []string `json:"chain,omitempty"`
	Garbage bool     `json:"garbage_intermediate,omitempty"`
	Key     string   `json:"key,omitempty"`
	KeyKind string   `json:"key_kind,omitempty"`
	// "" = TLS 1.3, default groups; "tls12", "p521", "p256", "mlkem"
	Params string `json:"params,omitempty"`
	// "verify" (RequireAndVerifyClientCert, the node CA), "verify_other"
	// (the other CA), "any" (RequireAnyClientCert, no CA list), "none",
	// "if_given" (VerifyClientCertIfGiven, the node CA).
	ClientAuth string `json:"client_auth"`
	// Client-side files (absent = the PKI's): PEM text, "missing" = no file.
	CA         *string `json:"ca,omitempty"`
	ClientCert *string `json:"client_cert,omitempty"`
	ClientKey  *string `json:"client_key,omitempty"`
	Go         string  `json:"go"`
}

func ps(s string) *string { return &s }

func generateAgentTLS(t *testing.T, ctx *oracle.Context, p *oraclePKI) {
	sa := x509.ExtKeyUsageServerAuth
	name := "a.node.portcullis.internal"
	var cases []tlsCase
	leaf := func(tpl *x509.Certificate, parent *ocert, kind string) (*ocert, string) {
		if kind == "" {
			kind = "p256"
		}
		k := keyOf(t, kind)
		c := p.mk(t, tpl, parent, k)
		form := "pkcs8"
		return c, keyPEM(t, k, form)
	}
	add := func(c tlsCase) { cases = append(cases, c) }
	srv := func(n string, c *ocert, key string, chain ...*ocert) tlsCase {
		tc := tlsCase{Name: n, Chain: []string{c.pem()}, Key: key, ClientAuth: "verify"}
		for _, x := range chain {
			tc.Chain = append(tc.Chain, x.pem())
		}
		return tc
	}
	// The baseline.
	add(srv("ok_p256", p.ok, p.okKeyPEM))
	// EKU.
	c, k := leaf(leafTpl(name, []string{name}), p.root, "")
	add(srv("eku_absent", c, k))
	c, k = leaf(leafTpl(name, []string{name}, x509.ExtKeyUsageClientAuth), p.root, "")
	add(srv("eku_client_only", c, k))
	c, k = leaf(leafTpl(name, []string{name}, x509.ExtKeyUsageAny), p.root, "")
	add(srv("eku_any", c, k))
	c, k = leaf(leafTpl(name, []string{name}, x509.ExtKeyUsageClientAuth, sa), p.root, "")
	add(srv("eku_client_and_server", c, k))
	tpl := leafTpl(name, []string{name})
	tpl.UnknownExtKeyUsage = []asn1.ObjectIdentifier{{1, 2, 3, 4}}
	c, k = leaf(tpl, p.root, "")
	add(srv("eku_unknown_only", c, k))
	// SAN and name.
	c, k = leaf(leafTpl(name, nil, sa), p.root, "")
	add(srv("san_missing_cn_only", c, k))
	c, k = leaf(leafTpl("b.node.portcullis.internal", []string{"b.node.portcullis.internal"}, sa), p.root, "")
	add(srv("san_other_id", c, k))
	c, k = leaf(leafTpl("x", []string{"*.node.portcullis.internal"}, sa), p.root, "")
	add(srv("san_wildcard", c, k))
	c, k = leaf(leafTpl("x", []string{"*.portcullis.internal"}, sa), p.root, "")
	add(srv("san_wildcard_too_high", c, k))
	c, k = leaf(leafTpl("x", []string{"a*.node.portcullis.internal"}, sa), p.root, "")
	add(srv("san_partial_wildcard", c, k))
	c, k = leaf(leafTpl("x", []string{"A.NODE.Portcullis.Internal"}, sa), p.root, "")
	add(srv("san_upper_case", c, k))
	c, k = leaf(leafTpl("x", []string{name + "."}, sa), p.root, "")
	add(srv("san_trailing_dot", c, k))
	c, k = leaf(leafTpl("x", []string{"a.node.portcullis.internal.evil"}, sa), p.root, "")
	add(srv("san_suffix", c, k))
	c, k = leaf(leafTpl("x", []string{"node.portcullis.internal", "aa.node.portcullis.internal"}, sa), p.root, "")
	add(srv("san_near_misses", c, k))
	tpl = leafTpl("x", nil, sa)
	tpl.IPAddresses = []net.IP{net.ParseIP("10.214.0.10")}
	c, k = leaf(tpl, p.root, "")
	add(srv("san_ip_only", c, k))
	tpl = leafTpl("x", []string{"b.node.portcullis.internal", name}, sa)
	c, k = leaf(tpl, p.root, "")
	add(srv("san_second_entry", c, k))
	// A worker presenting another worker's (CA-signed) certificate.
	add(srv("ca_signed_other_id", p.byID["b"], p.byIDKey["b"]))
	// Expiry.
	tpl = leafTpl(name, []string{name}, sa)
	tpl.NotBefore, tpl.NotAfter = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)
	c, k = leaf(tpl, p.root, "")
	add(srv("leaf_expired", c, k))
	tpl = leafTpl(name, []string{name}, sa)
	tpl.NotBefore, tpl.NotAfter = time.Date(2090, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)
	c, k = leaf(tpl, p.root, "")
	add(srv("leaf_not_yet_valid", c, k))
	// Issuers.
	c, k = leaf(leafTpl(name, []string{name}, sa), p.other, "")
	add(srv("other_ca", c, k))
	c, k = leaf(leafTpl(name, []string{name}, sa), nil, "")
	add(srv("self_signed", c, k))
	sk := keyOf(t, "p256")
	st := caTpl(name)
	st.DNSNames, st.ExtKeyUsage = []string{name}, []x509.ExtKeyUsage{sa}
	sc := p.mk(t, st, nil, sk)
	add(srv("self_signed_ca_leaf", sc, keyPEM(t, sk, "pkcs8")))
	c, k = leaf(leafTpl(name, []string{name}, sa), p.inter, "")
	add(srv("chain_intermediate", c, k, p.inter))
	add(srv("chain_intermediate_and_root", c, k, p.inter, p.root))
	add(srv("chain_intermediate_missing", c, k))
	gb := srv("chain_garbage_intermediate", p.ok, p.okKeyPEM)
	gb.Garbage = true
	add(gb)
	add(srv("chain_unrelated_extra", p.ok, p.okKeyPEM, p.other))
	it := caTpl("Expired Int")
	it.NotBefore, it.NotAfter = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)
	ie := p.mk(t, it, p.root, keyOf(t, "p256"))
	c, k = leaf(leafTpl(name, []string{name}, sa), ie, "")
	add(srv("intermediate_expired", c, k, ie))
	it = &x509.Certificate{Subject: pkix.Name{CommonName: "Not CA Int"}, BasicConstraintsValid: true, IsCA: false, KeyUsage: x509.KeyUsageCertSign}
	inc := p.mk(t, it, p.root, keyOf(t, "p256"))
	c, k = leaf(leafTpl(name, []string{name}, sa), inc, "")
	add(srv("intermediate_not_ca", c, k, inc))
	it = caTpl("Client Int")
	it.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	icl := p.mk(t, it, p.root, keyOf(t, "p256"))
	c, k = leaf(leafTpl(name, []string{name}, sa), icl, "")
	add(srv("intermediate_eku_client", c, k, icl))
	it = caTpl("Server Int")
	it.ExtKeyUsage = []x509.ExtKeyUsage{sa}
	isv := p.mk(t, it, p.root, keyOf(t, "p256"))
	c, k = leaf(leafTpl(name, []string{name}, sa), isv, "")
	add(srv("intermediate_eku_server", c, k, isv))
	it = caTpl("Any Int")
	it.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageAny}
	ian := p.mk(t, it, p.root, keyOf(t, "p256"))
	c, k = leaf(leafTpl(name, []string{name}, sa), ian, "")
	add(srv("intermediate_eku_any", c, k, ian))
	it = caTpl("PathLen0 Int")
	it.MaxPathLen, it.MaxPathLenZero = 0, true
	ip0 := p.mk(t, it, p.root, keyOf(t, "p256"))
	sub := p.mk(t, caTpl("Sub Int"), ip0, keyOf(t, "p256"))
	c, k = leaf(leafTpl(name, []string{name}, sa), sub, "")
	add(srv("intermediate_pathlen0_sub", c, k, sub, ip0))
	c, k = leaf(leafTpl(name, []string{name}, sa), ip0, "")
	add(srv("intermediate_pathlen0_direct", c, k, ip0))
	it = caTpl("Policy Int")
	it.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 36}, Critical: true, Value: []byte{0x30, 0x03, 0x80, 0x01, 0x00}}}
	ipol := p.mk(t, it, p.root, keyOf(t, "p256"))
	c, k = leaf(leafTpl(name, []string{name}, sa), ipol, "")
	add(srv("intermediate_require_explicit_policy", c, k, ipol))
	it = caTpl("Crit Int")
	it.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 3, 4, 5}, Critical: true, Value: []byte{0x05, 0x00}}}
	icr := p.mk(t, it, p.root, keyOf(t, "p256"))
	c, k = leaf(leafTpl(name, []string{name}, sa), icr, "")
	add(srv("intermediate_unknown_critical", c, k, icr))
	tpl = leafTpl(name, []string{name}, sa)
	tpl.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 3, 4, 5}, Critical: true, Value: []byte{0x05, 0x00}}}
	c, k = leaf(tpl, p.root, "")
	add(srv("leaf_unknown_critical", c, k))
	tpl = leafTpl(name, []string{name}, sa)
	tpl.IsCA, tpl.BasicConstraintsValid = true, true
	c, k = leaf(tpl, p.root, "")
	add(srv("leaf_is_ca", c, k))
	// Key types and signature algorithms.
	for _, kind := range []string{"p384", "p521", "rsa1024", "rsa2048", "rsa3072", "ed25519"} {
		c, k = leaf(leafTpl(name, []string{name}, sa), p.root, kind)
		tc := srv("key_"+kind, c, k)
		tc.KeyKind = kind
		add(tc)
	}
	for _, sig := range []x509.SignatureAlgorithm{x509.ECDSAWithSHA384, x509.ECDSAWithSHA512} {
		tpl = leafTpl(name, []string{name}, sa)
		tpl.SignatureAlgorithm = sig
		c, k = leaf(tpl, p.root, "")
		add(srv("sig_"+strings.ToLower(sig.String()), c, k))
	}
	// Roots of other key types, signing the leaf directly (their own CA file).
	for _, kind := range []string{"p384", "p521", "rsa1024", "rsa2048", "ed25519"} {
		r := p.mk(t, caTpl("Root "+kind), nil, keyOf(t, kind))
		c, k = leaf(leafTpl(name, []string{name}, sa), r, "")
		tc := srv("root_"+kind, c, k)
		tc.CA = ps(r.pem())
		add(tc)
		if kind == "rsa2048" {
			tpl = leafTpl(name, []string{name}, sa)
			tpl.SignatureAlgorithm = x509.SHA256WithRSAPSS
			c, k = leaf(tpl, r, "")
			tc = srv("root_rsa2048_pss", c, k)
			tc.CA = ps(r.pem())
			add(tc)
		}
	}
	// Root-level constraints (their own CA file).
	rootVar := func(n string, tpl *x509.Certificate, withInt bool) {
		r := p.mk(t, tpl, nil, keyOf(t, "p256"))
		var tc tlsCase
		if withInt {
			in := p.mk(t, caTpl("Int of "+n), r, keyOf(t, "p256"))
			c, k := leaf(leafTpl(name, []string{name}, sa), in, "")
			tc = srv(n, c, k, in)
		} else {
			c, k := leaf(leafTpl(name, []string{name}, sa), r, "")
			tc = srv(n, c, k)
		}
		tc.CA = ps(r.pem())
		add(tc)
	}
	rt := caTpl("Root PathLen0")
	rt.MaxPathLen, rt.MaxPathLenZero = 0, true
	rootVar("root_pathlen0_with_intermediate", rt, true)
	rt = caTpl("Root PathLen0 direct")
	rt.MaxPathLen, rt.MaxPathLenZero = 0, true
	rootVar("root_pathlen0_direct", rt, false)
	rt = caTpl("Root PathLen1")
	rt.MaxPathLen = 1
	rootVar("root_pathlen1_with_intermediate", rt, true)
	rt = caTpl("Root Expired")
	rt.NotBefore, rt.NotAfter = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)
	rootVar("root_expired", rt, false)
	rt = caTpl("Root Future")
	rt.NotBefore, rt.NotAfter = time.Date(2090, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)
	rootVar("root_not_yet_valid", rt, false)
	rt = caTpl("Root EKU client")
	rt.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	rootVar("root_eku_client", rt, false)
	rt = caTpl("Root EKU server")
	rt.ExtKeyUsage = []x509.ExtKeyUsage{sa}
	rootVar("root_eku_server", rt, false)
	rt = &x509.Certificate{Subject: pkix.Name{CommonName: "Root not CA"}, BasicConstraintsValid: true, IsCA: false}
	rootVar("root_not_ca_direct", rt, false)
	rt = caTpl("Root NC permitted")
	rt.PermittedDNSDomains, rt.PermittedDNSDomainsCritical = []string{"node.portcullis.internal"}, true
	rootVar("root_nc_permitted", rt, false)
	rt = caTpl("Root NC dot")
	rt.PermittedDNSDomains, rt.PermittedDNSDomainsCritical = []string{".node.portcullis.internal"}, true
	rootVar("root_nc_permitted_dot", rt, false)
	rt = caTpl("Root NC other")
	rt.PermittedDNSDomains, rt.PermittedDNSDomainsCritical = []string{"other.internal"}, true
	rootVar("root_nc_permitted_other", rt, false)
	rt = caTpl("Root NC excluded")
	rt.ExcludedDNSDomains = []string{name}
	rootVar("root_nc_excluded", rt, false)
	rt = caTpl("Root policy")
	rt.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 36}, Critical: true, Value: []byte{0x30, 0x03, 0x80, 0x01, 0x00}}}
	rootVar("root_require_explicit_policy", rt, false)
	// Server parameters.
	for _, prm := range []string{"tls12", "p521", "p256", "p384", "mlkem", "x25519"} {
		tc := srv("params_"+prm, p.ok, p.okKeyPEM)
		tc.Params = prm
		add(tc)
	}
	for _, ca := range []string{"none", "verify_other", "any", "if_given"} {
		tc := srv("client_auth_"+ca, p.ok, p.okKeyPEM)
		tc.ClientAuth = ca
		add(tc)
	}
	// Client-side files.
	file := func(n string, mod func(*tlsCase)) {
		tc := srv(n, p.ok, p.okKeyPEM)
		mod(&tc)
		add(tc)
	}
	file("files_cert_missing", func(c *tlsCase) { c.ClientCert = ps("missing") })
	file("files_key_missing", func(c *tlsCase) { c.ClientKey = ps("missing") })
	file("files_ca_missing", func(c *tlsCase) { c.CA = ps("missing") })
	file("files_cert_empty", func(c *tlsCase) { c.ClientCert = ps("") })
	file("files_ca_empty", func(c *tlsCase) { c.CA = ps("") })
	file("files_ca_garbage", func(c *tlsCase) { c.CA = ps("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n") })
	file("files_ca_junk_then_valid", func(c *tlsCase) {
		c.CA = ps("junk\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n-----BEGIN X509 CRL-----\nAAAA\n-----END X509 CRL-----\n" + p.root.pem())
	})
	file("files_ca_headers_only", func(c *tlsCase) {
		c.CA = ps(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Headers: map[string]string{"A": "b"}, Bytes: p.root.der})))
	})
	file("files_ca_headers_and_valid", func(c *tlsCase) {
		c.CA = ps(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Headers: map[string]string{"A": "b"}, Bytes: p.root.der})) + p.root.pem())
	})
	file("files_ca_other_then_node", func(c *tlsCase) { c.CA = ps(p.other.pem() + p.root.pem()) })
	file("files_ca_other_only", func(c *tlsCase) { c.CA = ps(p.other.pem()) })
	file("files_key_mismatch", func(c *tlsCase) { c.ClientKey = ps(p.okKeyPEM) })
	file("files_key_sec1", func(c *tlsCase) { c.ClientKey = ps(keyPEM(t, p.clientCert.key, "sec1")) })
	file("files_key_ec_params_first", func(c *tlsCase) {
		c.ClientKey = ps("-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n-----END EC PARAMETERS-----\n" + p.clientKeyPEM)
	})
	file("files_key_garbage", func(c *tlsCase) { c.ClientKey = ps("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n") })
	file("files_cert_other_block_first", func(c *tlsCase) {
		c.ClientCert = ps("-----BEGIN X509 CRL-----\nAAAA\n-----END X509 CRL-----\n" + p.clientCert.pem())
	})
	file("files_cert_chain", func(c *tlsCase) {
		in := p.inter
		ck := keyOf(t, "p256")
		cc := p.mk(t, leafTpl("link.control", nil, x509.ExtKeyUsageClientAuth), in, ck)
		c.ClientCert = ps(cc.pem() + in.pem())
		c.ClientKey = ps(keyPEM(t, ck, "pkcs8"))
	})
	for _, kind := range []string{"rsa2048", "p384", "p521", "ed25519"} {
		ck := keyOf(t, kind)
		cc := p.mk(t, leafTpl("link.control", nil, x509.ExtKeyUsageClientAuth), p.root, ck)
		forms := []string{"pkcs8"}
		if kind == "rsa2048" {
			forms = append(forms, "pkcs1")
		}
		for _, form := range forms {
			file("files_client_"+kind+"_"+form, func(c *tlsCase) {
				c.ClientCert = ps(cc.pem())
				c.ClientKey = ps(keyPEM(t, ck, form))
			})
		}
	}
	// Run every case through Go's scrape.
	var request, sni string
	var alpn []string
	for i := range cases {
		cases[i].Go = runTLSCase(t, p, &cases[i], func(s *agentSrv) {
			if cases[i].Name == "ok_p256" {
				s.mu.Lock()
				request, sni, alpn = string(s.request), s.sni, s.alpn
				s.mu.Unlock()
			}
		})
	}
	if request == "" {
		t.Fatal("agent_tls: ok_p256 recorded no request")
	}
	ctx.WriteVectors(t, "agent_tls", map[string]any{
		"ca":       p.root.pem(),
		"other_ca": p.other.pem(),
		// serverConfig's extra client CA for cases with their own client
		// certificate.
		"intermediate": p.inter.pem(),
		"client_cert":  p.clientCert.pem(),
		"client_key":   p.clientKeyPEM,
		"id":           "a",
		"body":         agentOKBody,
		"request":      request,
		"sni":          sni,
		"alpn":         alpn,
		"cases":        cases,
	})
}

// serverConfig builds the case's Go TLS server.
func serverConfig(t *testing.T, p *oraclePKI, c *tlsCase) (*tls.Config, string) {
	t.Helper()
	var chain [][]byte
	for _, s := range c.Chain {
		b, _ := pem.Decode([]byte(s))
		chain = append(chain, b.Bytes)
	}
	if c.Garbage {
		chain = append(chain, []byte{0x30, 0x03, 0x02, 0x01, 0x01})
	}
	kb, _ := pem.Decode([]byte(c.Key))
	key, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		t.Fatalf("%s: server key: %v", c.Name, err)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{{Certificate: chain, PrivateKey: key}}, MinVersion: tls.VersionTLS12}
	nodePool := x509.NewCertPool()
	nodePool.AddCert(p.root.cert)
	otherPool := x509.NewCertPool()
	otherPool.AddCert(p.other.cert)
	if c.CA != nil && *c.CA != "missing" {
		// A case with its own CA file trusts its client certificate
		// under the node CA still (the client files are the PKI's).
		nodePool = x509.NewCertPool()
		nodePool.AddCert(p.root.cert)
	}
	if c.ClientCert != nil {
		nodePool.AddCert(p.inter.cert)
	}
	switch c.ClientAuth {
	case "verify":
		cfg.ClientAuth, cfg.ClientCAs = tls.RequireAndVerifyClientCert, nodePool
	case "verify_other":
		cfg.ClientAuth, cfg.ClientCAs = tls.RequireAndVerifyClientCert, otherPool
	case "any":
		cfg.ClientAuth = tls.RequireAnyClientCert
	case "if_given":
		cfg.ClientAuth, cfg.ClientCAs = tls.VerifyClientCertIfGiven, nodePool
	case "none":
		cfg.ClientAuth = tls.NoClientCert
	}
	mode := "resp"
	switch c.Params {
	case "tls12":
		cfg.MaxVersion = tls.VersionTLS12
	case "p521":
		cfg.CurvePreferences = []tls.CurveID{tls.CurveP521}
	case "p256":
		cfg.CurvePreferences = []tls.CurveID{tls.CurveP256}
	case "p384":
		cfg.CurvePreferences = []tls.CurveID{tls.CurveP384}
	case "x25519":
		cfg.CurvePreferences = []tls.CurveID{tls.X25519}
	case "mlkem":
		cfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	}
	return cfg, mode
}

// clientFiles writes the case's client files; "missing" leaves a path out.
func clientFiles(t *testing.T, p *oraclePKI, ca, cert, key *string) (string, string, string) {
	t.Helper()
	dir := t.TempDir()
	one := func(n string, v *string, def string) string {
		path := filepath.Join(dir, n)
		if v == nil {
			writeFile(t, path, def)
		} else if *v != "missing" {
			writeFile(t, path, *v)
		}
		return path
	}
	return one("ca.crt", ca, p.root.pem()), one("link.crt", cert, p.clientCert.pem()), one("link.key", key, p.clientKeyPEM)
}

func runTLSCase(t *testing.T, p *oraclePKI, c *tlsCase, after func(*agentSrv)) string {
	t.Helper()
	cfg, mode := serverConfig(t, p, c)
	s := serveAgent(t, cfg, mode, httpOK(agentOKBody))
	caF, certF, keyF := clientFiles(t, p, c.CA, c.ClientCert, c.ClientKey)
	g := &AgentGatherer{CertFile: certF, KeyFile: keyF, CAFile: caF}
	base, err := g.tlsConfig()
	if err != nil {
		return "no_config"
	}
	dial := func(ctx context.Context, _ netip.AddrPort) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", s.ln.Addr().String())
	}
	fams, err := scrape(base, dial, "a", netip.MustParseAddr("10.214.0.10"), 10*time.Second)
	after(s)
	if err != nil {
		return "fail"
	}
	if _, ok := fams["portcullis_agent_up"]; !ok {
		t.Fatalf("%s: scraped without the agent's family", c.Name)
	}
	return "ok"
}

// ---------------------------------------------------------------- agent_gather

// seg is one piece of an agent's response bytes.
type seg struct {
	S    string `json:"s,omitempty"`
	B64  string `json:"b64,omitempty"`
	Rep  string `json:"rep,omitempty"`
	Seq  string `json:"seq,omitempty"` // a format with one %d, i = 0..N-1
	N    int    `json:"n,omitempty"`
	Gzip []seg  `json:"gzip,omitempty"`
}

func expand(segs []seg) []byte {
	var b bytes.Buffer
	for _, s := range segs {
		switch {
		case s.Gzip != nil:
			var z bytes.Buffer
			w := gzip.NewWriter(&z)
			w.Write(expand(s.Gzip))
			w.Close()
			b.Write(z.Bytes())
		case s.B64 != "":
			d, err := base64.StdEncoding.DecodeString(s.B64)
			if err != nil {
				panic(err)
			}
			b.Write(d)
		case s.Rep != "":
			b.WriteString(strings.Repeat(s.Rep, s.N))
		case s.Seq != "":
			for i := range s.N {
				fmt.Fprintf(&b, s.Seq, i)
			}
		default:
			b.WriteString(s.S)
		}
	}
	return b.Bytes()
}

type gatherAgent struct {
	// "resp" (default), "eof", "hang", "close", "refuse", "wrong_cert"
	Mode string `json:"mode,omitempty"`
	Resp []seg  `json:"resp,omitempty"`
}

type gatherCase struct {
	Name string `json:"name"`
	// The link.json document; LiveDiffers = the live document is an equal
	// copy (another pointer), LiveNil = no live document, CurNil = none
	// applied.
	Doc         string                 `json:"doc"`
	LiveDiffers bool                   `json:"live_differs,omitempty"`
	LiveNil     bool                   `json:"live_nil,omitempty"`
	CurNil      bool                   `json:"cur_nil,omitempty"`
	NoCertFile  bool                   `json:"no_cert_file,omitempty"`
	TimeoutMs   int                    `json:"timeout_ms"`
	Agents      map[string]gatherAgent `json:"agents"`
	Out         []gatherOut            `json:"out"`
}

type gatherOut struct {
	Accept      string `json:"accept,omitempty"`
	Status      int    `json:"status"`
	ContentType string `json:"content_type"`
	Body        string `json:"body,omitempty"`
	BodyB64     string `json:"body_b64,omitempty"`
	// Bodies over bigBody bytes: their length and sha256 only.
	BodySHA256 string `json:"body_sha256,omitempty"`
	BodyLen    int    `json:"body_len,omitempty"`
}

const bigBody = 16 << 10

func collapseSpaces(b []byte) []byte {
	out := make([]byte, 0, len(b))
	for _, c := range b {
		if c == ' ' && len(out) > 0 && out[len(out)-1] == ' ' {
			continue
		}
		out = append(out, c)
	}
	return out
}

var gatherReqs = []string{
	"",
	"application/vnd.google.protobuf;proto=io.prometheus.client.MetricFamily;encoding=delimited;q=0.7,application/openmetrics-text;version=1.0.0;escaping=allow-utf-8;q=0.6,application/openmetrics-text;version=0.0.1;q=0.5,text/plain;version=1.0.0;escaping=allow-utf-8;q=0.4,text/plain;version=0.0.4;q=0.3,*/*;q=0.2",
	"application/vnd.google.protobuf;proto=io.prometheus.client.MetricFamily;encoding=compact-text;escaping=allow-utf-8",
}

func linkDoc(peers ...string) string {
	var ps []string
	for i, p := range peers {
		parts := strings.Split(p, ":") // id:state
		ps = append(ps, fmt.Sprintf(`{"id":%q,"public_key":"%s","ip":"10.214.0.%d","state":%q}`,
			parts[0], base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{byte(i + 1)}, 32)), 10+i, parts[1]))
	}
	return fmt.Sprintf(`{"version":1,"written_at":"2026-12-01T00:00:00Z","subnet":"10.214.0.0/24","peers":[%s],"relays":[]}`, strings.Join(ps, ","))
}

func ok200(body ...seg) []seg {
	return append([]seg{{S: "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n"}}, body...)
}

func gatherCases() []gatherCase {
	up := seg{S: agentOKBody}
	resp := func(segs ...seg) gatherAgent { return gatherAgent{Resp: segs} }
	cl := func(body string) gatherAgent {
		return resp(seg{S: fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(body), body)})
	}
	one := func(n string, a gatherAgent) gatherCase {
		return gatherCase{Name: n, Doc: linkDoc("a:ready"), Agents: map[string]gatherAgent{"a": a}}
	}
	var cs []gatherCase
	add := func(c ...gatherCase) { cs = append(cs, c...) }
	// The link.json states.
	add(gatherCase{Name: "doc_no_peers", Doc: linkDoc(), Agents: map[string]gatherAgent{}})
	add(gatherCase{Name: "doc_enrolling_only", Doc: linkDoc("a:enrolling"), Agents: map[string]gatherAgent{"a": cl(agentOKBody)}})
	add(gatherCase{Name: "doc_ready_and_enrolling", Doc: linkDoc("a:ready", "b:enrolling", "c:ready"), Agents: map[string]gatherAgent{"a": cl(agentOKBody), "b": cl(agentOKBody), "c": cl("# TYPE portcullis_agent_up gauge\nportcullis_agent_up 0\n")}})
	add(gatherCase{Name: "doc_live_differs", Doc: linkDoc("a:ready"), LiveDiffers: true, Agents: map[string]gatherAgent{"a": cl(agentOKBody)}})
	add(gatherCase{Name: "doc_live_nil", Doc: linkDoc("a:ready"), LiveNil: true, Agents: map[string]gatherAgent{"a": cl(agentOKBody)}})
	add(gatherCase{Name: "doc_cur_nil", Doc: linkDoc("a:ready"), CurNil: true, Agents: map[string]gatherAgent{"a": cl(agentOKBody)}})
	add(gatherCase{Name: "no_cert_file", Doc: linkDoc("a:ready"), NoCertFile: true, Agents: map[string]gatherAgent{"a": cl(agentOKBody)}})
	// TestAgentMetricsRelabelled's bodies.
	relabelled := "# TYPE portcullis_agent_up gauge\nportcullis_agent_up 1\nportcullis_agent_up{server=\"forged\",x=\"1\"} 1\n" +
		"# TYPE portcullis_agent_info gauge\nportcullis_agent_info{server=\"a\",version=\"v1\"} 1\n" +
		"# TYPE wg_link_peer_rx_bytes_total counter\nwg_link_peer_rx_bytes_total{server=\"x\"} 9\n" +
		"# TYPE portcullis_status_ok gauge\nportcullis_status_ok 0\n" +
		"# TYPE portcullis_backup_last_success_timestamp_seconds gauge\nportcullis_backup_last_success_timestamp_seconds 1\n" +
		"# TYPE go_goroutines gauge\ngo_goroutines 3\n"
	add(gatherCase{Name: "relabelled", Doc: linkDoc("a:ready", "b:ready"), Agents: map[string]gatherAgent{"a": cl(relabelled), "b": {Mode: "wrong_cert", Resp: cl(agentOKBody).Resp}}})
	// Review Focus 5: forged agents.
	add(one("forgery_server_label_other", cl("# TYPE portcullis_agent_up gauge\nportcullis_agent_up{server=\"b\"} 1\nportcullis_agent_up{server=\"a\"} 2\nportcullis_agent_up{\"server\"=\"c\"} 3\nportcullis_agent_up{server=\"\"} 4\n")))
	add(one("forgery_server_label_own", cl("# TYPE portcullis_agent_x gauge\nportcullis_agent_x{z=\"1\",server=\"a\",b=\"2\"} 1\n")))
	add(one("forgery_prefix_outside", cl("# TYPE portcullis_agentx gauge\nportcullis_agentx 1\n# TYPE wg_link_agent_scrape_ok gauge\nwg_link_agent_scrape_ok{server=\"b\"} 1\n# TYPE Portcullis_agent_up gauge\nPortcullis_agent_up 1\n{\"portcullis_agent_ü\"} 5\n# TYPE portcullis_agent_ gauge\nportcullis_agent_ 6\n")))
	add(gatherCase{Name: "forgery_type_conflict", Doc: linkDoc("a:ready", "b:ready", "c:ready"), Agents: map[string]gatherAgent{
		"a": cl("# TYPE portcullis_agent_t gauge\nportcullis_agent_t 1\n"),
		"b": cl("# TYPE portcullis_agent_t counter\nportcullis_agent_t 2\n"),
		"c": cl("portcullis_agent_t 3\n"),
	}})
	add(gatherCase{Name: "forgery_help_conflict", Doc: linkDoc("a:ready", "b:ready"), Agents: map[string]gatherAgent{
		"a": cl("# HELP portcullis_agent_h one\nportcullis_agent_h 1\n"),
		"b": cl("# HELP portcullis_agent_h two\nportcullis_agent_h 2\n"),
	}})
	add(one("forgery_duplicate_series", cl("portcullis_agent_d{a=\"1\"} 1\nportcullis_agent_d{a=\"1\"} 2\nportcullis_agent_d{a=\"1\"} 3 5\nportcullis_agent_d{a=\"1\",server=\"a\"} 4\n")))
	add(one("forgery_invalid_label_names", cl("portcullis_agent_l{__x=\"1\"} 1\nportcullis_agent_l{\"a.b\"=\"1\"} 2\nportcullis_agent_l{\"\xc3\xbc\"=\"1\"} 3\n")))
	add(one("forgery_suffix_collisions", cl("# TYPE portcullis_agent_s summary\nportcullis_agent_s_count 1\n# TYPE portcullis_agent_s_sum gauge\nportcullis_agent_s_sum 2\n# TYPE portcullis_agent_h histogram\nportcullis_agent_h_bucket{le=\"1\"} 1\n# TYPE portcullis_agent_h_bucket gauge\nportcullis_agent_h_bucket 1\n")))
	add(one("forgery_summary_quantile_label", cl("# TYPE portcullis_agent_q summary\nportcullis_agent_q{quantile=\"0.5\"} 1\nportcullis_agent_q_count 1\n")))
	add(one("forgery_kinds", cl("# TYPE portcullis_agent_gh gauge_histogram\nportcullis_agent_gh_bucket{le=\"1\"} 1.5\nportcullis_agent_gh_count 2\nportcullis_agent_gh_sum 3\n# TYPE portcullis_agent_hf histogram\nportcullis_agent_hf_bucket{le=\"2\"} 2.5\nportcullis_agent_hf_bucket{le=\"+Inf\"} 3\nportcullis_agent_hf_count 3\n# TYPE portcullis_agent_c counter\nportcullis_agent_c NaN 17\nportcullis_agent_un -Inf\n# HELP portcullis_agent_e esc \\\\ \\n \"\nportcullis_agent_e{v=\"a\\\"b\\\\c\\nd\"} -0\n")))
	add(one("forgery_help_not_utf8", cl("# HELP portcullis_agent_bad b\xffd\nportcullis_agent_bad 1\n")))
	// Not here: a body that makes Go's parser panic (expfmt_parse's "P"
	// cases, e.g. "# TYPE s summary\n# TYPE g gauge\n{\"s\",b=\"1\"} 1\n")
	// crashes Go's whole process from the scrape goroutine; Rust refuses
	// the scrape (class agent-body-parser-panic in wg/PORTING.md,
	// wg/tests/agent.rs parser_panic_body_refused).
	// Caps: families, series, body size (identity and gunzipped).
	fam := func(n int) gatherAgent {
		return resp(append(ok200(), seg{Seq: "portcullis_agent_f%d 1\n", N: n})...)
	}
	add(one("forgery_families_2000", fam(2000)), one("forgery_families_2001", fam(2001)))
	ser := func(n int) gatherAgent {
		return resp(append(ok200(), seg{Seq: "portcullis_agent_s{i=\"%d\"} 1\n", N: n})...)
	}
	add(one("forgery_series_20000", ser(20000)), one("forgery_series_20001", ser(20001)))
	pad := func(total int) []seg {
		// "# " + x… + "\n": a comment of exactly total bytes.
		return []seg{{S: "# "}, {Rep: "x", N: total - 3}, {S: "\n"}}
	}
	add(one("forgery_body_4mib", resp(append(ok200(), pad(4<<20)...)...)))
	add(one("forgery_body_4mib_plus_1", resp(append(ok200(), pad(4<<20+1)...)...)))
	gz := func(total int) gatherAgent {
		return resp(seg{S: "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n"}, seg{Gzip: append([]seg{up}, pad(total-len(agentOKBody))...)})
	}
	add(one("forgery_gzip_4mib", gz(4<<20)), one("forgery_gzip_4mib_plus_1", gz(4<<20+1)))
	add(one("forgery_gzip_bomb", resp(seg{S: "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: "}, seg{S: "@@"}, seg{S: "\r\n\r\n"}, seg{Gzip: []seg{{Rep: "#", N: 64 << 20}}})))
	// HTTP framing.
	add(one("http_ok_chunked", resp(seg{S: "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"}, seg{S: fmt.Sprintf("%x;ext=1\r\n%s\r\n0\r\n\r\n", len(agentOKBody), agentOKBody)})))
	add(one("http_chunked_trailer", resp(seg{S: "HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\nTrailer: X-T\r\n\r\n"}, seg{S: fmt.Sprintf("%X\r\n%s\r\n0\r\nX-T: 1\r\n\r\n", len(agentOKBody), agentOKBody)})))
	add(one("http_chunked_bad_trailer", resp(seg{S: "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"}, seg{S: fmt.Sprintf("%x\r\n%s\r\n0\r\nX-T 1\r\n\r\n", len(agentOKBody), agentOKBody)})))
	add(one("http_chunked_no_trailer_crlf", resp(seg{S: "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"}, seg{S: fmt.Sprintf("%x\r\n%s\r\n0\r\n", len(agentOKBody), agentOKBody)})))
	add(one("http_chunked_bare_lf", resp(seg{S: "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"}, seg{S: fmt.Sprintf("%x\n%s\r\n0\r\n\r\n", len(agentOKBody), agentOKBody)})))
	add(one("http_chunked_bad_footer", resp(seg{S: "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"}, seg{S: fmt.Sprintf("%x\r\n%sXX0\r\n\r\n", len(agentOKBody), agentOKBody)})))
	add(one("http_chunked_size_overflow", resp(seg{S: "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"}, seg{S: "10000000000000000\r\nx"})))
	add(one("http_chunked_size_max", resp(seg{S: "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"}, seg{S: "ffffffffffffffff\r\n" + agentOKBody})))
	add(one("http_chunked_size_empty", resp(seg{S: "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"}, seg{S: "\r\n"})))
	add(one("http_chunked_size_bad_hex", resp(seg{S: "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"}, seg{S: "0x5\r\n"})))
	add(one("http_chunked_size_spaces", resp(seg{S: "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"}, seg{S: fmt.Sprintf("%x \t\r\n%s\r\n0  \r\n\r\n", len(agentOKBody), agentOKBody)})))
	add(one("http_chunked_line_long", resp(seg{S: "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"}, seg{S: "1;"}, seg{Rep: "e", N: 4100}, seg{S: "\r\nx\r\n0\r\n\r\n"})))
	add(one("http_chunked_line_4093", resp(seg{S: "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"}, seg{S: "1;"}, seg{Rep: "e", N: 4091}, seg{S: "\r\n#\r\n0\r\n\r\n"})))
	add(one("http_chunked_excess", resp(append([]seg{{S: "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"}, {Rep: "1;aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n#\r\n", N: 400}}, seg{S: "0\r\n\r\n"})...)))
	add(one("http_chunked_tiny_chunks", resp(append([]seg{{S: "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"}, {Rep: "1\r\n#\r\n", N: 2000}}, seg{S: "1\r\n\n\r\n0\r\n\r\n"})...)))
	add(one("http_chunked_truncated", resp(seg{S: "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"}, seg{S: "40\r\n" + agentOKBody})))
	add(one("http_chunked_trailer_long", resp(seg{S: "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"}, seg{S: fmt.Sprintf("%x\r\n%s\r\n0\r\nX-T: ", len(agentOKBody), agentOKBody)}, seg{Rep: "t", N: 5000}, seg{S: "\r\n\r\n"})))
	add(one("http_te_unsupported", resp(seg{S: "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n"}, up)))
	add(one("http_te_two", resp(seg{S: "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n"}, seg{S: "0\r\n\r\n"})))
	add(one("http_te_http10_ignored", resp(seg{S: "HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"}, up)))
	add(one("http_te_and_cl", resp(seg{S: "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 3\r\n\r\n"}, seg{S: fmt.Sprintf("%x\r\n%s\r\n0\r\n\r\n", len(agentOKBody), agentOKBody)})))
	add(one("http_cl_short", resp(seg{S: fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(agentOKBody)+10, agentOKBody)})))
	add(one("http_cl_long_body", resp(seg{S: fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%sjunk", len(agentOKBody), agentOKBody)})))
	add(one("http_cl_cut_mid_line", resp(seg{S: "HTTP/1.1 200 OK\r\nContent-Length: 40\r\n\r\n" + agentOKBody})))
	add(one("http_cl_dup_same", resp(seg{S: fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\nContent-Length:  %d \r\n\r\n%s", len(agentOKBody), len(agentOKBody), agentOKBody)})))
	add(one("http_cl_dup_differ", resp(seg{S: fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\nContent-Length: 3\r\n\r\n%s", len(agentOKBody), agentOKBody)})))
	add(one("http_cl_bad", resp(seg{S: "HTTP/1.1 200 OK\r\nContent-Length: +5\r\n\r\n"}, up)))
	add(one("http_cl_empty", resp(seg{S: "HTTP/1.1 200 OK\r\nContent-Length: \r\n\r\n"}, up)))
	add(one("http_cl_zero", resp(seg{S: "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"}, up)))
	add(one("http_cl_huge", resp(seg{S: "HTTP/1.1 200 OK\r\nContent-Length: 9223372036854775808\r\n\r\n"}, up)))
	add(one("http_close_delimited", resp(seg{S: "HTTP/1.1 200 OK\r\n\r\n"}, up)))
	add(one("http_close_delimited_no_notify", gatherAgent{Mode: "eof", Resp: []seg{{S: "HTTP/1.1 200 OK\r\n\r\n"}, up}}))
	add(one("http_cl_no_notify", gatherAgent{Mode: "eof", Resp: cl(agentOKBody).Resp}))
	add(one("http_10", resp(seg{S: "HTTP/1.0 200 OK\r\n\r\n"}, up)))
	add(one("http_20_version", resp(seg{S: "HTTP/2.0 200 OK\r\n\r\n"}, up)))
	add(one("http_00_version", resp(seg{S: "HTTP/0.0 200 OK\r\n\r\n"}, up)))
	add(one("http_bad_version", resp(seg{S: "HTTP/1.10 200 OK\r\n\r\n"}, up)))
	add(one("http_lower_version", resp(seg{S: "http/1.1 200 OK\r\n\r\n"}, up)))
	add(one("http_no_reason", resp(seg{S: "HTTP/1.1 200\r\n\r\n"}, up)))
	add(one("http_status_spaces", resp(seg{S: "HTTP/1.1   200   OK\r\n\r\n"}, up)))
	add(one("http_status_plus", resp(seg{S: "HTTP/1.1 +20 OK\r\n\r\n"}, up)))
	add(one("http_status_020", resp(seg{S: "HTTP/1.1 020 OK\r\n\r\n"}, up)))
	add(one("http_status_201", resp(seg{S: "HTTP/1.1 201 Created\r\n\r\n"}, up)))
	add(one("http_status_404", resp(seg{S: "HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\n\r\nno"})))
	add(one("http_status_302", resp(seg{S: "HTTP/1.1 302 Found\r\nLocation: https://b.node.portcullis.internal:7443/v1/metrics\r\nContent-Length: 0\r\n\r\n"})))
	add(one("http_status_101", resp(seg{S: "HTTP/1.1 101 Switching Protocols\r\n\r\n"}, up)))
	add(one("http_status_bad", resp(seg{S: "HTTP/1.1 2x0 OK\r\n\r\n"}, up)))
	add(one("http_no_space", resp(seg{S: "HTTP/1.1\r\n\r\n"}, up)))
	add(one("http_1xx_then_200", resp(seg{S: "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </x>\r\n\r\nHTTP/1.1 200 OK\r\n\r\n"}, up)))
	add(one("http_1xx_bad_header", resp(seg{S: "HTTP/1.1 103 Early\r\nTransfer-Encoding: x\r\nTransfer-Encoding: y\r\n\r\nHTTP/1.1 200 OK\r\n\r\n"}, up)))
	add(one("http_1xx_chunked_no_body", resp(seg{S: "HTTP/1.1 103 Early\r\nTransfer-Encoding: chunked\r\n\r\nHTTP/1.1 200 OK\r\n\r\n"}, up)))
	add(one("http_204", resp(seg{S: "HTTP/1.1 204 No Content\r\n\r\n"})))
	add(one("http_header_continuation", resp(seg{S: "HTTP/1.1 200 OK\r\nX-A: 1\r\n  2\r\n\r\n"}, up)))
	add(one("http_header_leading_space", resp(seg{S: "HTTP/1.1 200 OK\r\n X-A: 1\r\n\r\n"}, up)))
	add(one("http_header_no_colon", resp(seg{S: "HTTP/1.1 200 OK\r\nX-A\r\n\r\n"}, up)))
	add(one("http_header_bad_key", resp(seg{S: "HTTP/1.1 200 OK\r\nX A: 1\r\n\r\n"}, up)))
	add(one("http_header_ctl_value", resp(seg{S: "HTTP/1.1 200 OK\r\nX-A: a\x01b\r\n\r\n"}, up)))
	add(one("http_header_bare_lf", resp(seg{S: "HTTP/1.1 200 OK\nX-A: 1\n\n"}, up)))
	add(one("http_header_eof", resp(seg{S: "HTTP/1.1 200 OK\r\nX-A: 1\r\n"})))
	add(one("http_empty_response", resp()))
	add(one("http_headers_1mib", resp(seg{S: "HTTP/1.1 200 OK\r\n"}, seg{Seq: "X-H%07d: " + strings.Repeat("v", 1000) + "\r\n", N: 1000}, seg{S: "\r\n"}, up)))
	add(one("http_headers_2mib", resp(seg{S: "HTTP/1.1 200 OK\r\n"}, seg{Seq: "X-H%07d: " + strings.Repeat("v", 1000) + "\r\n", N: 2000}, seg{S: "\r\n"}, up)))
	add(one("http_headers_11mib", resp(seg{S: "HTTP/1.1 200 OK\r\nX-Big: "}, seg{Rep: "v", N: 11 << 20}, seg{S: "\r\n\r\n"}, up)))
	add(one("http_line_1mib", resp(seg{S: "HTTP/1.1 200 "}, seg{Rep: "O", N: 1 << 20}, seg{S: "\r\n\r\n"}, up)))
	add(one("http_pragma", resp(seg{S: "HTTP/1.1 200 OK\r\nPragma: no-cache\r\n\r\n"}, up)))
	// Gzip framing (transparent: Go added Accept-Encoding itself).
	gzBody := expand([]seg{{Gzip: []seg{up}}})
	gzb64 := func(b []byte) seg { return seg{B64: base64.StdEncoding.EncodeToString(b)} }
	gzHdr := seg{S: "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n"}
	add(one("gzip_ok", resp(gzHdr, gzb64(gzBody))))
	add(one("gzip_upper_case", resp(seg{S: "HTTP/1.1 200 OK\r\nContent-Encoding: GZip\r\n\r\n"}, gzb64(gzBody))))
	add(one("gzip_second_value_ignored", resp(seg{S: "HTTP/1.1 200 OK\r\nContent-Encoding: identity\r\nContent-Encoding: gzip\r\n\r\n"}, up)))
	add(one("gzip_list_not_decoded", resp(seg{S: "HTTP/1.1 200 OK\r\nContent-Encoding: gzip, identity\r\n\r\n"}, gzb64(gzBody))))
	add(one("gzip_x_gzip", resp(seg{S: "HTTP/1.1 200 OK\r\nContent-Encoding: x-gzip\r\n\r\n"}, gzb64(gzBody))))
	add(one("gzip_cl", resp(seg{S: fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n", len(gzBody))}, gzb64(gzBody))))
	add(one("gzip_cl_zero", resp(seg{S: "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 0\r\n\r\n"})))
	add(one("gzip_empty_close_delimited", resp(gzHdr)))
	add(one("gzip_chunked", resp(seg{S: fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n", len(gzBody))}, gzb64(gzBody), seg{S: "\r\n0\r\n\r\n"})))
	add(one("gzip_two_members", resp(gzHdr, gzb64(gzBody), gzb64(expand([]seg{{Gzip: []seg{{S: "portcullis_agent_two 2\n"}}}})))))
	add(one("gzip_trailing_garbage", resp(gzHdr, gzb64(gzBody), seg{S: "x"})))
	add(one("gzip_trailing_zeros", resp(gzHdr, gzb64(gzBody), seg{B64: base64.StdEncoding.EncodeToString(make([]byte, 10))})))
	add(one("gzip_truncated", resp(gzHdr, gzb64(gzBody[:len(gzBody)-3]))))
	add(one("gzip_header_only", resp(gzHdr, gzb64(gzBody[:10]))))
	add(one("gzip_partial_header", resp(gzHdr, gzb64(gzBody[:5]))))
	bad := append([]byte(nil), gzBody...)
	bad[len(bad)-5] ^= 1 // the CRC
	add(one("gzip_bad_crc", resp(gzHdr, gzb64(bad))))
	bad = append([]byte(nil), gzBody...)
	bad[len(bad)-1] ^= 1 // ISIZE
	add(one("gzip_bad_size", resp(gzHdr, gzb64(bad))))
	bad = append([]byte(nil), gzBody...)
	bad[2] = 7
	add(one("gzip_bad_method", resp(gzHdr, gzb64(bad))))
	// Header flags: FEXTRA, FNAME, FCOMMENT, FHCRC, reserved bits.
	deflated := gzBody[10:]
	hdr := func(flg byte, extra ...byte) []byte {
		return append([]byte{0x1f, 0x8b, 8, flg, 0, 0, 0, 0, 0, 255}, extra...)
	}
	withHdr := func(h []byte) seg { return gzb64(append(append([]byte(nil), h...), deflated...)) }
	add(one("gzip_fextra", resp(gzHdr, withHdr(hdr(4, 3, 0, 'a', 'b', 'c')))))
	add(one("gzip_fname", resp(gzHdr, withHdr(hdr(8, 'n', '\xe9', 0)))))
	add(one("gzip_fname_unterminated_long", resp(gzHdr, withHdr(append(hdr(8), bytes.Repeat([]byte{'n'}, 600)...)))))
	add(one("gzip_fcomment", resp(gzHdr, withHdr(hdr(16, 'c', 0)))))
	add(one("gzip_reserved_flags", resp(gzHdr, withHdr(hdr(0xe0)))))
	h := hdr(2)
	sum := crc32IEEE(h)
	add(one("gzip_fhcrc_ok", resp(gzHdr, withHdr(append(h, byte(sum), byte(sum>>8))))))
	add(one("gzip_fhcrc_bad", resp(gzHdr, withHdr(append(h, byte(sum)^1, byte(sum>>8))))))
	add(one("gzip_bad_deflate", resp(gzHdr, gzb64(append(hdr(0), 0xff, 0xff, 0xff, 0xff)))))
	// Connections.
	add(one("conn_refused", gatherAgent{Mode: "refuse"}))
	add(one("conn_closed_before_tls", gatherAgent{Mode: "close"}))
	hc := one("conn_hang", gatherAgent{Mode: "hang"})
	hc.TimeoutMs = 1500
	add(hc)
	// Parse failures and non-agent bodies.
	add(one("body_parse_error", cl("portcullis_agent_up{ 1\n")))
	add(one("body_no_newline", cl("portcullis_agent_up 1")))
	add(one("body_empty", cl("")))
	add(one("body_utf8_names", cl("# HELP \"portcullis_agent_ü.temp\" Temperature.\n# TYPE \"portcullis_agent_ü.temp\" gauge\n{\"portcullis_agent_ü.temp\",\"zone.x\"=\"ä\"} 21.5 1700000000000\n")))
	// Several agents, merge order.
	add(gatherCase{Name: "agents_merge", Doc: linkDoc("c:ready", "a:ready", "b:ready"), Agents: map[string]gatherAgent{
		"a": cl("# HELP portcullis_agent_up Up.\n# TYPE portcullis_agent_up gauge\nportcullis_agent_up{k=\"2\"} 1\nportcullis_agent_up{k=\"1\"} 1\n"),
		"b": resp(gzHdr, gzb64(expand([]seg{{Gzip: []seg{{S: "# HELP portcullis_agent_up Up.\n# TYPE portcullis_agent_up gauge\nportcullis_agent_up 0\n# TYPE portcullis_agent_disk_free_ratio gauge\nportcullis_agent_disk_free_ratio{mount=\"/\"} 0.5\n"}}}}))),
		"c": {Mode: "refuse"},
	}})
	for i := range cs {
		if cs[i].TimeoutMs == 0 {
			cs[i].TimeoutMs = 10000
		}
		if cs[i].Agents == nil {
			cs[i].Agents = map[string]gatherAgent{}
		}
	}
	return cs
}

// crc32IEEE without importing hash/crc32 twice.
func crc32IEEE(b []byte) uint32 {
	var c uint32 = 0xffffffff
	for _, x := range b {
		c ^= uint32(x)
		for range 8 {
			if c&1 != 0 {
				c = c>>1 ^ 0xedb88320
			} else {
				c >>= 1
			}
		}
	}
	return ^c
}

// fixCL fills the "@@" Content-Length placeholder with the gzip length.
func fixCL(b []byte) []byte {
	i := bytes.Index(b, []byte("@@"))
	if i < 0 {
		return b
	}
	j := bytes.Index(b, []byte("\r\n\r\n"))
	n := len(b) - (j + 4)
	return append(append(append([]byte(nil), b[:i]...), strconv.Itoa(n)...), b[i+2:]...)
}

func generateAgentGather(t *testing.T, ctx *oracle.Context, p *oraclePKI) {
	cases := gatherCases()
	for i := range cases {
		cases[i].Out = runGatherCase(t, p, &cases[i])
	}
	agents := map[string]map[string]string{}
	for id, c := range p.byID {
		agents[id] = map[string]string{"cert": c.pem(), "key": p.byIDKey[id]}
	}
	ctx.WriteVectors(t, "agent_gather", map[string]any{
		"ca":          p.root.pem(),
		"client_cert": p.clientCert.pem(),
		"client_key":  p.clientKeyPEM,
		"agents":      agents,
		"cases":       cases,
		"framing":     framingCases(t, ctx),
		"gzip":        gzipCases(ctx),
		"deflate":     deflateCases(ctx),
	})
}

// framingCase: one agent response (raw bytes after the request) through
// Go's Transport exactly as scrape reads it (status 200, the 4 MiB cap),
// over a pipe without TLS: "ok <sha256 of the body>" or "fail".
type framingCase struct {
	In  string `json:"in_b64"`
	Out string `json:"out"`
}

func framingOutcome(t *testing.T, resp []byte) string {
	t.Helper()
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		c, s := net.Pipe()
		go func() {
			defer s.Close()
			s.SetDeadline(time.Now().Add(5 * time.Second))
			br := bufio.NewReader(s)
			for {
				line, err := br.ReadSlice('\n')
				if err != nil || bytes.Equal(line, []byte("\r\n")) {
					break
				}
			}
			s.Write(resp)
		}()
		return c, nil
	}
	tr := &http.Transport{DialContext: dial, DisableKeepAlives: true, Proxy: nil}
	cl := &http.Client{Transport: tr, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequest(http.MethodGet, "http://a.node.portcullis.internal:7443/v1/metrics", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Accept", string(expfmt.NewFormat(expfmt.TypeTextPlain)))
	res, err := cl.Do(req)
	if err != nil {
		return "fail"
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return "fail"
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, maxAgentBody+1))
	if err != nil || len(b) > maxAgentBody {
		return "fail"
	}
	sum := sha256.Sum256(b)
	return "ok " + hex.EncodeToString(sum[:])
}

func framingBases() [][]byte {
	body := agentOKBody
	gz := expand([]seg{{Gzip: []seg{{S: body}}}})
	return [][]byte{
		[]byte(fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n%s", len(body), body)),
		[]byte(fmt.Sprintf("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n%x;e=1\r\n%s\r\n3\r\nabc\r\n0\r\nX-T: 1\r\n\r\n", len(body), body)),
		[]byte("HTTP/1.0 200 OK\r\nX-A: 1\r\n continued\r\n\r\n" + body),
		[]byte("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nabcd"),
		append([]byte(fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n", len(gz))), gz...),
		append([]byte(fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n", len(gz))), append(append([]byte(nil), gz...), "\r\n0\r\n\r\n"...)...),
	}
}

func mutateBytes(r interface{ IntN(int) int }, base []byte, alphabet []byte) []byte {
	b := append([]byte(nil), base...)
	for range 1 + r.IntN(3) {
		if len(b) == 0 {
			b = append(b, alphabet[r.IntN(len(alphabet))])
			continue
		}
		i := r.IntN(len(b))
		switch r.IntN(6) {
		case 0:
			b = append(b[:i], b[i+1:]...)
		case 1:
			b = append(b[:i], append([]byte{alphabet[r.IntN(len(alphabet))]}, b[i:]...)...)
		case 2:
			b[i] = alphabet[r.IntN(len(alphabet))]
		case 3:
			b[i] ^= byte(1 << r.IntN(8))
		case 4:
			b = b[:i]
		case 5:
			j := i + r.IntN(min(8, len(b)-i))
			b = append(b[:j], append(append([]byte(nil), b[i:j]...), b[j:]...)...)
		}
	}
	return b
}

const framingMutations = 600

func framingCases(t *testing.T, ctx *oracle.Context) []framingCase {
	r := ctx.Rand("agent_framing")
	alphabet := []byte("\r\n :;=0123456789abcdefABCDEF.HTPXx-\t\x00\xff")
	bases := framingBases()
	var out []framingCase
	seen := map[string]bool{}
	add := func(b []byte) {
		if seen[string(b)] {
			return
		}
		seen[string(b)] = true
		out = append(out, framingCase{In: base64.StdEncoding.EncodeToString(b), Out: framingOutcome(t, b)})
	}
	for _, b := range bases {
		add(b)
	}
	for i := 0; len(out) < len(bases)+framingMutations && i < 20*framingMutations; i++ {
		add(mutateBytes(r, bases[r.IntN(len(bases))], alphabet))
	}
	return out
}

// gzipCase: a body through Go's gzip reader as the Transport reads it
// (multistream, the 4 MiB cap): "ok <base64 of the output>" or "fail".
type gzipCase struct {
	In  string `json:"in_b64"`
	Out string `json:"out"`
}

func gzipOutcome(in []byte) string {
	zr, err := gzip.NewReader(bytes.NewReader(in))
	if errors.Is(err, io.EOF) {
		return "ok "
	}
	if err != nil {
		return "fail"
	}
	b, err := io.ReadAll(io.LimitReader(zr, maxAgentBody+1))
	if err != nil || len(b) > maxAgentBody {
		return "fail"
	}
	return "ok " + base64.StdEncoding.EncodeToString(b)
}

const gzipMutations = 800

func gzipCases(ctx *oracle.Context) []gzipCase {
	r := ctx.Rand("agent_gzip")
	text := []byte(strings.Repeat("portcullis_agent_up{k=\"abcabc\"} 1\n", 6) + "# tail\n")
	var bases [][]byte
	for _, lvl := range []int{gzip.NoCompression, gzip.BestSpeed, gzip.DefaultCompression, gzip.HuffmanOnly} {
		var z bytes.Buffer
		w, _ := gzip.NewWriterLevel(&z, lvl)
		w.Write(text)
		w.Close()
		bases = append(bases, z.Bytes())
	}
	var two bytes.Buffer
	two.Write(bases[1])
	two.Write(bases[2])
	bases = append(bases, two.Bytes(), []byte{})
	var out []gzipCase
	seen := map[string]bool{}
	add := func(b []byte) {
		if seen[string(b)] {
			return
		}
		seen[string(b)] = true
		out = append(out, gzipCase{In: base64.StdEncoding.EncodeToString(b), Out: gzipOutcome(b)})
	}
	for _, b := range bases {
		add(b)
	}
	alphabet := []byte{0, 1, 2, 3, 4, 5, 0x1f, 0x8b, 8, 0xff, 0x7f, 0x80, 0xfe}
	for i := 0; len(out) < len(bases)+gzipMutations && i < 20*gzipMutations; i++ {
		add(mutateBytes(r, bases[r.IntN(len(bases))], alphabet))
	}
	return out
}

// deflateCase: raw DEFLATE data through Go's compress/flate reader (what
// the gzip reader runs between header and trailer; no CRC hides a
// decoder difference here): "ok <base64 of the output>" or "fail".
type deflateCase struct {
	In  string `json:"in_b64"`
	Out string `json:"out"`
}

const deflateMutations = 1500

func deflateCases(ctx *oracle.Context) []deflateCase {
	r := ctx.Rand("agent_deflate")
	text := []byte(strings.Repeat("portcullis_agent_up{k=\"abcabc\"} 1\n", 6) + "# tail \x00\xff\n")
	var bases [][]byte
	for _, lvl := range []int{flate.NoCompression, flate.BestSpeed, flate.DefaultCompression, flate.HuffmanOnly} {
		var z bytes.Buffer
		w, _ := flate.NewWriter(&z, lvl)
		w.Write(text)
		w.Close()
		bases = append(bases, z.Bytes())
	}
	// Hand-made blocks: an empty fixed block, an empty stored block, a
	// dynamic block with a single distance code.
	bases = append(bases, []byte{0x03, 0x00}, []byte{0x01, 0x00, 0x00, 0xff, 0xff})
	var out []deflateCase
	seen := map[string]bool{}
	add := func(b []byte) {
		if seen[string(b)] {
			return
		}
		seen[string(b)] = true
		o := "fail"
		got, err := io.ReadAll(io.LimitReader(flate.NewReader(bytes.NewReader(b)), maxAgentBody+1))
		if err == nil && len(got) <= maxAgentBody {
			o = "ok " + base64.StdEncoding.EncodeToString(got)
		}
		out = append(out, deflateCase{In: base64.StdEncoding.EncodeToString(b), Out: o})
	}
	for _, b := range bases {
		add(b)
	}
	alphabet := []byte{0, 1, 2, 3, 4, 5, 0x0f, 0x10, 0x7f, 0x80, 0xfe, 0xff}
	for i := 0; len(out) < len(bases)+deflateMutations && i < 20*deflateMutations; i++ {
		add(mutateBytes(r, bases[r.IntN(len(bases))], alphabet))
	}
	return out
}

func runGatherCase(t *testing.T, p *oraclePKI, c *gatherCase) []gatherOut {
	t.Helper()
	d, err := linkdoc.Parse([]byte(c.Doc))
	if err != nil {
		t.Fatalf("%s: doc: %v", c.Name, err)
	}
	live, cur := d, d
	if c.LiveDiffers {
		live, err = linkdoc.Parse([]byte(c.Doc))
		if err != nil {
			t.Fatal(err)
		}
	}
	if c.LiveNil {
		live = nil
	}
	if c.CurNil {
		cur = nil
	}
	l := New(nil, func() *linkdoc.Doc { return live })
	l.cur = cur
	// wg's own registry beside the agents: a gauge (a counter's
	// created_timestamp is the wall clock, which no committed file holds).
	reg := prometheus.NewRegistry()
	roleUp := prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "wg_role_up", Help: "1 while the role is up."}, []string{"role"})
	reg.MustRegister(roleUp)
	roleUp.WithLabelValues("link").Set(1)
	addrs := map[netip.Addr]string{}
	for _, peer := range d.Peers {
		a, ok := c.Agents[peer.ID]
		if !ok || a.Mode == "refuse" {
			continue
		}
		cert, key := p.byID[peer.ID], p.byIDKey[peer.ID]
		if a.Mode == "wrong_cert" {
			cert, key = p.ok, p.okKeyPEM
		}
		kb, _ := pem.Decode([]byte(key))
		k, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		pool := x509.NewCertPool()
		pool.AddCert(p.root.cert)
		cfg := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{cert.der}, PrivateKey: k}}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
		mode := a.Mode
		if mode == "" || mode == "wrong_cert" {
			mode = "resp"
		}
		s := serveAgent(t, cfg, mode, fixCL(expand(a.Resp)))
		addrs[peer.Addr()] = s.ln.Addr().String()
	}
	certFile := p.certFile
	if c.NoCertFile {
		certFile = filepath.Join(p.dir, "missing")
	}
	g := &AgentGatherer{Link: l, CertFile: certFile, KeyFile: p.keyFile, CAFile: p.caFile, Timeout: time.Duration(c.TimeoutMs) * time.Millisecond,
		dial: func(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
			a, ok := addrs[to.Addr()]
			if !ok || to.Port() != ControlPort {
				return nil, errors.New("refused")
			}
			var d net.Dialer
			return d.DialContext(ctx, "tcp", a)
		}}
	h := promhttp.HandlerFor(prometheus.Gatherers{reg, g}, promhttp.HandlerOpts{ErrorHandling: promhttp.ContinueOnError})
	var outs []gatherOut
	for _, accept := range gatherReqs {
		req := httptest.NewRequest("GET", "/metrics", nil)
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		o := gatherOut{Accept: accept, Status: rec.Code, ContentType: rec.Header().Get("Content-Type")}
		body := rec.Body.Bytes()
		if strings.Contains(o.ContentType, "encoding=compact-text") {
			// prototext's random spaces (detrand): runs collapsed.
			body = collapseSpaces(body)
		}
		if len(body) > bigBody {
			sum := sha256.Sum256(body)
			o.BodySHA256 = hex.EncodeToString(sum[:])
			o.BodyLen = len(body)
		} else if strings.Contains(o.ContentType, "encoding=delimited") || !utf8.Valid(body) {
			o.BodyB64 = base64.StdEncoding.EncodeToString(body)
		} else {
			o.Body = string(body)
		}
		outs = append(outs, o)
	}
	return outs
}
