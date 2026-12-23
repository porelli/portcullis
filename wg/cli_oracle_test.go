package main

// cli_oracle_test.go: the Task 7 vectors of the Rust port (config, the
// subcommands, status.json), replayed by wg/tests/config.rs, cli.rs and
// status.rs.
//
// config: loadConfig over 3000 environments: the Go tests' maps, then
// seeded mutations of five bases (docker, pod, link, people, empty), one
// to four keys each set from a pool of values around every rule (signs,
// leading zeros, spaces, Unicode spaces and case, IPv4-mapped and zoned
// addresses, prefix edges, durations, caps at their bounds). Each case:
// the environment and Go's error text or every config field in Go's
// String() forms.
//
// metrics_addr: metricsAddr over host:ports × lookup answers (and an
// error) × local address sets × never sets → the AddrPort or the error.
//
// cli: cli() in-process over argv shapes, stdin for qr (0, 1, the byte /
// alphanumeric / numeric capacities at level L ± 1, 4096, 4097), key-file
// states for genkey / genkey-tls / link-csr, status files for
// healthcheck / status, vpn.json for providers (clockNow and the vpndoc
// clock pinned) → exit, stdout (keypair and link-csr by shape: random
// keys and signatures), stderr, a Go panic, and the files afterwards
// (mode, size, inode kept, what they hold). linkcsr_keys: link-csr over
// PKCS#8 key files (P-256 forms Go accepts and refuses, DER mutations,
// other key types) → exit, stderr and the CSR's TBS bytes.
// pkcs8: MarshalPKCS8PrivateKey's PEM for fixed P-256 scalars.
//
// status_json: status.Write over seeded documents and clocks → the bytes
// or the error; status_read: status.Read over written files and their
// mutations → the fields healthcheck reads or the error.

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"math/rand/v2"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/portcullis/wg/internal/oracle"
	"github.com/portcullis/wg/internal/status"
	"github.com/portcullis/wg/internal/vpndoc"
)

// ------------------------------------------------------------ config

var configKeys = []string{
	"WG_VPN_FILE", "WG_STATUS_FILE", "WG_PEOPLE_KEY", "WG_DOMAIN", "WG_PEOPLE", "WG_PORT", "WG_SUBNET",
	"WG_ADDR_MODE", "WG_VPN_ADDR", "WG_EDGE_ADDR", "WG_TRAEFIK", "WG_DNS_UPSTREAM", "WG_CORE_SUBNETS",
	"WG_MODE", "WG_METRICS", "WG_STATUS_LISTEN", "WG_EDGE_MAX_PER_PROVIDER", "WG_EDGE_MAX_PER_USER",
	"WG_EDGE_MAX_PER_CLIENT", "WG_EDGE_PRESSURE_PERCENT", "WG_EDGE_PRESSURE_IDLE", "WG_LINK", "WG_LINK_KEY",
	"WG_LINK_FILE", "WG_LINK_TLS_KEY", "WG_LINK_TLS_CERT", "WG_LINK_CA", "WG_LINK_PORT",
	"WG_LINK_CONTROL_ADDR", "WG_LINK_DATA_ADDR",
}

var (
	poolOnOff  = []string{"", "on", "off", "On", "ON", "yes", " on", "on ", "1", "true"}
	poolPort   = []string{"", "0", "1", "65535", "65536", "51820", "51821", "-1", "+5", "0x10", "1_000", " 1", "00051820", "9223372036854775808", "x", "١٢", "51822"}
	poolPath   = []string{"", "/x/y", " ", "relative", "/tmp/a b"}
	poolAddr   = []string{"", "172.31.254.3", "172.31.254.67", "10.42.0.17", "10.42.0.18", "::ffff:172.31.254.3", "fd00::1", "fe80::1%eth0", "172.31.254.3 ", "0172.31.254.3", "0.0.0.0", "127.0.0.1", "1.2.3", "172.31.254.03", "172.31.254.83", "172.31.254.130"}
	poolSubnet = []string{"", "10.213.0.0/22", "10.213.0.1/22", "10.0.0.0/8", "10.0.0.0/7", "10.0.0.0/30", "10.0.0.0/31", "fd00::/64", "::ffff:10.0.0.0/104", "10.213.0.0/022", "10.213.0.0", "10.213.0.0/ 22", "010.213.0.0/22", "10.213.0.0/0", "192.168.0.0/16"}
	poolMode   = []string{"", "docker", "pod", "Pod", "host", " docker", "DOCKER"}
	poolTraef  = []string{"", "172.31.254.66:8443", "10.43.0.21:8444", "traefik:8443", "172.31.254.66", "172.31.254.66:0", "[::ffff:1.2.3.4]:80", "[fd00::1]:80", "1.2.3.4:65536", "1.2.3.4:080", "1.2.3.4:+80", "1.2.3.4:65535"}
	poolUp     = []string{"", "1.1.1.1,9.9.9.9", "dns.google", ",", " , ", "1.1.1.1:5353", "[::1]:53", "::1", "fe80::1%eth0", "1.1.1.1,,9.9.9.9", "1.1.1.1, x", "1.1.1.1:0", "[1.1.1.1]:53", " 9.9.9.9 ", "1.1.1.1\u00a0", "::ffff:1.1.1.1"}
	poolCore   = []string{"", "172.31.250.0/24", "172.31.250.1/24 10.0.0.0/8", "nonsense", "fd00::/8", "172.31.250.0/24\t10.1.0.0/16", "  ", "1.2.3.4/33", "\u00a0", "10.0.0.0/8\u00a010.1.0.0/16", "172.31.250.0/24 nonsense", "\u200b"}
	poolVMode  = []string{"", "apps", "admin", "server", "Apps", "everything", " apps"}
	poolDomain = []string{"", "example.org", " Example.ORG ", "\u00a0x\u00a0", "ÀÉ.example", "İ", "\t", "ẞ", "\u3000"}
	poolMetr   = []string{"", "off", "OFF", "wg-metrics:9100", "9100", ":9100", "h:0", "h:65536", "h:+1", "[::1]:9100", "[fe80::1%eth0]:1", "h:x", "a:b:c", "[h]:1", "h:", "10.42.0.17:9100", "h:00010", "h:65535", "h:-0"}
	poolStatL  = []string{"", "10.42.0.17:8080", "10.42.0.17:0", "10.42.0.18:8080", "x", "[::ffff:10.42.0.17]:80", "172.31.254.3:9", "10.42.0.17"}
	poolCap    = []string{"", "0", "1", "16", "32", "64", "128", "200", "1024", "2048", "-1", "x", "+3", "9223372036854775807", "9223372036854775808", " 5"}
	poolPct    = []string{"", "0", "1", "90", "100", "101", "x", "+50", "-1", "050"}
	poolIdle   = []string{"", "2m", "1s", "999ms", "500ms", "1.5s", "soon", "-1s", "1h", "0", "1000000000ns", "9223372036854775807ns", ".5m", "1e3s", "1s1ns", "2562047h47m16.854775807s", "2562047h47m16.854775808s", "1µs", "+1s"}
	poolLinkA  = []string{"", "172.31.254.83:3128", "172.31.254.130:3129", "wg:3128", "127.0.0.1:3128", "0.0.0.0:3128", "[fd00::1]:3129", "172.31.254.83:0", "172.31.254.3:3128", "172.31.254.67:3129", "172.31.254.83:3129", "[::ffff:172.31.254.83]:3128", "10.42.0.17:3128"}
)

func configPool(k string) []string {
	switch k {
	case "WG_PEOPLE", "WG_LINK":
		return poolOnOff
	case "WG_PORT", "WG_LINK_PORT":
		return poolPort
	case "WG_VPN_FILE", "WG_STATUS_FILE", "WG_PEOPLE_KEY", "WG_LINK_KEY", "WG_LINK_FILE", "WG_LINK_TLS_KEY", "WG_LINK_TLS_CERT", "WG_LINK_CA":
		return poolPath
	case "WG_VPN_ADDR", "WG_EDGE_ADDR":
		return poolAddr
	case "WG_SUBNET":
		return poolSubnet
	case "WG_ADDR_MODE":
		return poolMode
	case "WG_TRAEFIK":
		return poolTraef
	case "WG_DNS_UPSTREAM":
		return poolUp
	case "WG_CORE_SUBNETS":
		return poolCore
	case "WG_MODE":
		return poolVMode
	case "WG_DOMAIN":
		return poolDomain
	case "WG_METRICS":
		return poolMetr
	case "WG_STATUS_LISTEN":
		return poolStatL
	case "WG_EDGE_MAX_PER_PROVIDER", "WG_EDGE_MAX_PER_USER", "WG_EDGE_MAX_PER_CLIENT":
		return poolCap
	case "WG_EDGE_PRESSURE_PERCENT":
		return poolPct
	case "WG_EDGE_PRESSURE_IDLE":
		return poolIdle
	case "WG_LINK_CONTROL_ADDR", "WG_LINK_DATA_ADDR":
		return poolLinkA
	}
	return []string{""}
}

func configBases() []map[string]string {
	docker := map[string]string{"WG_VPN_ADDR": "172.31.254.3", "WG_EDGE_ADDR": "172.31.254.67", "WG_TRAEFIK": "172.31.254.66:8443", "WG_DOMAIN": "example.org"}
	pod := map[string]string{"WG_ADDR_MODE": "pod", "WG_VPN_ADDR": "10.42.0.17", "WG_EDGE_ADDR": "10.42.0.17", "WG_TRAEFIK": "10.43.0.21:8444", "WG_DOMAIN": "example.org", "WG_METRICS": "10.42.0.17:9100"}
	link := map[string]string{"WG_VPN_ADDR": "172.31.254.3", "WG_EDGE_ADDR": "172.31.254.67", "WG_TRAEFIK": "172.31.254.66:8443",
		"WG_LINK": "on", "WG_LINK_CONTROL_ADDR": "172.31.254.83:3128", "WG_LINK_DATA_ADDR": "172.31.254.130:3129"}
	people := map[string]string{"WG_VPN_ADDR": "172.31.254.3", "WG_EDGE_ADDR": "172.31.254.67", "WG_TRAEFIK": "172.31.254.66:8443", "WG_DOMAIN": "example.org", "WG_PEOPLE": "on"}
	return []map[string]string{docker, pod, link, people, {}}
}

func copyEnv(m map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range m {
		out[k] = v
	}
	return out
}

func configJSON(c *config) map[string]any {
	cores := []string{}
	for _, p := range c.CoreSubnets {
		cores = append(cores, p.String())
	}
	return map[string]any{
		"vpn_file": c.VPNFile, "status_file": c.StatusFile, "people_key": c.PeopleKey, "people": c.People,
		"port": c.Port, "subnet": c.Subnet.String(), "addr_mode": c.AddrMode, "vpn_addr": c.VPNAddr.String(),
		"edge_addr": c.EdgeAddr.String(), "traefik": c.Traefik.String(), "upstreams": c.Upstreams,
		"domain": c.Domain, "mode": c.Mode, "metrics": c.Metrics, "core_subnets": cores,
		"max_per_provider": c.MaxPerProvider, "max_per_user": c.MaxPerUser, "max_per_client": c.MaxPerClient,
		"pressure_percent": c.PressurePercent, "pressure_idle_ns": int64(c.PressureIdle),
		"link": c.Link, "link_key": c.LinkKey, "link_file": c.LinkFile, "link_port": c.LinkPort,
		"link_control": c.LinkControl.String(), "link_data": c.LinkData.String(),
		"link_tls_key": c.LinkTLSKey, "link_tls_cert": c.LinkTLSCert, "link_ca_file": c.LinkCAFile,
		"status_listen": c.StatusListen.String(),
	}
}

func generateConfig(t *testing.T, ctx *oracle.Context) {
	r := ctx.Rand("config")
	bases := configBases()
	var envs []map[string]string
	// The Go tests' environments (TestLoadConfig, …PodMode, …Link).
	for _, over := range []map[string]string{
		nil,
		{"WG_EDGE_MAX_PER_PROVIDER": "2048", "WG_EDGE_MAX_PER_USER": "64", "WG_EDGE_MAX_PER_CLIENT": "16", "WG_EDGE_PRESSURE_PERCENT": "80", "WG_EDGE_PRESSURE_IDLE": "5m"},
		{"WG_PEOPLE": "yes"}, {"WG_PORT": "0"}, {"WG_PORT": "x"}, {"WG_SUBNET": "fd00::/64"}, {"WG_SUBNET": "10.213.0.1/22"},
		{"WG_SUBNET": "10.213.0.0/31"}, {"WG_VPN_ADDR": ""}, {"WG_EDGE_ADDR": ""}, {"WG_EDGE_ADDR": "172.31.254.3"},
		{"WG_TRAEFIK": "traefik:8443"}, {"WG_MODE": "everything"}, {"WG_DNS_UPSTREAM": "dns.google"},
		{"WG_PEOPLE": "on", "WG_DOMAIN": ""}, {"WG_METRICS": "9100"}, {"WG_CORE_SUBNETS": "172.31.250.0/24 nonsense"},
		{"WG_EDGE_MAX_PER_PROVIDER": "0"}, {"WG_EDGE_MAX_PER_USER": "lots"}, {"WG_EDGE_MAX_PER_CLIENT": "200"},
		{"WG_EDGE_MAX_PER_USER": "2000"}, {"WG_EDGE_PRESSURE_PERCENT": "0"}, {"WG_EDGE_PRESSURE_PERCENT": "101"},
		{"WG_EDGE_PRESSURE_IDLE": "soon"}, {"WG_EDGE_PRESSURE_IDLE": "500ms"},
		{"WG_PEOPLE": "on", "WG_MODE": "server", "WG_METRICS": "off"}, {"WG_ADDR_MODE": "docker"},
	} {
		e := copyEnv(bases[0])
		for k, v := range over {
			e[k] = v
		}
		envs = append(envs, e)
	}
	for _, over := range []map[string]string{
		nil, {"WG_EDGE_ADDR": "10.42.0.18"}, {"WG_VPN_ADDR": "", "WG_EDGE_ADDR": ""}, {"WG_VPN_ADDR": "fd00::1", "WG_EDGE_ADDR": "fd00::1"},
		{"WG_ADDR_MODE": "host"}, {"WG_ADDR_MODE": "Pod"}, {"WG_ADDR_MODE": "docker"},
	} {
		e := copyEnv(bases[1])
		for k, v := range over {
			e[k] = v
		}
		envs = append(envs, e)
	}
	for _, over := range []map[string]string{
		nil, {"WG_LINK": ""}, {"WG_LINK": "yes"}, {"WG_LINK_PORT": "0"}, {"WG_PEOPLE": "on", "WG_DOMAIN": "example.org", "WG_LINK_PORT": "51820"},
		{"WG_LINK_CONTROL_ADDR": ""}, {"WG_LINK_DATA_ADDR": ""}, {"WG_LINK_CONTROL_ADDR": "wg:3128"}, {"WG_LINK_CONTROL_ADDR": "127.0.0.1:3128"},
		{"WG_LINK_CONTROL_ADDR": "0.0.0.0:3128"}, {"WG_LINK_DATA_ADDR": "[fd00::1]:3129"}, {"WG_LINK_DATA_ADDR": "172.31.254.83:3129"},
		{"WG_LINK_CONTROL_ADDR": "172.31.254.3:3128"}, {"WG_LINK_DATA_ADDR": "172.31.254.67:3129"},
		{"WG_ADDR_MODE": "pod", "WG_EDGE_ADDR": "172.31.254.3", "WG_METRICS": "off"},
	} {
		e := copyEnv(bases[2])
		for k, v := range over {
			e[k] = v
		}
		envs = append(envs, e)
	}
	for len(envs) < 3000 {
		e := copyEnv(bases[r.IntN(len(bases))])
		for n := 1 + r.IntN(4); n > 0; n-- {
			k := configKeys[r.IntN(len(configKeys))]
			pool := configPool(k)
			if r.IntN(10) == 0 {
				// a value from another key's pool
				pool = configPool(configKeys[r.IntN(len(configKeys))])
			}
			e[k] = pool[r.IntN(len(pool))]
		}
		envs = append(envs, e)
	}
	var cases []map[string]any
	for _, e := range envs {
		env := map[string]string{}
		for k, v := range e {
			if v != "" {
				env[k] = v
			}
		}
		c, err := loadConfig(func(k string) string { return e[k] })
		out := map[string]any{"env": env}
		if err != nil {
			out["err"] = err.Error()
		} else {
			out["config"] = configJSON(c)
		}
		cases = append(cases, out)
	}
	ctx.WriteVectors(t, "config", map[string]any{"cases": cases})
}

// ------------------------------------------------------------ metrics_addr

func generateMetricsAddr(t *testing.T, ctx *oracle.Context) {
	r := ctx.Rand("metrics_addr")
	hostports := []string{"wg-metrics:9100", "10.42.0.17:9100", "h:0", "h:70000", "h:-1", "h:x", "9100", "[::1]:9100",
		"h:+80", "h:65535", ":9100", "h:9223372036854775808", "h:", "a:b:c", "h:-65537", "[h]:5"}
	ips := []string{"172.18.0.5", "172.19.0.7", "172.31.254.3", "172.31.254.67", "127.0.0.1", "127.1.2.3", "10.1.1.1",
		"fd00::5", "::ffff:172.18.0.5", "::1", "0.0.0.0", "::ffff:127.0.0.1", "10.42.0.17", "192.0.2.1"}
	localAll := []string{"127.0.0.1", "172.31.254.3", "172.31.254.67", "172.18.0.5", "172.19.0.7", "10.42.0.17", "0.0.0.0", "fd00::5"}
	nevers := [][]string{{}, {"172.31.254.3", "172.31.254.67"}, {"172.31.254.3"}, {"172.18.0.5"}, {"10.42.0.17", "10.42.0.17"}, {"::ffff:172.18.0.5"}}
	type lk struct {
		IPs []string `json:"ips"`
		Err string   `json:"err,omitempty"`
	}
	var cases []map[string]any
	add := func(hp string, l lk, local, never []string) {
		look := func(string) ([]netip.Addr, error) {
			if l.Err != "" {
				return nil, errors.New(l.Err)
			}
			var out []netip.Addr
			for _, s := range l.IPs {
				out = append(out, netip.MustParseAddr(s))
			}
			return out, nil
		}
		var la, na []netip.Addr
		for _, s := range local {
			la = append(la, netip.MustParseAddr(s))
		}
		for _, s := range never {
			na = append(na, netip.MustParseAddr(s))
		}
		a, err := metricsAddr(hp, look, la, na...)
		c := map[string]any{"hostport": hp, "lookup": l, "local": local, "never": never}
		if err != nil {
			c["err"] = err.Error()
		} else {
			c["addr"] = a.String()
		}
		cases = append(cases, c)
	}
	// TestMetricsAddr / TestLoadConfigPodMode.
	tl := []string{"127.0.0.1", "172.31.254.3", "172.31.254.67", "172.18.0.5", "172.19.0.7"}
	tn := []string{"172.31.254.3", "172.31.254.67"}
	add("wg-metrics:9100", lk{IPs: []string{"172.18.0.5"}}, tl, tn)
	for _, l := range [][]string{{"172.31.254.3"}, {"172.31.254.67"}, {"10.1.1.1"}, {"172.18.0.5", "172.19.0.7"}, {}, {"fd00::5"}, {"127.0.0.1"}} {
		add("wg-metrics:9100", lk{IPs: l}, tl, tn)
	}
	add("10.42.0.17:9100", lk{IPs: []string{"10.42.0.17"}}, []string{"127.0.0.1", "10.42.0.17"}, nil)
	add("10.42.0.17:9100", lk{IPs: []string{"10.42.0.17"}}, []string{"127.0.0.1", "10.42.0.17"}, []string{"10.42.0.17", "10.42.0.18"})
	add("wg-metrics:9100", lk{Err: "lookup wg-metrics: no such host"}, tl, tn)
	// Never an interface address (net.InterfaceAddrs doesn't list them),
	// though each binds on Linux: refused.
	for _, ip := range []string{"0.0.0.0", "224.0.0.1", "255.255.255.255", "172.31.254.63"} {
		add("wg-metrics:9100", lk{IPs: []string{ip}}, tl, tn)
	}
	for len(cases) < 800 {
		hp := hostports[r.IntN(len(hostports))]
		if r.IntN(3) > 0 {
			hp = hostports[r.IntN(2)]
		}
		var l lk
		if r.IntN(15) == 0 {
			l.Err = "lookup " + hp + ": no such host"
		} else {
			l.IPs = []string{}
			for n := r.IntN(4); n > 0; n-- {
				l.IPs = append(l.IPs, ips[r.IntN(len(ips))])
			}
		}
		local := []string{}
		for _, s := range localAll {
			if r.IntN(2) == 0 {
				local = append(local, s)
			}
		}
		add(hp, l, local, nevers[r.IntN(len(nevers))])
	}
	ctx.WriteVectors(t, "metrics_addr", map[string]any{"cases": cases})
}

// ------------------------------------------------------------ cli

type cliFile struct {
	Name    string `json:"name"`
	Kind    string `json:"kind"` // file | dir | symlink
	Mode    uint32 `json:"mode,omitempty"`
	Content string `json:"content,omitempty"`
	B64     string `json:"content_b64,omitempty"`
	Target  string `json:"target,omitempty"`
}

type cliStdin struct {
	Text string `json:"text,omitempty"`
	Fill string `json:"fill,omitempty"` // repeated to N bytes
	N    int    `json:"n,omitempty"`
}

func (s cliStdin) bytes() []byte {
	if s.Fill == "" {
		return []byte(s.Text)
	}
	var b bytes.Buffer
	for b.Len() < s.N {
		b.WriteString(s.Fill)
	}
	return b.Bytes()[:s.N]
}

type cliCase struct {
	Name    string            `json:"name"`
	Args    []string          `json:"args"`
	Env     map[string]string `json:"env,omitempty"`
	Stdin   cliStdin          `json:"stdin"`
	Files   []cliFile         `json:"files,omitempty"`
	Check   []string          `json:"check,omitempty"`
	NonRoot bool              `json:"nonroot,omitempty"`
}

// The clock the cli generator pins clockNow and vpndoc's clock to.
var cliNow = time.Date(2026, 11, 13, 10, 1, 0, 0, time.UTC)

func fileContent(f cliFile) []byte {
	if f.B64 != "" {
		b, err := base64.StdEncoding.DecodeString(f.B64)
		if err != nil {
			panic(err)
		}
		return b
	}
	return []byte(f.Content)
}

func setupFiles(t *testing.T, dir string, files []cliFile) map[string]uint64 {
	t.Helper()
	inodes := map[string]uint64{}
	for _, f := range files {
		p := filepath.Join(dir, f.Name)
		switch f.Kind {
		case "dir":
			if err := os.Mkdir(p, 0o755); err != nil {
				t.Fatal(err)
			}
			if f.Mode != 0 {
				os.Chmod(p, os.FileMode(f.Mode))
			}
		case "symlink":
			if err := os.Symlink(f.Target, p); err != nil {
				t.Fatal(err)
			}
		default:
			if err := os.WriteFile(p, fileContent(f), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(p, os.FileMode(f.Mode)&os.ModePerm); err != nil {
				t.Fatal(err)
			}
		}
		if fi, err := os.Lstat(p); err == nil {
			inodes[f.Name] = fi.Sys().(*syscall.Stat_t).Ino
		}
	}
	return inodes
}

func isWGKeyFile(b []byte) bool {
	if len(b) != 45 || b[44] != '\n' {
		return false
	}
	k, err := vpndoc.ParseKey(string(b[:44]))
	return err == nil && k[0]&7 == 0 && k[31]&128 == 0 && k[31]&64 != 0
}

func isTLSKeyFile(b []byte) bool {
	blk, rest := pem.Decode(b)
	if blk == nil || blk.Type != "PRIVATE KEY" || len(rest) != 0 || len(blk.Headers) != 0 {
		return false
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return false
	}
	ek, ok := k.(*ecdsa.PrivateKey)
	if !ok || ek.Curve != elliptic.P256() {
		return false
	}
	der, _ := x509.MarshalPKCS8PrivateKey(ek)
	return bytes.Equal(der, blk.Bytes)
}

func fileState(dir, name string, before map[string]uint64, orig map[string][]byte) map[string]any {
	p := filepath.Join(dir, name)
	fi, err := os.Lstat(p)
	if err != nil {
		return map[string]any{"exists": false}
	}
	st := map[string]any{"exists": true, "mode": uint32(fi.Mode().Perm())}
	if ino, ok := before[name]; ok {
		st["same_inode"] = fi.Sys().(*syscall.Stat_t).Ino == ino
	}
	switch {
	case fi.IsDir():
		st["kind"] = "dir"
		return st
	case fi.Mode()&os.ModeSymlink != 0:
		// A symlink's own mode is the platform's (Linux 0777, macOS
		// umask-masked): not recorded.
		delete(st, "mode")
		st["kind"] = "symlink"
		return st
	}
	st["kind"] = "file"
	st["size"] = fi.Size()
	b, _ := os.ReadFile(p)
	switch {
	case len(b) == 0:
		st["content"] = "empty"
	case isWGKeyFile(b):
		st["content"] = "wgkey"
	case isTLSKeyFile(b):
		st["content"] = "tlskey"
	case orig[name] != nil && bytes.Equal(b, orig[name]):
		st["content"] = "same"
	default:
		st["content"] = "other"
	}
	return st
}

func subst(s, dir string) string { return strings.ReplaceAll(s, "{dir}", dir) }

// runCLICase runs one case in a fresh temp dir: Go's answer.
func runCLICase(t *testing.T, c cliCase) map[string]any {
	t.Helper()
	dir := t.TempDir()
	inodes := setupFiles(t, dir, c.Files)
	orig := map[string][]byte{}
	for _, f := range c.Files {
		if f.Kind == "file" || f.Kind == "" {
			orig[f.Name] = fileContent(f)
		}
	}
	args := make([]string, len(c.Args))
	for i, a := range c.Args {
		args[i] = subst(a, dir)
	}
	env := map[string]string{}
	for k, v := range c.Env {
		env[k] = subst(v, dir)
	}
	var out, errb bytes.Buffer
	code, panicked := -1, false
	func() {
		defer func() {
			if recover() != nil {
				panicked = true
			}
		}()
		code = cli(args, bytes.NewReader(c.Stdin.bytes()), &out, &errb, func(k string) string { return env[k] })
	}()
	res := map[string]any{"case": c}
	if panicked {
		res["panic"] = true
		res["stdout"] = out.String()
		return res
	}
	res["exit"] = code
	res["stderr"] = errb.String()
	switch {
	case len(args) > 0 && args[0] == "keypair" && code == 0:
		var kp map[string]string
		ok := false
		if err := jsonUnmarshalStrict(out.Bytes(), &kp); err == nil && len(kp) == 2 {
			if priv, err := vpndoc.ParseKey(kp["private_key"]); err == nil {
				pub, err := vpndoc.ParseKey(kp["public_key"])
				ok = err == nil && priv[0]&7 == 0 && priv[31]&128 == 0 && priv[31]&64 != 0 &&
					bytes.Equal(pub[:], keyPublic(priv))
			}
		}
		if !ok || !strings.HasPrefix(out.String(), `{"private_key":"`) || !strings.HasSuffix(out.String(), "\"}\n") || len(out.String()) != 123 {
			t.Fatalf("keypair output shape: %q", out.String())
		}
		res["stdout_shape"] = "keypair"
	case len(args) > 0 && args[0] == "link-csr" && code == 0:
		res["csr"] = csrInfo(t, out.Bytes())
	default:
		if utf8.Valid(out.Bytes()) {
			res["stdout"] = out.String()
		} else {
			res["stdout_b64"] = base64.StdEncoding.EncodeToString(out.Bytes())
		}
	}
	if len(c.Check) > 0 {
		after := map[string]any{}
		for _, n := range c.Check {
			after[n] = fileState(dir, n, inodes, orig)
		}
		res["after"] = after
	}
	return res
}

func csrInfo(t *testing.T, out []byte) map[string]any {
	t.Helper()
	blk, rest := pem.Decode(out)
	if blk == nil || blk.Type != "CERTIFICATE REQUEST" || len(rest) != 0 || len(blk.Headers) != 0 {
		t.Fatalf("link-csr output: %q", out)
	}
	csr, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		t.Fatalf("link-csr: %v", err)
	}
	algHex := hex.EncodeToString(sigAlgOf(blk.Bytes, len(csr.RawTBSCertificateRequest)))
	return map[string]any{
		"tbs_hex":    hex.EncodeToString(csr.RawTBSCertificateRequest),
		"sig_alg":    csr.SignatureAlgorithm.String(),
		"alg_hex":    algHex,
		"cn":         csr.Subject.CommonName,
		"pem_header": strings.SplitN(string(out), "\n", 2)[0],
	}
}

// sigAlgOf: the AlgorithmIdentifier bytes after the TBS in a CSR's DER
// (the outer header is 30 81 xx or 30 82 xx xx).
func sigAlgOf(der []byte, tbsLen int) []byte {
	hdr := 2
	if der[1]&0x80 != 0 {
		hdr += int(der[1] & 0x7f)
	}
	rest := der[hdr+tbsLen:]
	l := int(rest[1])
	return rest[:2+l]
}

func jsonUnmarshalStrict(b []byte, v *map[string]string) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

func keyPublic(priv [32]byte) []byte {
	k, err := ecdh.X25519().NewPrivateKey(priv[:])
	if err != nil {
		return nil
	}
	return k.PublicKey().Bytes()
}

// pkcs8PEM is MarshalPKCS8PrivateKey's PEM for the P-256 scalar d.
func pkcs8PEM(t *testing.T, d []byte) []byte {
	t.Helper()
	k, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), d)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

// derTLV is one DER element with a minimal length.
func derTLV(tag byte, parts ...[]byte) []byte {
	var c []byte
	for _, p := range parts {
		c = append(c, p...)
	}
	return append(append([]byte{tag}, derLen(len(c))...), c...)
}

func derLen(n int) []byte {
	switch {
	case n < 0x80:
		return []byte{byte(n)}
	case n < 0x100:
		return []byte{0x81, byte(n)}
	default:
		return []byte{0x82, byte(n >> 8), byte(n)}
	}
}

func scalarHex(r *rand.Rand, n *big.Int) []byte {
	b := make([]byte, 32)
	for {
		for i := range b {
			b[i] = byte(r.IntN(256))
		}
		x := new(big.Int).SetBytes(b)
		if x.Sign() > 0 && x.Cmp(n) < 0 {
			return b
		}
	}
}

// The OIDs and fixed encodings the key corpus builds from.
var (
	derOIDEC     = []byte{0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01}
	derOIDP256   = []byte{0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07}
	derOIDP384   = []byte{0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22}
	derOIDP224   = []byte{0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x21}
	derOIDP521   = []byte{0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23}
	derOIDRSA    = []byte{0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01}
	derOIDEd     = []byte{0x06, 0x03, 0x2b, 0x65, 0x70}
	derOIDX25519 = []byte{0x06, 0x03, 0x2b, 0x65, 0x6e}
	derOIDMLDSA  = []byte{0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12}
	derNull      = []byte{0x05, 0x00}
)

// testRSAKey: a 2048-bit RSA key made by openssl (test material only),
// PKCS#8 PEM.
const testRSAKey = `-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDVkMStEVn/6m88
6gTA07t8dkF3cUfoF3dF8o++UVXkiTWSsnBxQz0a4+oAZpuAzLFPzNBjqKp1zo5D
W55pv136PvNCheiK2rHVmJgqp61JMNuqfXrkn2qLnkY4kNHljKgikE3NqoQ0nOmn
vCrrJoNeSNlabpYvyKv0ugSrjv4MVRyodoI1mCbFmOes7sw7jfLYp6wKrxwgDdKR
v/PsYuLPwxsbsj0cxsGF7/Ti6TXJvhBI4eElq9QQstkyosyDQ5XojawJKlWSEmTn
t7DNDGwcHSL7RtigUtyvhR1h0+qzfk9BrN5WbrDT9NQXhRZVokz3Zqow0KS5ov8y
EGZmtsBxAgMBAAECggEAIKYgGyEy9Be/570S+vOjjvR5L6xmxMmJl2zsorjGe8iq
IwIahIY1+j1rkaIeFcO1O7DhDstDO/1W7F8+SYZS9KXZBIt6MHgchb3tTWAS8sSA
YIEMX5UrcarBq3YgUIp/TcFn05BE49I1Okpe+VIK9UgHynZriWSRPTmO6zdSCUpW
NOBWojoWOZ+Jf6MkVAbyPNy50nIhs3l84nHDB66qVLugx3DA6d5kOHWDmurE6LN5
PfELjnCsLaYSXzhWmdYh8bzVQ4nv1XBgap4cZZKrduuBxY+jiAC7F/Jcri8r/vFj
8J9jmARrMVU+wSxoJ1WOpZjcAN6NmS2p7rTSWU6KXQKBgQDuT+XUg8YflZ8OiOY6
ZcdKCO7z7RoyY25q0soHrZhqiFDm+gl4EaguLmO7IQuaifncOAzw3UglNo6tpBaQ
908jFb0NarxQedUs3NisCpW+hssQEDNtGUiD6qGKTl82QgR5lobVZuqO/uVyEJbg
CruKK306OWZ8KDS/XjMm+OIJowKBgQDlaqrN+inp3JuPa5y+UNmwQHSbarkDc54K
tv9j6rwB45eShEy/9+WefHn0Zk4jtRbC9uPFcjYVWziIvErTUV9I5ZnWVkr6thCp
Lzen/Yluju73utMAoR8rMYwytR+qPswqFxhVc6r9lMLuRK8rFQVSKWrQiEb2ULO/
FwUONrGW2wKBgAp3G8KvXr34VhnPTTz3Rz8rEUNJAEOCNlEenJyltPHItrTN+ih5
rgcJJnwLQXUx5fUTyQ2yyf5IXQ+nCw6mraT+yWSTcV2fXAsyT5mOhXDufnBgJcH+
wD56yUlHk8rQL14fjCBG+rn4256ct+Ny1TWGH2O1LZj6MwbMXjax60s9AoGBALSz
A74hoQnW/aBFvrwYqp4s5qvTr86MLpt58EcfCN7kCOsa0ekStQXUParHOhzd8gO2
u0k14GuJ4kmxJa60lTyxvC4a4gv/g7f+vPPQu4MdihQOT0xbnFVFPYxjJYHO3Lj6
X+xOowwBNFjAOMjSUdKZVMzTyjEQ98M3un+rjM2pAoGAPLUXtOVAe3hxo7vk4OsQ
hS6ViSdFWhmFCPHjPXUTFsmeE3pwdhCB2UPYDGSNdpLrcSFS2Pk5hw+g96Jz72ho
w/i1zzhTiW+HIwJbs00zpky0GBNFbC7gPe1Sc6UaUZmPz4LRRxFQFWTP5xoXoULr
eYvJ4DRHwyN3HH4Cmi9bCbI=
-----END PRIVATE KEY-----
`

// testRSAKeyBroken: RSA PKCS#8 whose PKCS#1 key doesn't validate.
const testRSAKeyBroken = `-----BEGIN PRIVATE KEY-----
MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQC2x+CXC8KhK6Ho
2oxHlB8BjhvJxN2AoBqTVy8VOpS3w9F6IhKFqfd8LGAk4KXuf0jSjVg5CLVmjc6W
/oVs6yJmFcH1zkGZaAcUIWZPmCxQajW4UfGuvYd+p+ZdgLq4OjBhBSO4QRh2S2Ri
m2qEeO1ZxaZlSdYAOBKr0b3xVFBTnnpCc5Os4JGUvG0BgavrSj2qGD/fyhkcFEKr
UaZFGeLLy+WXcIk66l3zyZ5IVpvvs3qsdTk8M+R7FD4vsxaBi7SPbm36j7/+DgPD
Nx12pFmjf6vF/vKAyWR5Cwy03nRCfcs45pWX1L4w1zhSgqAbk/dZ7hXKkBSPX6JB
KxPm7ZKTAgMBAAECggEAAqQVdaGWyG4SHMxIZ3a0edr2cThYl25DRyUY6XcIfbB3
pBqB8VBAsWJhGqIsEXLA0NGAAM8Bm7cZOJp7iBRnBUQUUwLl7tGF9sE84EbZ7NXQ
Ndf6SVt6uHpwEyOz9xJr4QyQYcrGS7nmmZRr6V0nvB/Z9CC8qjkTwbTKr7zB4Wuv
qXwCf2RI1KyORV8uS/b2NTb1/Rd1ASdkzF5nqIn3v0rx8mHQ/hQRxqxsL+6idbSr
tTqPlB55ApUqUCuRIS8DWW65Zs0ClMLp2ZPD6Y8L2OO+o+ixE4KQ4lcD+7nI7Xu5
V+XOGTx1hl34mnSgrN93BSUgYLAqVoRB34n7ZKDSMQKBgQDsl3e7OHK2Sl2rzoxO
LSUSsUfAKdXzPBcdkSHwFuUWU0+r+Ql9vB6WfKePKRZoN1Uby5Y0+U0sTSdmwNnO
8vd3VPDt7S3N5Dnwax+pFbiH7Ja1A9jm6oi2sKtXuFcKPWOX45tNzPKxDNMz6E4s
1YlLBpAVTDVSmAs8nxh9hS7YCQKBgQDFxeVhsZTnHwdUhx6a8cbsfbY6zh63Z3rq
LWQrUv2nqb4FHfFt48iItB3sy3PnILObFihUYpW1o6qSLxZFowYnmtT5zLVDQ5HZ
Gd1xYy2HkWxx2RZjMmVlYgPBo9H3W1hyQKGU7G2A68hm5g0bbbXWWFzI/nhvAGGU
WI7vsL1LuwKBgDnZaAKsqeSf6QT2KWM6eRqFoH0n2atDLt0T0PhjEGgaTyoW+9t6
dPyBr1BGhrHqgS0GU5bg8iDWL4hmYQNW4YJzwlb8C8nl7WAuyiTvF8Mm6aLxEDP3
eTDT8zD/qRe21UeEO6tHPJm7jHaxoV5gTWHrnaZDqUYAaCvr1zTsZKzxAoGAc+Mh
jJ8E1yI4m32Kb8ICUqJXlq3dGyR7kQoX06Mm5eeeQGCIlA+7kL6BRCJ3e/ZWVCKL
DgnJl8J8HWkMXcW0bf5HZ8o7kYlx/0OmT09RnAvr23JRAuC5B5v/ByqvqrS5Y7Am
fDSnFUE+N+vqfYlfuJd/uA7mHM9ZjLZgvrBIHN8CgYBnuVk78aYzbpPhfoTw4Pzm
xLKLP9ZSjPmD5f7U4LB4IRphnyCzc0XwsBGD2iGN+Ej7BPnnoqo2aUy/8B/2R1Oi
DCP/IdTSH+j+pbzhyxyGWU7O6vqo1LqFRWKc4ahdMd4QDowy3nN2gC6n7ZtsDSAT
rlgx1gfTqzr0bDPr+UoX6A==
-----END PRIVATE KEY-----
`

// keyCorpus: link-csr key files (PEM, mostly PRIVATE KEY).
func keyCorpus(t *testing.T, r *rand.Rand) []map[string]string {
	t.Helper()
	n := elliptic.P256().Params().N
	d0, _ := hex.DecodeString("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721")
	k0, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), d0)
	if err != nil {
		t.Fatal(err)
	}
	der0, _ := x509.MarshalPKCS8PrivateKey(k0)
	pub0, _ := k0.PublicKey.Bytes()
	pemOf := func(typ string, der []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}))
	}
	var out []map[string]string
	add := func(name, content string) { out = append(out, map[string]string{"name": name, "content": content}) }
	addDER := func(name string, der []byte) { add(name, pemOf("PRIVATE KEY", der)) }

	intDER := func(b ...byte) []byte { return derTLV(0x02, b) }
	inner := func(version []byte, d []byte, extra ...[]byte) []byte {
		return derTLV(0x30, append([][]byte{version, derTLV(0x04, d)}, extra...)...)
	}
	pubField := derTLV(0xa1, derTLV(0x03, append([]byte{0}, pub0...)))
	outer := func(version []byte, alg []byte, inner []byte, extra ...[]byte) []byte {
		return derTLV(0x30, append([][]byte{version, alg, derTLV(0x04, inner)}, extra...)...)
	}
	algEC := func(params ...[]byte) []byte { return derTLV(0x30, append([][]byte{derOIDEC}, params...)...) }
	v0, v1 := intDER(0), intDER(1)

	addDER("go", der0)
	add("go with headers", pemOf("PRIVATE KEY", der0)[:len("-----BEGIN PRIVATE KEY-----\n")]+"Proc-Type: 4,x\n\n"+pemOf("PRIVATE KEY", der0)[len("-----BEGIN PRIVATE KEY-----\n"):])
	add("junk before", "hello\n"+pemOf("PRIVATE KEY", der0))
	add("crlf", strings.ReplaceAll(pemOf("PRIVATE KEY", der0), "\n", "\r\n"))
	add("certificate first", pemOf("CERTIFICATE", der0)+pemOf("PRIVATE KEY", der0))
	add("ec private key block", pemOf("EC PRIVATE KEY", der0))
	add("lowercase type", pemOf("private key", der0))
	add("wireguard key", "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\n")
	add("empty", "")
	add("no end line", strings.TrimSuffix(pemOf("PRIVATE KEY", der0), "-----END PRIVATE KEY-----\n"))
	add("bad base64", "-----BEGIN PRIVATE KEY-----\n!!!!\n-----END PRIVATE KEY-----\n")
	add("trailing text", pemOf("PRIVATE KEY", der0)+"tail\n")
	addDER("trailing der", append(append([]byte{}, der0...), 0x00, 0x01))
	addDER("pkcs8 version 5", outer(intDER(5), algEC(derOIDP256), inner(v1, d0, pubField)))
	addDER("pkcs8 version -1", outer(intDER(0xff), algEC(derOIDP256), inner(v1, d0, pubField)))
	addDER("attributes", outer(v0, algEC(derOIDP256), inner(v1, d0, pubField), derTLV(0xa0)))
	addDER("no public key", outer(v0, algEC(derOIDP256), inner(v1, d0)))
	addDER("inner oid p256", outer(v0, algEC(derOIDP256), inner(v1, d0, derTLV(0xa0, derOIDP256), pubField)))
	addDER("inner oid p384 outer p256", outer(v0, algEC(derOIDP256), inner(v1, d0, derTLV(0xa0, derOIDP384))))
	addDER("params null inner p256", outer(v0, algEC(derNull), inner(v1, d0, derTLV(0xa0, derOIDP256))))
	addDER("params null no inner", outer(v0, algEC(derNull), inner(v1, d0)))
	addDER("no params inner p256", outer(v0, algEC(), inner(v1, d0, derTLV(0xa0, derOIDP256))))
	addDER("no params no inner", outer(v0, algEC(), inner(v1, d0)))
	addDER("params p384", outer(v0, algEC(derOIDP384), inner(v1, d0)))
	addDER("params p224", outer(v0, algEC(derOIDP224), inner(v1, d0[:28])))
	addDER("params p521", outer(v0, algEC(derOIDP521), inner(v1, d0)))
	addDER("alg extra element", outer(v0, derTLV(0x30, derOIDEC, derOIDP256, derNull), inner(v1, d0)))
	addDER("inner version 2", outer(v0, algEC(derOIDP256), inner(intDER(2), d0)))
	addDER("inner version 0", outer(v0, algEC(derOIDP256), inner(v0, d0)))
	addDER("scalar zero", outer(v0, algEC(derOIDP256), inner(v1, make([]byte, 32))))
	addDER("scalar n", outer(v0, algEC(derOIDP256), inner(v1, n.Bytes())))
	nm1 := new(big.Int).Sub(n, big.NewInt(1)).Bytes()
	addDER("scalar n-1", outer(v0, algEC(derOIDP256), inner(v1, nm1)))
	addDER("scalar 1 short", outer(v0, algEC(derOIDP256), inner(v1, []byte{1})))
	addDER("scalar empty", outer(v0, algEC(derOIDP256), inner(v1, nil)))
	addDER("scalar 33 leading zero", outer(v0, algEC(derOIDP256), inner(v1, append([]byte{0}, d0...))))
	addDER("scalar 34 leading zeros", outer(v0, algEC(derOIDP256), inner(v1, append([]byte{0, 0}, d0...))))
	addDER("scalar 33 leading one", outer(v0, algEC(derOIDP256), inner(v1, append([]byte{1}, d0...))))
	addDER("scalar 31", outer(v0, algEC(derOIDP256), inner(v1, d0[1:])))
	addDER("wrong public key", outer(v0, algEC(derOIDP256), inner(v1, d0, derTLV(0xa1, derTLV(0x03, []byte{0, 4, 1, 2, 3})))))
	addDER("public key bad padding", outer(v0, algEC(derOIDP256), inner(v1, d0, derTLV(0xa1, derTLV(0x03, []byte{1, 0xff})))))
	addDER("public key padding 8", outer(v0, algEC(derOIDP256), inner(v1, d0, derTLV(0xa1, derTLV(0x03, []byte{8, 0})))))
	addDER("public key empty bitstring", outer(v0, algEC(derOIDP256), inner(v1, d0, derTLV(0xa1, derTLV(0x03)))))
	addDER("public key one byte padding 1", outer(v0, algEC(derOIDP256), inner(v1, d0, derTLV(0xa1, derTLV(0x03, []byte{1})))))
	addDER("explicit primitive", outer(v0, algEC(derOIDP256), inner(v1, d0, []byte{0x81, 0x01, 0x00})))
	addDER("explicit empty compound last", outer(v0, algEC(derOIDP256), inner(v1, d0, []byte{0xa1, 0x00})))
	addDER("explicit empty compound mid", outer(v0, algEC(derOIDP256), inner(v1, d0, []byte{0xa0, 0x00}, pubField)))
	addDER("null last in inner", outer(v0, algEC(derOIDP256), inner(v1, d0, derNull)))
	addDER("int last in inner", outer(v0, algEC(derOIDP256), inner(v1, d0, intDER(5))))
	addDER("explicit wrong inner", outer(v0, algEC(derOIDP256), inner(v1, d0, derTLV(0xa0, intDER(5)), pubField)))
	addDER("explicit overlong child", outer(v0, algEC(derOIDP256), inner(v1, d0, []byte{0xa1, 0x02, 0x03, 0x01, 0x00})))
	addDER("explicit child past end", outer(v0, algEC(derOIDP256), inner(v1, d0, []byte{0xa1, 0x02, 0x03, 0x05, 0x00})))
	addDER("explicit inner bad tag", outer(v0, algEC(derOIDP256), inner(v1, d0, []byte{0xa0, 0x01, 0x80})))
	addDER("octet constructed", outer(v0, algEC(derOIDP256), derTLV(0x24)))
	addDER("version constructed", derTLV(0x30, derTLV(0x22, []byte{0}), algEC(derOIDP256), derTLV(0x04, inner(v1, d0))))
	addDER("version non-minimal", outer([]byte{0x02, 0x02, 0x00, 0x00}, algEC(derOIDP256), inner(v1, d0)))
	addDER("version 9 bytes", outer([]byte{0x02, 0x09, 1, 0, 0, 0, 0, 0, 0, 0, 0}, algEC(derOIDP256), inner(v1, d0)))
	addDER("version empty", outer([]byte{0x02, 0x00}, algEC(derOIDP256), inner(v1, d0)))
	addDER("inner version 8 bytes", outer(v0, algEC(derOIDP256), inner([]byte{0x02, 0x08, 0, 0, 0, 0, 0, 0, 0, 1}, d0)))
	addDER("indefinite length", append([]byte{0x30, 0x80}, der0[3:]...))
	addDER("long form short length", append([]byte{0x30, 0x81, 0x05}, intDER(0)...))
	addDER("length leading zero", append([]byte{0x30, 0x82, 0x00, 0x87}, der0[3:]...))
	addDER("high tag number", append([]byte{0x3f, 0x10}, der0[1:]...))
	addDER("sequence truncated", der0[:len(der0)-1])
	addDER("only version", derTLV(0x30, v0))
	addDER("empty sequence", derTLV(0x30))
	addDER("nothing", nil)
	addDER("oid non-minimal", outer(v0, derTLV(0x30, []byte{0x06, 0x08, 0x2a, 0x80, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01}, derOIDP256), inner(v1, d0)))
	addDER("oid empty", outer(v0, derTLV(0x30, []byte{0x06, 0x00}), inner(v1, d0)))
	addDER("oid huge arc", outer(v0, derTLV(0x30, []byte{0x06, 0x06, 0x2a, 0x8f, 0xff, 0xff, 0xff, 0x7f}), inner(v1, d0)))
	addDER("oid truncated arc", outer(v0, derTLV(0x30, []byte{0x06, 0x02, 0x2a, 0x86}), inner(v1, d0)))
	addDER("params oid bad", outer(v0, algEC([]byte{0x06, 0x00}), inner(v1, d0, derTLV(0xa0, derOIDP256))))
	addDER("params oid with trailing", outer(v0, derTLV(0x30, derOIDEC, append(append([]byte{}, derOIDP256...), 0)), inner(v1, d0)))
	addDER("unknown algorithm", outer(v0, derTLV(0x30, []byte{0x06, 0x03, 0x2a, 0x03, 0x04}), inner(v1, d0)))
	// Other key types.
	add("rsa", testRSAKey)
	add("rsa broken", testRSAKeyBroken)
	addDER("rsa garbage", outer(v0, derTLV(0x30, derOIDRSA, derNull), []byte{0x30, 0x03, 0x02, 0x01, 0x00}))
	addDER("rsa not der", outer(v0, derTLV(0x30, derOIDRSA, derNull), []byte{1, 2, 3}))
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i)
	}
	edKey := ed25519.NewKeyFromSeed(seed)
	edDER, _ := x509.MarshalPKCS8PrivateKey(edKey)
	addDER("ed25519", edDER)
	addDER("ed25519 params", outer(v0, derTLV(0x30, derOIDEd, derNull), derTLV(0x04, seed)))
	addDER("ed25519 short", outer(v0, derTLV(0x30, derOIDEd), derTLV(0x04, seed[:31])))
	addDER("ed25519 not octet", outer(v0, derTLV(0x30, derOIDEd), intDER(1)))
	addDER("ed25519 trailing", outer(v0, derTLV(0x30, derOIDEd), append(derTLV(0x04, seed), 0)))
	xk, _ := ecdh.X25519().NewPrivateKey(seed)
	xDER, _ := x509.MarshalPKCS8PrivateKey(xk)
	addDER("x25519", xDER)
	addDER("x25519 short", outer(v0, derTLV(0x30, derOIDX25519), derTLV(0x04, seed[:16])))
	addDER("x25519 params", outer(v0, derTLV(0x30, derOIDX25519, derNull), derTLV(0x04, seed)))
	d384 := make([]byte, 48)
	d384[47] = 7
	k384, _ := ecdsa.ParseRawPrivateKey(elliptic.P384(), d384)
	der384, _ := x509.MarshalPKCS8PrivateKey(k384)
	addDER("p384", der384)
	d521 := make([]byte, 66)
	d521[65] = 9
	k521, _ := ecdsa.ParseRawPrivateKey(elliptic.P521(), d521)
	der521, _ := x509.MarshalPKCS8PrivateKey(k521)
	addDER("p521", der521)
	n521 := elliptic.P521().Params().N.Bytes()
	addDER("p521 scalar n", outer(v0, algEC(derOIDP521), inner(v1, n521)))
	addDER("p224 scalar n", outer(v0, algEC(derOIDP224), inner(v1, elliptic.P224().Params().N.Bytes())))
	addDER("p384 scalar n", outer(v0, algEC(derOIDP384), inner(v1, elliptic.P384().Params().N.Bytes())))
	addDER("p224 scalar 1", outer(v0, algEC(derOIDP224), inner(v1, []byte{1})))
	mlSeed := append([]byte{0x80, 0x20}, seed...)
	addDER("mldsa65 seed", outer(v0, derTLV(0x30, derOIDMLDSA), mlSeed))
	addDER("mldsa65 params", outer(v0, derTLV(0x30, derOIDMLDSA, derNull), mlSeed))
	addDER("mldsa65 expanded", outer(v0, derTLV(0x30, derOIDMLDSA), append([]byte{0x04, 0x20}, seed...)))
	addDER("mldsa65 both", outer(v0, derTLV(0x30, derOIDMLDSA), append([]byte{0x30, 0x20}, seed...)))
	addDER("mldsa65 short", outer(v0, derTLV(0x30, derOIDMLDSA), []byte{0x80, 0x1f}))
	addDER("mldsa65 bad len byte", outer(v0, derTLV(0x30, derOIDMLDSA), append([]byte{0x80, 0x21}, seed...)))
	addDER("mldsa65 empty", outer(v0, derTLV(0x30, derOIDMLDSA), nil))
	mlOID44 := []byte{0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11}
	mlOID87 := []byte{0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13}
	addDER("mldsa44 seed", outer(v0, derTLV(0x30, mlOID44), mlSeed))
	addDER("mldsa87 seed", outer(v0, derTLV(0x30, mlOID87), mlSeed))
	// More P-256 keys, then seeded mutations of the DER.
	for i := 0; i < 8; i++ {
		d := scalarHex(r, n)
		k, _ := ecdsa.ParseRawPrivateKey(elliptic.P256(), d)
		der, _ := x509.MarshalPKCS8PrivateKey(k)
		addDER(fmt.Sprintf("p256 %d", i), der)
	}
	for i := 0; i < 400; i++ {
		b := append([]byte{}, der0...)
		switch r.IntN(5) {
		case 0:
			b[r.IntN(len(b))] ^= byte(1 + r.IntN(255))
		case 1:
			j := r.IntN(len(b))
			b = append(b[:j], b[j+1:]...)
		case 2:
			j := r.IntN(len(b) + 1)
			b = append(b[:j], append([]byte{byte(r.IntN(256))}, b[j:]...)...)
		case 3:
			b = b[:r.IntN(len(b))]
		default:
			j := r.IntN(len(b))
			b[j] = []byte{0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x30, 0x80, 0x81, 0x82, 0xa0, 0xa1, 0xff}[r.IntN(14)]
		}
		addDER(fmt.Sprintf("mutation %d", i), b)
	}
	return out
}

func generateCLI(t *testing.T, ctx *oracle.Context) {
	r := ctx.Rand("cli")
	oldClock, oldVPN := clockNow, vpndoc.Clock
	_ = oldVPN
	clockNow = func() time.Time { return cliNow }
	vpndoc.SetClock(func() time.Time { return cliNow })
	defer func() {
		clockNow = oldClock
		vpndoc.SetClock(time.Now)
	}()
	if os.Geteuid() == 0 {
		preconditionSkip(t, "cli: the mode cases need a non-root user")
	}

	var cases []cliCase
	add := func(c cliCase) { cases = append(cases, c) }
	// argv shapes.
	cmds := []string{"genkey", "genkey-tls", "link-csr", "keypair", "qr", "healthcheck", "status", "providers", "run",
		"help", "-h", "--help", "frob", "", "GENKEY", "-help", "Help"}
	for _, cmd := range cmds {
		for n := 0; n <= 2; n++ {
			args := []string{cmd}
			for i := 0; i < n; i++ {
				args = append(args, "{dir}/a"+fmt.Sprint(i))
			}
			c := cliCase{Name: fmt.Sprintf("argv %q +%d", cmd, n), Args: args, Check: []string{"a0", "a1"}}
			if cmd == "qr" && n == 0 {
				c.Stdin = cliStdin{Text: "x"}
			}
			if cmd == "keypair" && n == 0 {
				c.Check = nil
			}
			add(c)
		}
	}
	add(cliCase{Name: "no args", Args: []string{}})
	// run: config refusals (a valid config would start the service).
	add(cliCase{Name: "run no env", Args: []string{"run"}})
	add(cliCase{Name: "run bad port", Args: []string{"run"}, Env: map[string]string{"WG_PORT": "0"}})
	add(cliCase{Name: "run bad link", Args: []string{"run"}, Env: map[string]string{"WG_VPN_ADDR": "172.31.254.3", "WG_EDGE_ADDR": "172.31.254.67", "WG_TRAEFIK": "172.31.254.66:8443", "WG_LINK": "x"}})
	// qr.
	alnum := "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"
	for _, s := range []cliStdin{
		{}, {Text: "x"}, {Text: "0"}, {Text: "A"}, {Text: "[Interface]\nPrivateKey = x\n"}, {Text: "HELLO WORLD"},
		{Text: "01234567"}, {Text: "héllo"}, {Text: "\x00\xff\xfe"}, {Text: "\n"}, {Text: "hello world 123 ABC"},
		{Fill: "x", N: 17}, {Fill: "x", N: 18}, {Fill: "x", N: 2953}, {Fill: "x", N: 2954}, {Fill: "x", N: 4096},
		{Fill: "x", N: 4097}, {Fill: "x", N: 5000}, {Fill: "7", N: 4096}, {Fill: "7", N: 4097}, {Fill: alnum, N: 4096},
		{Fill: "9", N: 41}, {Fill: "9", N: 42}, {Fill: "AB", N: 25}, {Fill: "AB", N: 26}, {Fill: "ab", N: 100},
		{Fill: "\xc3\xa9", N: 1000}, {Fill: alnum + "a", N: 300}, {Fill: "x", N: 1}, {Fill: "x", N: 1273}, {Fill: "x", N: 1274},
	} {
		add(cliCase{Name: "qr", Args: []string{"qr"}, Stdin: s})
	}
	for i := 0; i < 20; i++ {
		var b []byte
		for n := 1 + r.IntN(300); n > 0; n-- {
			b = append(b, byte(r.IntN(256)))
		}
		if utf8.Valid(b) {
			add(cliCase{Name: "qr random", Args: []string{"qr"}, Stdin: cliStdin{Text: string(b)}})
		}
	}
	// genkey / genkey-tls key-file states.
	for _, cmd := range []string{"genkey", "genkey-tls"} {
		add(cliCase{Name: cmd + " new file", Args: []string{cmd, "{dir}/k"}, Check: []string{"k"}})
		add(cliCase{Name: cmd + " empty file", Args: []string{cmd, "{dir}/k"}, Files: []cliFile{{Name: "k", Mode: 0o600}}, Check: []string{"k"}})
		add(cliCase{Name: cmd + " long file", Args: []string{cmd, "{dir}/k"}, Files: []cliFile{{Name: "k", Mode: 0o644, Content: strings.Repeat("old content ", 100)}}, Check: []string{"k"}})
		add(cliCase{Name: cmd + " mode 0777", Args: []string{cmd, "{dir}/k"}, Files: []cliFile{{Name: "k", Mode: 0o777, Content: "x"}}, Check: []string{"k"}})
		add(cliCase{Name: cmd + " read-only file", Args: []string{cmd, "{dir}/k"}, Files: []cliFile{{Name: "k", Mode: 0o400, Content: "keep"}}, Check: []string{"k"}, NonRoot: true})
		add(cliCase{Name: cmd + " write-only file", Args: []string{cmd, "{dir}/k"}, Files: []cliFile{{Name: "k", Mode: 0o200, Content: "x"}}, Check: []string{"k"}})
		add(cliCase{Name: cmd + " directory", Args: []string{cmd, "{dir}/k"}, Files: []cliFile{{Name: "k", Kind: "dir"}}, Check: []string{"k"}})
		add(cliCase{Name: cmd + " missing dir", Args: []string{cmd, "{dir}/none/k"}, Check: []string{"none"}})
		add(cliCase{Name: cmd + " read-only dir", Args: []string{cmd, "{dir}/ro/k"}, Files: []cliFile{{Name: "ro", Kind: "dir", Mode: 0o555}}, Check: []string{"ro/k"}, NonRoot: true})
		add(cliCase{Name: cmd + " symlink", Args: []string{cmd, "{dir}/l"}, Files: []cliFile{{Name: "k", Mode: 0o600, Content: "x"}, {Name: "l", Kind: "symlink", Target: "k"}}, Check: []string{"k", "l"}})
		add(cliCase{Name: cmd + " dangling symlink", Args: []string{cmd, "{dir}/l"}, Files: []cliFile{{Name: "l", Kind: "symlink", Target: "k"}}, Check: []string{"k", "l"}})
		add(cliCase{Name: cmd + " empty path", Args: []string{cmd, ""}})
	}
	// link-csr key-file states (the corpus is linkcsr_keys).
	add(cliCase{Name: "link-csr default path", Args: []string{"link-csr"}})
	add(cliCase{Name: "link-csr missing", Args: []string{"link-csr"}, Env: map[string]string{"WG_LINK_TLS_KEY": "{dir}/k"}})
	add(cliCase{Name: "link-csr directory", Args: []string{"link-csr"}, Env: map[string]string{"WG_LINK_TLS_KEY": "{dir}/k"}, Files: []cliFile{{Name: "k", Kind: "dir"}}})
	add(cliCase{Name: "link-csr unreadable", Args: []string{"link-csr"}, Env: map[string]string{"WG_LINK_TLS_KEY": "{dir}/k"}, Files: []cliFile{{Name: "k", Mode: 0o200, Content: string(pkcs8PEM(t, bytes.Repeat([]byte{1}, 32)))}}, NonRoot: true})
	add(cliCase{Name: "link-csr ok", Args: []string{"link-csr"}, Env: map[string]string{"WG_LINK_TLS_KEY": "{dir}/k"}, Files: []cliFile{{Name: "k", Mode: 0o640, Content: string(pkcs8PEM(t, bytes.Repeat([]byte{1}, 32)))}}, Check: []string{"k"}})
	// healthcheck / status over status files.
	stFile := func(written time.Time, extra string) string {
		return `{"version":1,"written":"` + written.Format(time.RFC3339Nano) + `","mode":"apps","edge":{"ok":true,"error":""},"people":null,"link":null` + extra + "}\n"
	}
	for _, d := range []time.Duration{0, 29 * time.Second, 30 * time.Second, 30*time.Second + time.Nanosecond, 30*time.Second + 500*time.Millisecond,
		31 * time.Second, time.Minute, 90 * time.Minute, -30 * time.Second, -31 * time.Second, -time.Hour, 1500 * time.Millisecond, 29*time.Second + 500*time.Millisecond} {
		for _, cmd := range []string{"healthcheck", "status"} {
			add(cliCase{Name: fmt.Sprintf("%s age %v", cmd, d), Args: []string{cmd}, Env: map[string]string{"WG_STATUS_FILE": "{dir}/s"},
				Files: []cliFile{{Name: "s", Mode: 0o640, Content: stFile(cliNow.Add(-d), "")}}})
		}
	}
	statusFiles := map[string]string{
		"edge false":    strings.Replace(stFile(cliNow, ""), `"ok":true`, `"ok":false`, 1),
		"zero written":  `{"version":1,"edge":{"ok":true}}`,
		"far past":      stFile(time.Date(1, 1, 1, 0, 0, 0, 0, time.UTC), ""),
		"far future":    stFile(time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC), ""),
		"offset":        `{"version":1,"written":"2026-11-13T12:00:50+02:00","edge":{"ok":true}}`,
		"version 2":     strings.Replace(stFile(cliNow, ""), `"version":1`, `"version":2`, 1),
		"not json":      "nope",
		"empty":         "",
		"invalid utf8":  stFile(cliNow, `,"x":"`+"\xff"+`"`),
		"trailing":      stFile(cliNow, "") + "x",
		"bad type":      stFile(cliNow, `,"people":[]`),
		"case keys":     `{"VERSION":1,"Written":"` + cliNow.Format(time.RFC3339) + `","EDGE":{"OK":true}}`,
		"html mode":     strings.Replace(stFile(cliNow, ""), `"apps"`, `"<a&b>"`, 1),
		"edge ok null":  `{"version":1,"written":"` + cliNow.Format(time.RFC3339) + `","edge":{"ok":null}}`,
		"written null":  `{"version":1,"written":null,"edge":{"ok":true}}`,
		"written bad":   `{"version":1,"written":"2026-11-13 10:01:00","edge":{"ok":true}}`,
		"written esc":   `{"version":1,"written":"2026-11-13T10:01:00\u005a","edge":{"ok":true}}`,
		"one digit hr":  `{"version":1,"written":"2026-11-13T9:59:59Z","edge":{"ok":true}}`,
		"comma frac":    `{"version":1,"written":"2026-11-13T10:01:00,5Z","edge":{"ok":true}}`,
		"tz hour 24":    `{"version":1,"written":"2026-11-14T10:01:00+24:00","edge":{"ok":true}}`,
		"version 1.0":   `{"version":1.0,"written":"` + cliNow.Format(time.RFC3339) + `","edge":{"ok":true}}`,
		"version str":   `{"version":"1","written":"` + cliNow.Format(time.RFC3339) + `","edge":{"ok":true}}`,
		"dup version":   `{"version":2,"version":1,"written":"` + cliNow.Format(time.RFC3339) + `","edge":{"ok":true}}`,
		"peers types":   stFile(cliNow, `,"people":{"peers":[{"last_handshake":5}]}`),
		"link rx float": stFile(cliNow, `,"link":{"peers":[{"rx":1.5}]}`),
	}
	var statusNames []string
	for name := range statusFiles {
		statusNames = append(statusNames, name)
	}
	sort.Strings(statusNames)
	for _, name := range statusNames {
		f := cliFile{Name: "s", Mode: 0o640, Content: statusFiles[name]}
		if !utf8.ValidString(f.Content) {
			f.B64, f.Content = base64.StdEncoding.EncodeToString([]byte(f.Content)), ""
		}
		for _, cmd := range []string{"healthcheck", "status"} {
			add(cliCase{Name: cmd + " " + name, Args: []string{cmd}, Env: map[string]string{"WG_STATUS_FILE": "{dir}/s"}, Files: []cliFile{f}})
		}
	}
	for _, cmd := range []string{"healthcheck", "status"} {
		add(cliCase{Name: cmd + " missing", Args: []string{cmd}, Env: map[string]string{"WG_STATUS_FILE": "{dir}/s"}})
		add(cliCase{Name: cmd + " directory", Args: []string{cmd}, Env: map[string]string{"WG_STATUS_FILE": "{dir}/s"}, Files: []cliFile{{Name: "s", Kind: "dir"}}})
		add(cliCase{Name: cmd + " default path", Args: []string{cmd}})
	}
	// providers.
	vpnOK := `{"version":2,"valid_until":"2026-11-13T11:00:00Z",
 "builtin":{"subnet":"10.213.0.0/22","server_public_key":"HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=","domains":["example.org"],
  "peers":[{"ip":"10.213.0.5","public_key":"xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=","device_id":"d1","expires":null}]},
 "providers":[{"id":"builtin","source":"builtin","ranges":["10.213.0.0/22"],"edge_port":0,"gateway_ip":"","stale":false},
  {"id":"hs","source":"hook","label":"t <&> \u2028","ranges":["100.64.0.0/10"],"edge_port":9001,"gateway_ip":"172.31.254.16",
   "refreshed_at":"2026-11-13T10:00:00.123456789Z","stale_after":"2026-11-13T10:03:00Z","stale":false},
  {"id":"st","source":"static","label":"s","ranges":["192.0.2.0/24","198.51.100.0/24"],"edge_port":9002,"gateway_ip":"172.31.254.17","stale":true}],
 "devices":[{"ip":"100.64.0.7","provider":"hs","user":"alice","device_id":"hs:1","name":"a","expires":null},
  {"ip":"100.64.0.8","provider":"hs","user":"bob","device_id":"hs:2","name":"b","expires":null},
  {"ip":"192.0.2.9","provider":"st","user":"carol","device_id":"st:1","name":"c","expires":null}]}`
	add(cliCase{Name: "providers ok", Args: []string{"providers"}, Env: map[string]string{"WG_VPN_FILE": "{dir}/v"}, Files: []cliFile{{Name: "v", Mode: 0o640, Content: vpnOK}}})
	for _, ra := range []string{"2026-11-13T12:00:00+02:00", "2026-11-13T04:30:00.5-05:30", "2026-11-13T10:00:00+00:00", "2026-11-13T10:01:59Z", "2026-11-13T10:00:00+23:59"} {
		doc := strings.Replace(vpnOK, `"refreshed_at":"2026-11-13T10:00:00.123456789Z","stale_after":"2026-11-13T10:03:00Z"`,
			`"refreshed_at":"`+ra+`","stale_after":"2026-11-13T10:20:00Z"`, 1)
		add(cliCase{Name: "providers refreshed " + ra, Args: []string{"providers"}, Env: map[string]string{"WG_VPN_FILE": "{dir}/v"}, Files: []cliFile{{Name: "v", Mode: 0o640, Content: doc}}})
	}
	add(cliCase{Name: "providers stale by clock", Args: []string{"providers"}, Env: map[string]string{"WG_VPN_FILE": "{dir}/v"},
		Files: []cliFile{{Name: "v", Mode: 0o640, Content: strings.Replace(vpnOK, `"stale_after":"2026-11-13T10:03:00Z"`, `"stale_after":"2026-11-13T10:01:00Z"`, 1)}}})
	add(cliCase{Name: "providers missing", Args: []string{"providers"}, Env: map[string]string{"WG_VPN_FILE": "{dir}/v"}})
	add(cliCase{Name: "providers directory", Args: []string{"providers"}, Env: map[string]string{"WG_VPN_FILE": "{dir}/v"}, Files: []cliFile{{Name: "v", Kind: "dir"}}})
	add(cliCase{Name: "providers invalid", Args: []string{"providers"}, Env: map[string]string{"WG_VPN_FILE": "{dir}/v"}, Files: []cliFile{{Name: "v", Mode: 0o640, Content: `{"version":2}`}}})
	add(cliCase{Name: "providers expired", Args: []string{"providers"}, Env: map[string]string{"WG_VPN_FILE": "{dir}/v"},
		Files: []cliFile{{Name: "v", Mode: 0o640, Content: strings.Replace(vpnOK, `"valid_until":"2026-11-13T11:00:00Z"`, `"valid_until":"2026-11-13T10:00:00Z"`, 1)}}})
	add(cliCase{Name: "providers none", Args: []string{"providers"}, Env: map[string]string{"WG_VPN_FILE": "{dir}/v"},
		Files: []cliFile{{Name: "v", Mode: 0o640, Content: `{"version":2,"valid_until":"2026-11-13T11:00:00Z","providers":[],"devices":[]}`}}})
	add(cliCase{Name: "providers default path", Args: []string{"providers"}})

	var results []map[string]any
	for _, c := range cases {
		results = append(results, runCLICase(t, c))
	}

	// link-csr over the key corpus.
	var keys []map[string]any
	for _, k := range keyCorpus(t, r) {
		c := cliCase{Name: k["name"], Args: []string{"link-csr"}, Env: map[string]string{"WG_LINK_TLS_KEY": "{dir}/k"},
			Files: []cliFile{{Name: "k", Mode: 0o640, B64: base64.StdEncoding.EncodeToString([]byte(k["content"]))}}}
		if k["content"] == "" {
			c.Files[0].B64 = ""
		}
		res := runCLICase(t, c)
		delete(res, "case")
		res["name"] = k["name"]
		res["key_b64"] = base64.StdEncoding.EncodeToString([]byte(k["content"]))
		keys = append(keys, res)
	}

	// MarshalPKCS8PrivateKey for fixed scalars, and their CSRs' TBS.
	n := elliptic.P256().Params().N
	var p8 []map[string]any
	scalars := [][]byte{bytes.Repeat([]byte{1}, 32), new(big.Int).Sub(n, big.NewInt(1)).Bytes(), append(make([]byte, 31), 1),
		append([]byte{0}, bytes.Repeat([]byte{0xab}, 31)...)}
	for i := 0; i < 6; i++ {
		scalars = append(scalars, scalarHex(r, n))
	}
	for _, d := range scalars {
		p8 = append(p8, map[string]any{"d_hex": hex.EncodeToString(d), "pem": string(pkcs8PEM(t, d))})
	}
	ctx.WriteVectors(t, "cli", map[string]any{"now": cliNow.Format(time.RFC3339Nano), "cases": results, "linkcsr_keys": keys, "pkcs8": p8})
}

// ------------------------------------------------------------ status_json

type stTime struct {
	Unix   int64 `json:"unix"`
	Nsec   int   `json:"nsec"`
	Offset int   `json:"offset"`
}

func (s stTime) time() time.Time {
	t := time.Unix(s.Unix, int64(s.Nsec)).UTC()
	if s.Offset != 0 {
		t = t.In(time.FixedZone("", s.Offset))
	}
	return t
}

func stTimePtr(s *stTime) *time.Time {
	if s == nil {
		return nil
	}
	t := s.time()
	return &t
}

var stStrings = []string{"", "apps", "admin", "server", "vpn.json: missing", "<script>&amp;</script>", "\u2028\u2029", "tab\there",
	"quote\"back\\slash", "\x01\x1f\x7f", "é ü ß 漢字 🙂", "edge: listening on port 9001 for hs failed", "\u00a0", "/", "a\nb"}

func stRandTime(r *rand.Rand) stTime {
	switch r.IntN(8) {
	case 0:
		return stTime{Unix: 0}
	case 1:
		return stTime{Unix: -int64(r.IntN(1 << 40)), Nsec: r.IntN(1e9)}
	case 2:
		return stTime{Unix: 253402300799, Nsec: r.IntN(1e9)} // 9999-12-31T23:59:59
	case 3:
		return stTime{Unix: 1794045600 + int64(r.IntN(1e6)), Nsec: r.IntN(1e9), Offset: []int{3600, -18000, 19800, 86340, -86340}[r.IntN(5)]}
	default:
		return stTime{Unix: 1794045600 + int64(r.IntN(1e8)), Nsec: []int{0, 1, 500000000, 123456789, 999999999, 100}[r.IntN(6)]}
	}
}

func generateStatusJSON(t *testing.T, ctx *oracle.Context) {
	r := ctx.Rand("status_json")
	str := func() string { return stStrings[r.IntN(len(stStrings))] }
	i64 := func() int64 {
		switch r.IntN(5) {
		case 0:
			return 0
		case 1:
			return -1 - int64(r.IntN(1000))
		case 2:
			return 9223372036854775807
		case 3:
			return -9223372036854775808
		}
		return int64(r.IntN(1 << 40))
	}
	type stRole struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	type stPeer struct {
		PublicKey     string  `json:"public_key"`
		LastHandshake *stTime `json:"last_handshake"`
	}
	type stPeople struct {
		stRole
		PublicKey string    `json:"public_key"`
		Port      int64     `json:"port"`
		Subnet    string    `json:"subnet"`
		MTU       int64     `json:"mtu"`
		Peers     *[]stPeer `json:"peers"`
	}
	type stLinkPeer struct {
		ID        string  `json:"id"`
		IP        string  `json:"ip"`
		Handshake *stTime `json:"handshake"`
		Rx        int64   `json:"rx"`
		Tx        int64   `json:"tx"`
	}
	type stLink struct {
		stRole
		PublicKey string        `json:"public_key"`
		Port      int64         `json:"port"`
		Peers     *[]stLinkPeer `json:"peers"`
	}
	type stDoc struct {
		Version int       `json:"version"`
		Written *stTime   `json:"written"`
		Mode    string    `json:"mode"`
		Edge    stRole    `json:"edge"`
		People  *stPeople `json:"people"`
		Link    *stLink   `json:"link"`
	}
	optTime := func() *stTime {
		if r.IntN(3) == 0 {
			return nil
		}
		x := stRandTime(r)
		return &x
	}
	var cases []map[string]any
	var readInputs [][]byte
	dir := t.TempDir()
	path := filepath.Join(dir, "status.json")
	for i := 0; i < 400; i++ {
		d := stDoc{Version: []int{0, 1, 7}[r.IntN(3)], Mode: str(), Edge: stRole{OK: r.IntN(2) == 0, Error: str()}}
		if r.IntN(5) == 0 {
			w := stRandTime(r)
			d.Written = &w
		}
		if r.IntN(2) == 0 {
			p := &stPeople{stRole: stRole{OK: r.IntN(2) == 0, Error: str()}, PublicKey: str(), Port: i64(), Subnet: str(), MTU: i64()}
			if r.IntN(4) > 0 {
				ps := []stPeer{}
				for n := r.IntN(5); n > 0; n-- {
					ps = append(ps, stPeer{PublicKey: base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf("k%05d", r.IntN(100000)))) + str(), LastHandshake: optTime()})
				}
				// D18: Rust sorts by public key; Go's map order includes the sorted one.
				sort.SliceStable(ps, func(a, b int) bool { return ps[a].PublicKey < ps[b].PublicKey })
				p.Peers = &ps
			}
			d.People = p
		}
		if r.IntN(2) == 0 {
			l := &stLink{stRole: stRole{OK: r.IntN(2) == 0, Error: str()}, PublicKey: str(), Port: i64()}
			if r.IntN(4) > 0 {
				ps := []stLinkPeer{}
				for n := r.IntN(5); n > 0; n-- {
					ps = append(ps, stLinkPeer{ID: str(), IP: str(), Handshake: optTime(), Rx: i64(), Tx: i64()})
				}
				l.Peers = &ps
			}
			d.Link = l
		}
		now := stRandTime(r)
		if i < 8 {
			now = []stTime{{Unix: 1794045600}, {Unix: 1794045600, Nsec: 999999999}, {Unix: -1, Nsec: 1}, {Unix: 253402300799, Nsec: 999999999},
				{Unix: 253402300800}, {Unix: -62135596800}, {Unix: -62135596801}, {Unix: 1794045600, Offset: 7200}}[i]
		}
		// The Go value.
		gd := status.Doc{Version: d.Version, Mode: d.Mode, Edge: status.Role{OK: d.Edge.OK, Error: d.Edge.Error}}
		if d.Written != nil {
			gd.Written = d.Written.time()
		}
		if d.People != nil {
			p := &status.People{Role: status.Role{OK: d.People.OK, Error: d.People.Error}, PublicKey: d.People.PublicKey,
				Port: int(d.People.Port), Subnet: d.People.Subnet, MTU: int(d.People.MTU)}
			if d.People.Peers != nil {
				p.Peers = []status.Peer{}
				for _, x := range *d.People.Peers {
					p.Peers = append(p.Peers, status.Peer{PublicKey: x.PublicKey, LastHandshake: stTimePtr(x.LastHandshake)})
				}
			}
			gd.People = p
		}
		if d.Link != nil {
			l := &status.Link{Role: status.Role{OK: d.Link.OK, Error: d.Link.Error}, PublicKey: d.Link.PublicKey, Port: int(d.Link.Port)}
			if d.Link.Peers != nil {
				l.Peers = []status.LinkPeer{}
				for _, x := range *d.Link.Peers {
					l.Peers = append(l.Peers, status.LinkPeer{ID: x.ID, IP: x.IP, Handshake: stTimePtr(x.Handshake), Rx: x.Rx, Tx: x.Tx})
				}
			}
			gd.Link = l
		}
		os.Remove(path)
		c := map[string]any{"doc": d, "now": now}
		if err := status.Write(path, gd, now.time()); err != nil {
			c["err"] = err.Error()
		} else {
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			fi, _ := os.Stat(path)
			if fi.Mode().Perm() != 0o640 {
				t.Fatalf("mode %v", fi.Mode())
			}
			c["out"] = string(b)
			readInputs = append(readInputs, b)
		}
		cases = append(cases, c)
	}
	// status.Read: the written files, hand-made ones and mutations.
	for _, s := range []string{"", "{}", "null", `{"version":1}`, `{"version":1,"written":"2026-11-13T10:00:00Z"}`, `{"version":"1"}`, `{"version":1.0}`,
		`{"version":1e0}`, `{"version":1,"written":null}`, `{"version":1,"written":5}`, `{"version":1,"written":"2026-11-13T10:00:00\u005a"}`,
		`{"version":1,"written":"2026-11-13T9:00:00Z"}`, `{"version":1,"written":"2026-11-13T10:00:00,5Z"}`, `{"version":1,"written":"2026-11-13T10:00:00+24:00"}`,
		`{"version":1,"written":"2026-11-13T10:00:00+23:60"}`, `{"version":1,"written":"2026-11-13t10:00:00z"}`, `{"Version":1,"WRITTEN":"2026-11-13T10:00:00Z","Edge":{"Ok":true}}`,
		`{"version":1,"edge":{"ok":1}}`, `{"version":1,"edge":[]}`, `{"version":1,"people":{"ok":true,"error":"x","port":"1"}}`,
		`{"version":1,"people":{"peers":[{"public_key":1}]}}`, `{"version":1,"people":{"peers":null}}`, `{"version":1,"link":{"peers":[{"rx":9223372036854775808}]}}`,
		`{"version":1,"link":{"peers":[{"handshake":"x"}]}}`, `{"version":1,"x":{"y":[1,2,{"z":null}]}}`, `{"version":1} `, `{"version":1}x`, `[{"version":1}]`,
		`{"version":1,"version":"x"}`, `{"version":1,"mode":"\ud800"}`, "{\"version\":1,\"mode\":\"\xff\"}", `{"version":1,"edge":{"ok":true,"OK":false}}`,
		`{"version":-0}`, `{"version":01}`, `{"version":1,"people":{"mtu":1.5}}`, `{"version":1,"written":"0000-01-01T00:00:00Z"}`,
		`{"version":1,"written":"10000-01-01T00:00:00Z"}`, `{"version":1,"written":"2026-11-13T10:00:00.1234567891Z"}`,
	} {
		readInputs = append(readInputs, []byte(s))
	}
	base := readInputs
	for i := 0; i < 300; i++ {
		b := append([]byte{}, base[r.IntN(len(base))]...)
		if len(b) == 0 {
			continue
		}
		switch r.IntN(4) {
		case 0:
			b[r.IntN(len(b))] = `{}[]":,0123456789.-+eEtrufalsn \\x`[r.IntN(34)]
		case 1:
			j := r.IntN(len(b))
			b = append(b[:j], b[j+1:]...)
		case 2:
			b = b[:r.IntN(len(b))]
		default:
			j := r.IntN(len(b))
			b = append(b[:j], append([]byte(`,"version":1`), b[j:]...)...)
		}
		readInputs = append(readInputs, b)
	}
	var reads []map[string]any
	for _, b := range readInputs {
		if err := os.WriteFile(path, b, 0o640); err != nil {
			t.Fatal(err)
		}
		c := map[string]any{}
		if utf8.Valid(b) {
			c["in"] = string(b)
		} else {
			c["in_b64"] = base64.StdEncoding.EncodeToString(b)
		}
		d, err := status.Read(path)
		if err != nil {
			c["err"] = err.Error()
		} else {
			_, off := d.Written.Zone()
			c["doc"] = map[string]any{"version": d.Version, "written": stTime{Unix: d.Written.Unix(), Nsec: d.Written.Nanosecond(), Offset: off},
				"mode": d.Mode, "edge_ok": d.Edge.OK, "edge_error": d.Edge.Error, "people": d.People != nil, "link": d.Link != nil}
		}
		reads = append(reads, c)
	}
	ctx.WriteVectors(t, "status_json", map[string]any{"cases": cases, "read": reads})
}
