package main

import (
	"context"
	"net"
	"net/url"
	"strconv"
	"time"

	"k8s.io/client-go/rest"
)

// KubeDialTimeout bounds a new connection to the API server (Task 33b,
// k3d runs 46325717522 / 46334026526): a node lost with its API server
// leaves that server in default/kubernetes' endpoints for a while, and a
// connection to it never answers — client-go's default dial waits 30 s,
// past the Lease's 10 s renew deadline, so the leader stood down and
// restarted. With the chart's HTTP2_READ_IDLE_TIMEOUT_SECONDS /
// HTTP2_PING_TIMEOUT_SECONDS an open connection to it is dropped within
// seconds too, and the next request dials another server.
const KubeDialTimeout = 3 * time.Second

// kubeDialer: the API server dialer, bounded by KubeDialTimeout (its
// Timeout is asserted: final review M8).
var kubeDialer = &net.Dialer{Timeout: KubeDialTimeout, KeepAlive: 5 * time.Second}

// boundKube is cfg with a bounded dialer (a copy; cfg is unchanged).
func boundKube(cfg *rest.Config) *rest.Config {
	c := rest.CopyConfig(cfg)
	c.Dial = kubeDialer.DialContext
	return c
}

// localDialTimeout bounds the dial of this node's own API server before
// the Service is dialled instead: short, so a local API server that is
// down leaves the Service most of the Lease's 10 s renew deadline.
const localDialTimeout = time.Second

// boundKubeLocal is BoundKube whose connections to the configured API
// server (cfg.Host) go to local, this node's own API server, first
// (a copy of domains/frontdoor's, HA follow-ups 2, item 3; for nodeadm HA
// follow-ups 3, k3d 47544105830: through the kubernetes Service a renewal
// landed on an API server lost with another node, nodeadm lost its Lease,
// and its restart waited ~90 s for a new node-nodeadm certificate, the
// front door without a snapshot meanwhile). nodeadm runs only on servers
// (nodeSelector control-plane), each with an API server. Only when that dial fails is the Service dialled;
// TLS is unchanged (the API servers share one certificate naming the
// Service address). Any other address is dialled as asked. local "" =
// BoundKube.
func boundKubeLocal(cfg *rest.Config, local string) *rest.Config {
	c := boundKube(cfg)
	if local == "" {
		return c
	}
	u, err := url.Parse(cfg.Host)
	if err != nil || u.Host == "" {
		return c
	}
	api := u.Host
	if u.Port() == "" {
		api = net.JoinHostPort(u.Hostname(), "443")
	}
	c.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == api {
			lc, cancel := context.WithTimeout(ctx, localDialTimeout)
			conn, err := kubeDialer.DialContext(lc, network, local)
			cancel()
			if err == nil {
				return conn, nil
			}
		}
		return kubeDialer.DialContext(ctx, network, addr)
	}
	return c
}

// localAPIAddr is this node's API server address: hostIP (the pod's
// status.hostIP, the node's mesh address its API server binds to) and
// port (empty: 6443), "" unless hostIP is an IPv4 address and port valid.
func localAPIAddr(hostIP, port string) string {
	ip := net.ParseIP(hostIP)
	if ip == nil || ip.To4() == nil {
		return ""
	}
	if port == "" {
		port = "6443"
	}
	if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
		return ""
	}
	return net.JoinHostPort(ip.String(), port)
}
