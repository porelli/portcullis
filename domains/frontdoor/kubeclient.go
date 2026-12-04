package frontdoor

import (
	"net"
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

// BoundKube is cfg with a bounded dialer (a copy; cfg is unchanged).
func BoundKube(cfg *rest.Config) *rest.Config {
	c := rest.CopyConfig(cfg)
	c.Dial = kubeDialer.DialContext
	return c
}
