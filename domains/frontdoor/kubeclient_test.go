package frontdoor

import (
	"context"
	"net"
	"testing"
	"time"

	"k8s.io/client-go/rest"
)

// A connection to an address that never answers gives up within
// KubeDialTimeout (plus scheduling), never client-go's 30 s.
func TestBoundKubeDialGivesUp(t *testing.T) {
	base := &rest.Config{Host: "https://192.0.2.1:6443"}
	c := BoundKube(base)
	if base.Dial != nil {
		t.Fatal("the input config was changed")
	}
	if c.Dial == nil {
		t.Fatal("no bounded dialer")
	}
	// The bound itself (final review M8: a runner without a route to
	// TEST-NET-1 fails the dial below at once, which tests nothing).
	if kubeDialer.Timeout != KubeDialTimeout || KubeDialTimeout > 5*time.Second {
		t.Fatalf("the dialer's timeout is %s (want KubeDialTimeout, %s)", kubeDialer.Timeout, KubeDialTimeout)
	}
	t0 := time.Now()
	conn, err := c.Dial(context.Background(), "tcp", "192.0.2.1:6443") // TEST-NET-1: never answers
	if err == nil {
		conn.Close()
		t.Skip("this network answers TEST-NET-1")
	}
	if d := time.Since(t0); d > KubeDialTimeout+2*time.Second {
		t.Fatalf("the dial gave up after %s (want ≤ %s)", d, KubeDialTimeout)
	}
}

// The config's dialer is kubeDialer: a 1 ns bound on it makes the
// config's dial of a live listener time out.
func TestBoundKubeUsesTheBoundedDialer(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c := BoundKube(&rest.Config{Host: "https://" + l.Addr().String()})
	saved := kubeDialer.Timeout
	kubeDialer.Timeout = time.Nanosecond
	defer func() { kubeDialer.Timeout = saved }()
	conn, err := c.Dial(context.Background(), "tcp", l.Addr().String())
	if err == nil {
		conn.Close()
		t.Fatal("the config's dial isn't kubeDialer's (a 1 ns bound didn't apply)")
	}
}

// TestBoundKubeLocalFirst (HA follow-ups 2, item 3; k3d 46890274408: the
// front door lost its Lease when nodeadm's node — a server — was cut,
// its renewals going through the kubernetes Service to the cut server's
// API server): a connection to the configured API server goes to this
// node's own API server first, and to the Service only when that dial
// fails; any other address is dialled as asked.
func TestBoundKubeLocalFirst(t *testing.T) {
	listen := func() (net.Listener, chan string) {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		got := make(chan string, 8)
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				got <- l.Addr().String()
				c.Close()
			}
		}()
		return l, got
	}
	svc, svcGot := listen()
	local, localGot := listen()
	other, otherGot := listen()
	c := BoundKubeLocal(&rest.Config{Host: "https://" + svc.Addr().String()}, local.Addr().String())
	which := func(addr string, want chan string, name string) {
		t.Helper()
		conn, err := c.Dial(context.Background(), "tcp", addr)
		if err != nil {
			t.Fatalf("dial %s: %v", addr, err)
		}
		conn.Close()
		select {
		case <-want:
		case <-time.After(2 * time.Second):
			t.Fatalf("the dial of %s didn't reach %s", addr, name)
		}
	}
	which(svc.Addr().String(), localGot, "this node's API server")
	which(other.Addr().String(), otherGot, "the address asked")
	select {
	case a := <-svcGot:
		t.Fatalf("the Service (%s) was dialled although this node's API server answered", a)
	default:
	}
	// This node's API server down (refused): the Service.
	local.Close()
	which(svc.Addr().String(), svcGot, "the Service")
	// No local address known: as BoundKube.
	if c := BoundKubeLocal(&rest.Config{Host: "https://" + svc.Addr().String()}, ""); c.Dial == nil {
		t.Fatal("no bounded dialer without a local address")
	}
	if LocalDialTimeout > 2*time.Second {
		t.Fatalf("LocalDialTimeout %s: a dead local server must leave the Service time inside the renew deadline", LocalDialTimeout)
	}
}

// TestLocalAPIAddr: HOST_IP and the port make the local address; anything
// that isn't an IPv4 address gives none.
func TestLocalAPIAddr(t *testing.T) {
	for in, want := range map[[2]string]string{
		{"10.215.0.2", ""}: "10.215.0.2:6443", {"10.215.0.2", "6444"}: "10.215.0.2:6444",
		{"", ""}: "", {"fe80::1", ""}: "", {"node-1", ""}: "", {"10.215.0.2", "x"}: "", {"10.215.0.2", "70000"}: "",
	} {
		if got := LocalAPIAddr(in[0], in[1]); got != want {
			t.Errorf("LocalAPIAddr(%q, %q) = %q, want %q", in[0], in[1], got, want)
		}
	}
}
