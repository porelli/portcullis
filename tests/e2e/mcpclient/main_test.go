package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCheckDial(t *testing.T) {
	for _, ok := range []string{"", "127.0.0.1:8080", "[::1]:1", "localhost:65535"} {
		if err := checkDial(ok); err != nil {
			t.Errorf("checkDial(%q) = %v, want nil", ok, err)
		}
	}
	for _, bad := range []string{"127.0.0.1", ":8080", "h:0", "h:65536", "h:x", "h:-1", "a:b:c"} {
		if err := checkDial(bad); err == nil {
			t.Errorf("checkDial(%q) = nil, want an error", bad)
		}
	}
	if _, err := httpClientDial("", "nope"); err == nil {
		t.Error("httpClientDial accepted a bad --dial")
	}
}

// TestDialKeepsHost: every connection goes to --dial, and the URL's host is
// the Host header the server sees.
func TestDialKeepsHost(t *testing.T) {
	var host string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host = r.Host
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")
	hc, err := httpClientDial("", addr)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := hc.Get("http://gitea.example.com/mcp")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "ok" || host != "gitea.example.com" {
		t.Fatalf("answer %q, Host %q; want ok, gitea.example.com", b, host)
	}
}

// TestNoDialUsesTheURL: without --dial the URL's own address is dialled.
func TestNoDialUsesTheURL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "direct")
	}))
	defer srv.Close()
	hc, err := httpClientDial("", "")
	if err != nil {
		t.Fatal(err)
	}
	resp, err := hc.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "direct" {
		t.Fatalf("answer %q", b)
	}
}
