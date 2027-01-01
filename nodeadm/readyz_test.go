package main

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// TestReadyzFollowsTheInternalListener: 503 until the internal listener
// accepts, 200 after (the readiness probe, flaky-tests row 6).
func TestReadyzFollowsTheInternalListener(t *testing.T) {
	var up atomic.Bool
	h := readyz(&up)
	for _, c := range []struct {
		up   bool
		want int
	}{{false, http.StatusServiceUnavailable}, {true, http.StatusOK}} {
		up.Store(c.up)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/readyz", nil))
		if w.Code != c.want {
			t.Errorf("up %v: HTTP %d, want %d", c.up, w.Code, c.want)
		}
	}
}
