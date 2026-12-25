package main

import (
	"net/http"
	"testing"
	"time"
)

// TestHTTPServerHasTimeouts covers #156.
func TestHTTPServerHasTimeouts(t *testing.T) {
	srv := newHTTPServer(&config{}, http.NewServeMux())
	if srv.ReadHeaderTimeout <= 0 || srv.ReadTimeout <= 0 ||
		srv.WriteTimeout <= 0 || srv.IdleTimeout <= 0 {
		t.Fatalf("missing server timeouts: %#v", srv)
	}
	if srv.ReadTimeout < 30*time.Second || srv.WriteTimeout < 30*time.Second {
		t.Fatalf("timeouts too short: read=%v write=%v",
			srv.ReadTimeout, srv.WriteTimeout)
	}
	if srv.Addr != "127.0.0.1:8471" {
		t.Fatalf("default Addr = %q", srv.Addr)
	}
}
