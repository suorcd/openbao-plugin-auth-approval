package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type delayedPollBao struct {
	mu          sync.Mutex
	pollCalls   atomic.Int32
	pollStarted chan struct{}
	releasePoll chan struct{}
	startOnce   sync.Once
	releaseOnce sync.Once
	status      string
}

func (d *delayedPollBao) release() {
	d.releaseOnce.Do(func() { close(d.releasePoll) })
}

func (d *delayedPollBao) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/auth/approval/login", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"data": map[string]interface{}{
				"request_id": "req-1", "poll_token": "poll-secret",
				"status": "pending", "expires_in_seconds": 45,
			},
		})
	})
	mux.HandleFunc("/v1/auth/approval/poll", func(w http.ResponseWriter, r *http.Request) {
		call := d.pollCalls.Add(1)
		if call == 1 {
			d.startOnce.Do(func() { close(d.pollStarted) })
			<-d.releasePoll
		}
		status := d.status
		if status == "" {
			status = "approved"
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"data": map[string]interface{}{"status": status},
			"auth": map[string]interface{}{"client_token": "issued-token-secret"},
		})
	})
	return mux
}

func newDelayedServer(t *testing.T) (*server, *delayedPollBao) {
	t.Helper()
	bao := &delayedPollBao{
		pollStarted: make(chan struct{}),
		releasePoll: make(chan struct{}),
	}
	baoServer := httptest.NewServer(bao.handler())
	t.Cleanup(baoServer.Close)
	tok := filepath.Join(t.TempDir(), "a.token")
	if err := os.WriteFile(tok, []byte("enroll-a"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config{
		BaoAddr: baoServer.URL, Mount: "auth/approval",
		Agents: []agentConfig{{
			Name:                "bot-a",
			CredentialSHA256:    hashHex("cred-a"),
			EnrollmentTokenFile: tok,
			AllowedScopes:       []string{"read"},
			AllowedPaths:        map[string][]string{"read": {"secret/data/app"}},
			MaxConcurrent:       2,
			RatePerMinute:       60,
		}},
	}
	srv, err := newServer(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	return srv, bao
}

// TestPollAllowsOneInFlightPerHandle covers M8.
// A second poll while one is in flight must not run.
func TestPollAllowsOneInFlightPerHandle(t *testing.T) {
	srv, bao := newDelayedServer(t)
	defer bao.release()
	res := toolCall(t, srv, "cred-a", "request_approval", map[string]interface{}{
		"scope": "read", "reason": "x", "path": "secret/data/app",
	})
	handle := structured(t, res)["handle"].(string)
	first := make(chan map[string]interface{}, 1)
	go func() {
		first <- toolCall(t, srv, "cred-a", "poll_approval", map[string]interface{}{
			"handle": handle,
		})
	}()
	select {
	case <-bao.pollStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("first poll did not start")
	}
	res = toolCall(t, srv, "cred-a", "poll_approval", map[string]interface{}{
		"handle": handle,
	})
	if res["isError"] != true {
		t.Fatalf("second poll in flight allowed: %v", res)
	}
	if got := bao.pollCalls.Load(); got != 1 {
		t.Fatalf("poll calls = %d, want 1", got)
	}
	bao.release()
	select {
	case res = <-first:
		if structured(t, res)["status"] != "approved" {
			t.Fatalf("first poll = %v, want approved", res)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("first poll did not return")
	}
	ag := srv.agents["bot-a"]
	ag.mu.Lock()
	pending := ag.pending
	ag.mu.Unlock()
	if pending != 0 {
		t.Fatalf("pending = %d after terminal poll, want 0", pending)
	}
}

// TestPollDoesNotOverwriteExpiredHandle covers M8.
// An expiry during an in-flight poll must stay expired.
func TestPollDoesNotOverwriteExpiredHandle(t *testing.T) {
	srv, bao := newDelayedServer(t)
	defer bao.release()
	var baseNanos atomic.Int64
	baseNanos.Store(time.Now().UnixNano())
	srv.now = func() time.Time { return time.Unix(0, baseNanos.Load()) }
	res := toolCall(t, srv, "cred-a", "request_approval", map[string]interface{}{
		"scope": "read", "reason": "x", "path": "secret/data/app",
	})
	handle := structured(t, res)["handle"].(string)
	first := make(chan map[string]interface{}, 1)
	go func() {
		first <- toolCall(t, srv, "cred-a", "poll_approval", map[string]interface{}{
			"handle": handle,
		})
	}()
	select {
	case <-bao.pollStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("poll did not start")
	}
	baseNanos.Store(time.Now().Add(48*time.Second + handleCollectGrace).UnixNano())
	srv.expireHandles(srv.now())
	bao.release()
	select {
	case res = <-first:
		status := structured(t, res)["status"]
		if status != "expired" {
			t.Fatalf("poll status = %v, want expired", status)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("poll did not return")
	}
	srv.mu.Lock()
	e := srv.handles[handle]
	status, token := e.status, e.token
	srv.mu.Unlock()
	if status != "expired" || token != "" {
		t.Fatalf("handle status=%q token=%q, want expired with no token", status, token)
	}
	ag := srv.agents["bot-a"]
	ag.mu.Lock()
	pending := ag.pending
	ag.mu.Unlock()
	if pending != 0 {
		t.Fatalf("pending = %d after expired handle, want 0", pending)
	}
}
