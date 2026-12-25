package plugin

import (
	"bytes"
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	hclog "github.com/hashicorp/go-hclog"
	"github.com/openbao/openbao/sdk/v2/helper/logging"
	"github.com/openbao/openbao/sdk/v2/logical"
)

type safeBuffer struct {
	mu sync.Mutex
	bytes.Buffer
}

func (b *safeBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.Buffer.Write(p)
}

func (b *safeBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.Buffer.String()
}

func testBackendWithSafeLog(t *testing.T) (*backend, logical.Storage, *safeBuffer) {
	t.Helper()
	logBuf := &safeBuffer{}
	b := newBackend()
	storage := &logical.InmemStorage{}
	conf := &logical.BackendConfig{
		StorageView: storage,
		Logger:      logging.NewVaultLoggerWithWriter(logBuf, hclog.Trace),
	}
	if err := b.Setup(context.Background(), conf); err != nil {
		t.Fatalf("setup: %v", err)
	}
	return b, storage, logBuf
}

func handleFrom(t *testing.T, b *backend, s logical.Storage, op logical.Operation, path, addr string, data map[string]interface{}) *logical.Response {
	t.Helper()
	resp, err := b.HandleRequest(context.Background(), &logical.Request{
		Operation: op, Path: path, Data: data, Storage: s,
		Connection: &logical.Connection{RemoteAddr: addr},
	})
	if err != nil {
		t.Fatalf("%s %s: %v", op, path, err)
	}
	return resp
}

// TestAuditLogsRequestDecisionAndExpiry covers M12.
// Each state change logs one structured line with its source.
func TestAuditLogsRequestDecisionAndExpiry(t *testing.T) {
	b, s, logBuf := testBackendWithSafeLog(t)
	defer b.clean(context.Background())
	fake := registerRecording(t, "fake-audit-log")
	configureFake(t, b, s, "fake-audit-log", 30)
	out := startLoginDataWithAddr(b, s, "10.0.0.9:1234", map[string]interface{}{
		"agent_id": "agent-1", "reason": "x",
	})
	req := waitCalled(t, fake)
	deadline := time.Now().Add(5 * time.Second)
	for {
		logText := logBuf.String()
		if strings.Contains(logText, "event=request") &&
			strings.Contains(logText, "source_addr=10.0.0.9") &&
			strings.Contains(logText, "request_id="+req.RequestID) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("request log missing fields:\n%s", logText)
		}
		time.Sleep(5 * time.Millisecond)
	}
	handleFrom(t, b, s, logical.UpdateOperation, "callback", "10.0.0.50:9999",
		map[string]interface{}{
			"request_id": req.RequestID, "action": "approve",
			"action_token": req.ApproveBody["action_token"],
		})
	select {
	case got := <-out:
		if got.resp == nil || got.resp.Auth == nil {
			t.Fatalf("login = %#v, want token", got.resp)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("login did not return")
	}
	logText := logBuf.String()
	if !strings.Contains(logText, "event=decision") ||
		!strings.Contains(logText, "action=approve") ||
		!strings.Contains(logText, "source_addr=10.0.0.50") {
		t.Fatalf("decision log missing fields:\n%s", logText)
	}
	if n := countLogLines(logText, "event=request"); n != 1 {
		t.Fatalf("request log lines = %d, want 1:\n%s", n, logText)
	}
	if n := countLogLines(logText, "event=decision"); n != 1 {
		t.Fatalf("decision log lines = %d, want 1:\n%s", n, logText)
	}
	// Deny from a second callback address.
	out = startLoginDataWithAddr(b, s, "10.0.0.9:1235", map[string]interface{}{
		"agent_id": "agent-1", "reason": "x",
	})
	req = waitCalled(t, fake)
	handleFrom(t, b, s, logical.UpdateOperation, "callback", "10.0.0.51:9999",
		map[string]interface{}{
			"request_id": req.RequestID, "action": "deny",
			"action_token": req.DenyBody["action_token"],
		})
	<-out
	logText = logBuf.String()
	if !strings.Contains(logText, "action=deny") ||
		!strings.Contains(logText, "source_addr=10.0.0.51") {
		t.Fatalf("deny log missing fields:\n%s", logText)
	}
	// Async expiry logs one line with the request source.
	configureFake(t, b, s, "fake-audit-log", 1)
	resp := handleFrom(t, b, s, logical.UpdateOperation, "login", "10.0.0.9:1236",
		map[string]interface{}{
			"agent_id": "agent-1", "reason": "x", "async": true,
		})
	id := resp.Data["request_id"].(string)
	waitCalled(t, fake)
	deadline = time.Now().Add(5 * time.Second)
	for {
		logText = logBuf.String()
		if strings.Contains(logText, "event=expiry") &&
			strings.Contains(logText, "request_id="+id) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("expiry log missing:\n%s", logText)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !strings.Contains(logBuf.String(), "source_addr=10.0.0.9") {
		t.Fatalf("expiry log lacks source address:\n%s", logBuf.String())
	}
}

func startLoginDataWithAddr(b *backend, s logical.Storage, addr string, data map[string]interface{}) chan loginResult {
	out := make(chan loginResult, 1)
	go func() {
		resp, err := b.HandleRequest(context.Background(), &logical.Request{
			Operation: logical.UpdateOperation, Path: "login", MountPoint: "auth/approval/",
			Data: data, Storage: s, Connection: &logical.Connection{RemoteAddr: addr},
		})
		out <- loginResult{resp: resp, err: err}
	}()
	return out
}

func countLogLines(text, needle string) int {
	count := 0
	for _, line := range strings.Split(text, "\n") {
		if strings.Contains(line, needle) {
			count++
		}
	}
	return count
}
