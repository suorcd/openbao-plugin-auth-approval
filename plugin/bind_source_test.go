package plugin

import (
	"strings"
	"testing"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
)

func TestMountBindToSourceSetsBoundCIDRs(t *testing.T) {
	for _, tc := range []struct {
		name     string
		addr     string
		wantCIDR string
	}{
		{"ipv4", "10.0.0.9:1234", "10.0.0.9"},
		{"ipv6", "[fd00::1]:1234", "fd00::1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, s := testBackend(t)
			defer b.clean(t.Context())
			fake := registerRecording(t, "fake-bind-"+tc.name)
			configureFake(t, b, s, "fake-bind-"+tc.name, 30)
			handle(t, b, s, logical.UpdateOperation, "config", map[string]interface{}{
				"bind_to_source": true,
			})
			out := startLoginDataWithAddr(b, s, tc.addr, map[string]interface{}{
				"agent_id": "agent-1", "reason": "x",
			})
			req := waitCalled(t, fake)
			handleFrom(t, b, s, logical.UpdateOperation, "callback", "10.0.0.50:9999",
				map[string]interface{}{
					"request_id": req.RequestID, "action": "approve",
					"action_token": req.ApproveBody["action_token"],
				})
			select {
			case got := <-out:
				if got.resp == nil || got.resp.Auth == nil {
					t.Fatalf("login = %#v, want auth", got.resp)
				}
				if len(got.resp.Auth.BoundCIDRs) != 1 ||
					!strings.Contains(got.resp.Auth.BoundCIDRs[0].String(), tc.wantCIDR) {
					t.Fatalf("BoundCIDRs = %#v, want %s",
						got.resp.Auth.BoundCIDRs, tc.wantCIDR)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("login did not return")
			}
		})
	}
}

func TestScopeBindToSourceSetsBoundCIDRs(t *testing.T) {
	b, s := testBackend(t)
	defer b.clean(t.Context())
	fake := registerRecording(t, "fake-bind-scope")
	configureFake(t, b, s, "fake-bind-scope", 30)
	enrollScopeAgent(t, b, s)
	resp := handle(t, b, s, logical.UpdateOperation, "scopes/deploy", map[string]interface{}{
		"title": "Deploy", "policies": []string{"deploy-prod"},
		"bind_to_source": true,
	})
	if resp == nil || resp.IsError() {
		t.Fatalf("create scope: %#v", resp)
	}
	resp = handle(t, b, s, logical.ReadOperation, "scopes/deploy", nil)
	if resp == nil || resp.Data["bind_to_source"] != true {
		t.Fatalf("read scope bind_to_source = %#v, want true", resp)
	}
	out := startLoginDataWithAddr(b, s, "[fd00::2]:1234", map[string]interface{}{
		"agent_id": "bot-1", "reason": "x", "scope": "deploy",
		"agent_token": "s3cret-enrollment-value",
	})
	req := waitCalled(t, fake)
	handleFrom(t, b, s, logical.UpdateOperation, "callback", "[fd00::9]:9999",
		map[string]interface{}{
			"request_id": req.RequestID, "action": "approve",
			"action_token": req.ApproveBody["action_token"],
		})
	select {
	case got := <-out:
		if got.resp == nil || got.resp.Auth == nil {
			t.Fatalf("login = %#v, want auth", got.resp)
		}
		if len(got.resp.Auth.BoundCIDRs) != 1 ||
			!strings.Contains(got.resp.Auth.BoundCIDRs[0].String(), "fd00::2") {
			t.Fatalf("BoundCIDRs = %#v, want fd00::2",
				got.resp.Auth.BoundCIDRs)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("login did not return")
	}
}

func TestBindToSourceRequiresSourceAddress(t *testing.T) {
	b, s := testBackend(t)
	fake := registerRecording(t, "fake-bind-nosource")
	configureFake(t, b, s, "fake-bind-nosource", 30)
	handle(t, b, s, logical.UpdateOperation, "config", map[string]interface{}{
		"bind_to_source": true,
	})
	resp := handle(t, b, s, logical.UpdateOperation, "login", map[string]interface{}{
		"agent_id": "agent-1", "reason": "x", "async": true,
	})
	if resp == nil || !resp.IsError() {
		t.Fatalf("login without source = %#v, want error", resp)
	}
	if fake.count() != 0 {
		t.Fatalf("notifier called %d times, want 0", fake.count())
	}
}
