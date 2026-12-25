package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestMinionJobSpecBounds(t *testing.T) {
	spec := minionJobSpec(minionRequest{
		Agent: "bot-1", Handle: "abc123", Scope: "read",
		Image:      "registry.example.invalid/minion@sha256:deadbeef",
		SecretName: "minion-abc123", DeadlineSeconds: 120,
		Namespace: "agents",
	})
	raw, _ := json.Marshal(spec)
	text := string(raw)
	for _, want := range []string{
		`"kind":"Job"`, `"activeDeadlineSeconds":120`,
		`"ttlSecondsAfterFinished":60`, `"backoffLimit":0`,
		`"automountServiceAccountToken":false`,
		`"bao-approval-agent":"bot-1"`,
		`"bao-approval-handle":"abc123"`,
		`"secretName":"minion-abc123"`,
		`"mountPath":"/run/secrets/minion"`,
		`"cpu":"250m"`, `"memory":"128Mi"`,
		`"allowPrivilegeEscalation":false`,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("job spec missing %s: %s", want, text)
		}
	}
	// No token value rides in the spec. The token goes
	// in a short-lived secret the master creates.
	if strings.Contains(text, "client_token") {
		t.Fatalf("job spec carries token field: %s", text)
	}
}

func TestInProcessExecutorIsDefault(t *testing.T) {
	srv, _ := testServer(t)
	if _, ok := srv.executor.(*inProcessExecutor); !ok {
		t.Fatalf("default executor is %T, want in-process", srv.executor)
	}
}
