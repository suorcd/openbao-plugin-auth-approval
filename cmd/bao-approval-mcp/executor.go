package main

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// executor spends one approved token for one bounded
// operation. The alpha executor runs in this process.
// The target executor runs a short-lived minion Job.
// A minion is one Kubernetes Job per request. It dies
// with the token and its filesystem. See deploy docs.
type executor interface {
	ReadSecret(token, path string) (map[string]interface{}, error)
}

// inProcessExecutor is the alpha executor. It reads the
// secret in the master process.
type inProcessExecutor struct {
	srv *server
}

func (e *inProcessExecutor) ReadSecret(token, path string) (map[string]interface{}, error) {
	resp, err := e.srv.baoDo(http.MethodGet, path, token, nil)
	if err != nil {
		return nil, err
	}
	data, _ := resp["data"].(map[string]interface{})
	return data, nil
}

// minionRequest names one minion Job. It holds no
// token value. The master creates a short-lived secret
// for the token. The Job mounts that secret read-only.
type minionRequest struct {
	Agent           string
	Handle          string
	Scope           string
	Type            string
	Image           string
	SecretName      string
	Namespace       string
	DeadlineSeconds int64
	CPULimit        string
	MemoryLimit     string
}

// minionType is one catalog entry. The master selects
// it. The agent cannot choose an image. Known types:
// ssh, kubectl, git, kv-read, priv-command.
type minionType struct {
	Image           string `json:"image"`
	DeadlineSeconds int64  `json:"deadline_seconds"`
	CPULimit        string `json:"cpu_limit"`
	MemoryLimit     string `json:"memory_limit"`
}

// minionConfig maps each scope to exactly one type.
type minionConfig struct {
	Namespace  string                `json:"namespace"`
	Catalog    map[string]minionType `json:"catalog"`
	ScopeTypes map[string]string     `json:"scope_types"`
}

var knownMinionTypes = map[string]bool{
	"ssh": true, "kubectl": true, "git": true,
	"kv-read": true, "priv-command": true,
}

// minionForScope resolves one scope to its one type.
// Unknown scope, unknown type, and unpinned image all
// refuse. Images must pin a sha256 digest.
func (c *config) minionForScope(scope string) (string, minionType, error) {
	typ, ok := c.Minions.ScopeTypes[scope]
	if !ok {
		return "", minionType{}, fmt.Errorf("scope %q has no minion type", scope)
	}
	if !knownMinionTypes[typ] {
		return "", minionType{}, fmt.Errorf("unknown minion type %q", typ)
	}
	mt, ok := c.Minions.Catalog[typ]
	if !ok {
		return "", minionType{}, fmt.Errorf("minion type %q is not in the catalog", typ)
	}
	if !strings.Contains(mt.Image, "@sha256:") {
		return "", minionType{}, errors.New("minion image must pin a sha256 digest")
	}
	return typ, mt, nil
}

// minionJobSpec builds the Job manifest for one minion.
// It needs no Kubernetes client library. The master
// sends this JSON to the Kubernetes API. Live cluster
// behavior is unverified. Treat it as a template.
func minionJobSpec(r minionRequest) map[string]interface{} {
	deadline := r.DeadlineSeconds
	if deadline <= 0 || deadline > 600 {
		deadline = 120
	}
	cpu, mem := r.CPULimit, r.MemoryLimit
	if cpu == "" {
		cpu = "250m"
	}
	if mem == "" {
		mem = "128Mi"
	}
	labels := map[string]interface{}{
		"app":                      "bao-approval-minion",
		"bao-approval-agent":       r.Agent,
		"bao-approval-handle":      r.Handle,
		"bao-approval-scope":       r.Scope,
		"bao-approval-minion-type": r.Type,
	}
	return map[string]interface{}{
		"apiVersion": "batch/v1",
		"kind":       "Job",
		"metadata": map[string]interface{}{
			"name":      "bao-minion-" + r.Handle,
			"namespace": r.Namespace,
			"labels":    labels,
		},
		"spec": map[string]interface{}{
			"activeDeadlineSeconds":   deadline,
			"ttlSecondsAfterFinished": 60,
			"backoffLimit":            0,
			"template": map[string]interface{}{
				"metadata": map[string]interface{}{"labels": labels},
				"spec": map[string]interface{}{
					"restartPolicy":                "Never",
					"automountServiceAccountToken": false,
					"securityContext": map[string]interface{}{
						"runAsNonRoot": true,
						"runAsUser":    65534,
						"fsGroup":      65534,
						"seccompProfile": map[string]interface{}{
							"type": "RuntimeDefault",
						},
					},
					"containers": []map[string]interface{}{{
						"name":  "minion",
						"image": r.Image,
						"resources": map[string]interface{}{
							"requests": map[string]interface{}{
								"cpu": "50m", "memory": "64Mi",
							},
							"limits": map[string]interface{}{
								"cpu": cpu, "memory": mem,
							},
						},
						"securityContext": map[string]interface{}{
							"allowPrivilegeEscalation": false,
							"readOnlyRootFilesystem":   true,
							"capabilities": map[string]interface{}{
								"drop": []string{"ALL"},
							},
						},
						"volumeMounts": []map[string]interface{}{{
							"name":      "token",
							"mountPath": "/run/secrets/minion",
							"readOnly":  true,
						}},
					}},
					"volumes": []map[string]interface{}{{
						"name": "token",
						"secret": map[string]interface{}{
							"secretName":  r.SecretName,
							"defaultMode": 0o440,
						},
					}},
				},
			},
		},
	}
}
