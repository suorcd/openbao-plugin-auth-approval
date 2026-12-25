package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// TestKubectlRejectsUnsafeRoleAndNamespace covers #150.
func TestKubectlRejectsUnsafeRoleAndNamespace(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
	defer srv.Close()
	c, err := newClient(testConfig(t, srv.URL))
	if err != nil {
		t.Fatal(err)
	}
	badRoles := []string{
		"", "deploy#x", "deploy?x", "../deploy", "deploy/other",
		"deploy x", "deploy\nx", "..", "a..b", strings.Repeat("a", 129),
	}
	for _, role := range badRoles {
		if _, err := c.kubectlCredential("k8s-deploy", role, ""); err == nil {
			t.Fatalf("unsafe role %q accepted", role)
		}
	}
	badNamespaces := []string{
		"../prod", "prod#x", "prod/other", "Prod", "a b",
		"prod\n", "-prod", "prod-", strings.Repeat("a", 64),
	}
	for _, namespace := range badNamespaces {
		if _, err := c.kubectlCredential("k8s-deploy", "deploy", namespace); err == nil {
			t.Fatalf("unsafe namespace %q accepted", namespace)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("helper sent %d requests for unsafe inputs", hits.Load())
	}
}
