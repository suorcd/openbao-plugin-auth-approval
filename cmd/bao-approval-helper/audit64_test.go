package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// F-1: kubernetes creds is POST only. The namespace goes
// in the body. Role and namespace go in claims.
func TestKubectlCredentialPostsNamespaceAndClaims(t *testing.T) {
	var gotMethod string
	var gotBody map[string]interface{}
	var gotClaims map[string]interface{}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/auth/approval/login", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]interface{}
		_ = json.NewDecoder(r.Body).Decode(&body)
		gotClaims, _ = body["claims"].(map[string]interface{})
		_, _ = w.Write([]byte(`{"auth":{"client_token":"s.approved"}}`))
	})
	mux.HandleFunc("/v1/kubernetes/creds/deploy", func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		_, _ = w.Write([]byte(`{"lease_duration":600,"data":{"service_account_token":"k8s-token"}}`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	c, err := newClient(testConfig(t, srv.URL))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.kubectlCredential("k8s-deploy", "deploy", "prod"); err != nil {
		t.Fatal(err)
	}
	if gotMethod != http.MethodPost {
		t.Fatalf("method = %s, want POST", gotMethod)
	}
	if gotBody["kubernetes_namespace"] != "prod" {
		t.Fatalf("body = %v, want kubernetes_namespace prod", gotBody)
	}
	if gotClaims["role"] != "deploy" || gotClaims["k8s_namespace"] != "prod" {
		t.Fatalf("claims = %v, want role and k8s_namespace", gotClaims)
	}
}

func TestSplitSubcommandSkipsNamespaceValue(t *testing.T) {
	_, rest := splitSubcommand([]string{"-namespace", "kubectl", "kubectl"})
	if len(rest) == 0 || rest[0] != "kubectl" || len(rest) != 1 {
		t.Fatalf("rest = %v, want [kubectl]", rest)
	}
}
