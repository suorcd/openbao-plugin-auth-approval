package plugin

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
)

func writeConfig(t *testing.T, b *backend, s logical.Storage, data map[string]interface{}) *logical.Response {
	t.Helper()
	return handle(t, b, s, logical.UpdateOperation, "config", data)
}

func readConfig(t *testing.T, b *backend, s logical.Storage) map[string]interface{} {
	t.Helper()
	resp := handle(t, b, s, logical.ReadOperation, "config", nil)
	if resp == nil {
		t.Fatal("config read = nil, want data")
	}
	return resp.Data
}

func TestSecretNeverInReadResponse(t *testing.T) {
	b, s := testBackend(t)
	writeConfig(t, b, s, map[string]interface{}{
		"notifier_config": map[string]interface{}{
			"ntfy_url":    "https://ntfy.example",
			"ntfy_topic":  "approvals",
			"ntfy_token":  "tk_super_secret",
			"api_secret":  "also_secret",
			"db_password": "hunter2",
		},
	})
	data := readConfig(t, b, s)
	nc, ok := data["notifier_config"].(map[string]interface{})
	if !ok {
		t.Fatalf("notifier_config = %#v", data["notifier_config"])
	}
	for _, leaked := range []string{"tk_super_secret", "also_secret", "hunter2"} {
		for k, v := range nc {
			if str, ok := v.(string); ok && strings.Contains(str, leaked) {
				t.Fatalf("secret %q leaked in read response key %q", leaked, k)
			}
		}
	}
	for _, key := range []string{"ntfy_token_set", "api_secret_set", "db_password_set"} {
		if nc[key] != true {
			t.Fatalf("%s = %#v, want true", key, nc[key])
		}
	}
	if nc["ntfy_url"] != "https://ntfy.example" {
		t.Fatalf("ntfy_url = %#v, want stored value", nc["ntfy_url"])
	}
}

func TestPartialUpdatePreservesSecret(t *testing.T) {
	b, s := testBackend(t)
	writeConfig(t, b, s, map[string]interface{}{
		"notifier_config": map[string]interface{}{"ntfy_url": "https://ntfy.example", "ntfy_topic": "approvals", "ntfy_token": "tk_keep_me"},
	})
	// Change an unrelated field; the secret must survive.
	writeConfig(t, b, s, map[string]interface{}{"token_ttl": 900})
	// Merge a non-secret key; the secret must still survive.
	writeConfig(t, b, s, map[string]interface{}{
		"notifier_config": map[string]interface{}{"ntfy_priority": 5},
	})
	cfg, err := b.loadConfig(context.Background(), s)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.NotifierConfig["ntfy_token"] != "tk_keep_me" {
		t.Fatalf("stored ntfy_token = %#v, want preserved", cfg.NotifierConfig["ntfy_token"])
	}
}

func TestClearFlagRemovesSecret(t *testing.T) {
	b, s := testBackend(t)
	writeConfig(t, b, s, map[string]interface{}{
		"notifier_config": map[string]interface{}{"ntfy_url": "https://ntfy.example", "ntfy_topic": "approvals", "ntfy_token": "tk_remove_me"},
	})
	writeConfig(t, b, s, map[string]interface{}{
		"notifier_config": map[string]interface{}{"clear_ntfy_token": true},
	})
	cfg, err := b.loadConfig(context.Background(), s)
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := cfg.NotifierConfig["ntfy_token"]; exists {
		t.Fatal("ntfy_token still stored after clear flag")
	}
	if _, exists := cfg.NotifierConfig["clear_ntfy_token"]; exists {
		t.Fatal("clear flag itself was stored")
	}
	nc := readConfig(t, b, s)["notifier_config"].(map[string]interface{})
	if _, exists := nc["ntfy_token_set"]; exists {
		t.Fatal("read still reports ntfy_token_set after clear")
	}
}

func TestDeclaredSecretKeyRedacted(t *testing.T) {
	err := RegisterNotifierWithSecrets("fake-secret-test",
		func(deps NotifierDeps) (Notifier, error) { return &fakeNotifier{config: deps.Config}, nil },
		[]string{"signing_material"})
	if err != nil && !strings.Contains(err.Error(), "already registered") {
		t.Fatal(err)
	}
	b, s := testBackend(t)
	writeConfig(t, b, s, map[string]interface{}{
		"notifier_type":   "fake-secret-test",
		"notifier_config": map[string]interface{}{"signing_material": "raw-key-bytes"},
	})
	nc := readConfig(t, b, s)["notifier_config"].(map[string]interface{})
	if _, leaked := nc["signing_material"]; leaked {
		t.Fatal("declared secret key returned in read response")
	}
	if nc["signing_material_set"] != true {
		t.Fatalf("signing_material_set = %#v, want true", nc["signing_material_set"])
	}
}

func TestBadCACertRejectedAtWrite(t *testing.T) {
	b, s := testBackend(t)
	resp := writeConfig(t, b, s, map[string]interface{}{"ca_cert": "not a pem"})
	if resp == nil || !resp.IsError() {
		t.Fatalf("config write with bad ca_cert = %#v, want error response", resp)
	}
}

// testCA makes a private CA and a server certificate for
// 127.0.0.1, returning the CA PEM and a TLS config for httptest.
func testCA(t *testing.T) (string, *tls.Config) {
	t.Helper()
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	caTpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	srvKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	srvTpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTpl, caTpl, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{
		Certificate: [][]byte{srvDER, caDER},
		PrivateKey:  srvKey,
	}
	return string(caPEM), &tls.Config{Certificates: []tls.Certificate{cert}}
}

func TestPrivateCAClientAndDigestRebuild(t *testing.T) {
	caPEM, serverTLS := testCA(t)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = serverTLS
	srv.StartTLS()
	defer srv.Close()

	b, s := testBackend(t)

	// Without ca_cert, the private CA endpoint must fail.
	cfg := &mountConfig{}
	client, err := b.httpClientFor(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Get(srv.URL); err == nil {
		t.Fatal("request to private-CA endpoint succeeded without ca_cert")
	}

	// Configure the CA; the digest changes and the client is
	// rebuilt with the new pool.
	writeConfig(t, b, s, map[string]interface{}{"ca_cert": caPEM})
	stored, err := b.loadConfig(context.Background(), s)
	if err != nil {
		t.Fatal(err)
	}
	client2, err := b.httpClientFor(stored)
	if err != nil {
		t.Fatal(err)
	}
	if client2 == client {
		t.Fatal("client was not rebuilt after ca_cert change")
	}
	resp, err := client2.Get(srv.URL)
	if err != nil {
		t.Fatalf("request with ca_cert configured: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	// Same digest returns the cached client.
	client3, err := b.httpClientFor(stored)
	if err != nil {
		t.Fatal(err)
	}
	if client3 != client2 {
		t.Fatal("same digest did not return cached client")
	}

	// Clean drops the cache, so no stale pool survives reload.
	b.clean(context.Background())
	if b.httpClient != nil {
		t.Fatal("cached client survived Clean")
	}
}

// TestURLChangeClearsStoredSecret covers M2.
// A config write that changes only the notifier URL must
// not send the stored secret to the new URL.
func TestURLChangeClearsStoredSecret(t *testing.T) {
	b, s := testBackend(t)
	writeConfig(t, b, s, map[string]interface{}{
		"notifier_type": "webhook",
		"notifier_config": map[string]interface{}{
			"webhook_url":   "https://old.example/hook",
			"webhook_token": "wh_old_secret",
		},
	})
	writeConfig(t, b, s, map[string]interface{}{
		"notifier_config": map[string]interface{}{
			"webhook_url": "https://new.example/hook",
		},
	})
	cfg, err := b.loadConfig(context.Background(), s)
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := cfg.NotifierConfig["webhook_token"]; exists {
		t.Fatal("stored webhook_token survived a webhook_url change")
	}
	// A write with the same URL keeps the secret.
	writeConfig(t, b, s, map[string]interface{}{
		"notifier_config": map[string]interface{}{"webhook_token": "wh_second"},
	})
	writeConfig(t, b, s, map[string]interface{}{
		"notifier_config": map[string]interface{}{"webhook_url": "https://new.example/hook"},
	})
	cfg, err = b.loadConfig(context.Background(), s)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.NotifierConfig["webhook_token"] != "wh_second" {
		t.Fatalf("same URL cleared the secret: %#v", cfg.NotifierConfig["webhook_token"])
	}
	// A URL change with a new secret in the same write keeps it.
	writeConfig(t, b, s, map[string]interface{}{
		"notifier_config": map[string]interface{}{
			"webhook_url":   "https://third.example/hook",
			"webhook_token": "wh_third",
		},
	})
	cfg, err = b.loadConfig(context.Background(), s)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.NotifierConfig["webhook_token"] != "wh_third" {
		t.Fatalf("same-write secret lost: %#v", cfg.NotifierConfig["webhook_token"])
	}
}
