package plugin

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"time"
)

// outboundTimeout bounds one notifier delivery attempt. Push
// delivery must never hold a login open by itself.
const outboundTimeout = 10 * time.Second

// cachedClient is the config-derived outbound HTTP client,
// keyed by a digest of the transport config. A config change
// that alters the digest rebuilds the client, so a stale CA
// pool cannot survive a rotation (#14).
type cachedClient struct {
	digest string
	client *http.Client
}

func transportDigest(cfg *mountConfig) string {
	h := sha256.New()
	h.Write([]byte(cfg.CACert))
	h.Write([]byte{0})
	h.Write([]byte(cfg.TLSServerName))
	return hex.EncodeToString(h.Sum(nil))
}

// buildHTTPClient constructs the outbound client from config:
// system roots plus the optional custom CA bundle, TLS 1.2
// minimum, optional server name override, bounded timeouts.
// Providers stay stateless payload builders on top of it.
func buildHTTPClient(cfg *mountConfig) (*http.Client, error) {
	tlsConfig := &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: cfg.TLSServerName,
	}
	if cfg.CACert != "" {
		pool, err := x509.SystemCertPool()
		if err != nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM([]byte(cfg.CACert)) {
			return nil, fmt.Errorf("ca_cert is not a valid PEM certificate bundle")
		}
		tlsConfig.RootCAs = pool
	}
	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout: 5 * time.Second,
		}).DialContext,
		TLSClientConfig:       tlsConfig,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: outboundTimeout,
		IdleConnTimeout:       30 * time.Second,
		MaxIdleConnsPerHost:   2,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   outboundTimeout,
		// Never follow a redirect. A redirect can send the
		// capability token body to another address.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

// httpClientFor returns the cached client for this config,
// rebuilding it when the transport digest changed.
func (b *backend) httpClientFor(cfg *mountConfig) (*http.Client, error) {
	digest := transportDigest(cfg)
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.httpClient != nil && b.httpClient.digest == digest {
		return b.httpClient.client, nil
	}
	client, err := buildHTTPClient(cfg)
	if err != nil {
		return nil, err
	}
	if b.httpClient != nil && b.httpClient.client != nil {
		// Close idle sockets on the old client. A stale
		// CA pool must not keep a live connection.
		b.httpClient.client.CloseIdleConnections()
	}
	b.httpClient = &cachedClient{digest: digest, client: client}
	return client, nil
}

// clearHTTPClient drops the cached client. Called on config
// write, config invalidation, and backend Clean, so no stale
// CA pool survives a change or a reload.
func (b *backend) clearHTTPClient() {
	b.mu.Lock()
	old := b.httpClient
	b.httpClient = nil
	b.mu.Unlock()
	if old != nil && old.client != nil {
		old.client.CloseIdleConnections()
	}
}

// newNotifier constructs the configured provider with the
// cached outbound client.
func (b *backend) newNotifier(cfg *mountConfig) (Notifier, error) {
	client, err := b.httpClientFor(cfg)
	if err != nil {
		return nil, err
	}
	return NewNotifier(cfg.effectiveNotifierType(), NotifierDeps{
		Config:     cfg.NotifierConfig,
		HTTPClient: client,
	})
}
