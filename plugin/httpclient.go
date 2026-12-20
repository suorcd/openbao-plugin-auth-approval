package plugin

import "net/http"

// cachedClient is the config-derived outbound HTTP client. The
// digest-keyed cache and custom CA construction land in #14;
// the field and clear hook exist now so backend.Clean and
// Invalidate have stable wiring from the scaffold.
type cachedClient struct {
	digest string
	client *http.Client
}

func (b *backend) clearHTTPClient() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.httpClient = nil
}
