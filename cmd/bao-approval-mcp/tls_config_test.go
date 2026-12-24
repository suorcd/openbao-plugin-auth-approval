package main

import "testing"

func proxyCfg(listen string) *config {
	return &config{
		Listen: listen, BaoAddr: "https://bao.mesh.example:8200", Mount: "auth/approval",
		Agents: []agentConfig{{
			Name:                "bot-a",
			CredentialSHA256:    hashHex("cred-a"),
			EnrollmentTokenFile: "/tmp/a.token",
			AllowedScopes:       []string{"read"},
		}},
	}
}

// TestProxyRefusesPartialTLS covers M9.
// The proxy must not start plain HTTP when TLS config is
// incomplete, or on a non-loopback address without a flag.
func TestProxyRefusesPartialTLS(t *testing.T) {
	bad := map[string]func(*config){
		"cert only":      func(c *config) { c.TLSCert = "cert.pem" },
		"key only":       func(c *config) { c.TLSKey = "key.pem" },
		"client ca only": func(c *config) { c.ClientCA = "ca.pem" },
		"plain all":      func(c *config) { c.Listen = "0.0.0.0:8471" },
		"plain v6":       func(c *config) { c.Listen = "[::]:8471" },
	}
	for name, mutate := range bad {
		cfg := proxyCfg("127.0.0.1:8471")
		mutate(cfg)
		if _, err := newServer(cfg, nil); err == nil {
			t.Fatalf("%s: newServer accepted the config", name)
		}
	}
	good := map[string]func(*config){
		"loopback":          func(c *config) {},
		"explicit plain":    func(c *config) { c.Listen = "0.0.0.0:8471"; c.AllowPlainHTTP = true },
		"tls any address":   func(c *config) { c.Listen = "0.0.0.0:8471"; c.TLSCert = "cert.pem"; c.TLSKey = "key.pem" },
		"mtls":              func(c *config) { c.Listen = "0.0.0.0:8471"; c.TLSCert = "cert.pem"; c.TLSKey = "key.pem"; c.ClientCA = "ca.pem" },
	}
	for name, mutate := range good {
		cfg := proxyCfg("127.0.0.1:8471")
		mutate(cfg)
		if _, err := newServer(cfg, nil); err != nil {
			t.Fatalf("%s: newServer refused the config: %v", name, err)
		}
	}
}
