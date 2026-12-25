package plugin

import (
	"errors"
	"net"
	"net/url"
)

// requireHTTPSURL requires HTTPS. Plain HTTP is allowed
// only when the host is a loopback IP address.
func requireHTTPSURL(u *url.URL, name string) error {
	if u.Scheme == "https" {
		return nil
	}
	if u.Scheme == "http" {
		ip := net.ParseIP(u.Hostname())
		if ip != nil && ip.IsLoopback() {
			return nil
		}
	}
	return errors.New(name + " must use https, or http on loopback only")
}
