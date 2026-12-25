package plugin

import (
	"fmt"
	"net"

	sockaddr "github.com/hashicorp/go-sockaddr"
	"github.com/openbao/openbao/sdk/v2/logical"
)

// bindAuthToSource sets BoundCIDRs to the source address.
// IPv4 gets a /32. IPv6 gets a /128. The source must be an IP.
func bindAuthToSource(auth *logical.Auth, remoteAddr string) error {
	ip := net.ParseIP(remoteAddr)
	if ip == nil {
		return fmt.Errorf("bind_to_source needs an IP source address")
	}
	bits := 128
	if ip.To4() != nil {
		bits = 32
	}
	cidr := fmt.Sprintf("%s/%d", ip.String(), bits)
	sa, err := sockaddr.NewSockAddr(cidr)
	if err != nil {
		return fmt.Errorf("bind_to_source: %w", err)
	}
	auth.BoundCIDRs = []*sockaddr.SockAddrMarshaler{{SockAddr: sa}}
	return nil
}
