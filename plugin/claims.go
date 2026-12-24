package plugin

// A claim is a named value in a login request. Examples are
// a target host and a command digest. A digest is a hash of
// the exact command bytes. The approver sees each claim.
// Approval stamps each claim into token metadata. A helper
// can then check the claim before it runs a command.

import (
	"fmt"
	"sort"
	"unicode"
)

const (
	maxClaims     = 8
	maxClaimValue = 512
)

// parseClaims validates the claims map from a login request.
// It bounds count, key format, and value size. It rejects
// non-printable characters and empty values. That includes
// control, bidi, zero-width, and line separator characters.
// A bad map fails before any notification.
func parseClaims(raw map[string]interface{}) (map[string]string, error) {
	if len(raw) > maxClaims {
		return nil, fmt.Errorf("claims must have at most %d keys", maxClaims)
	}
	claims := map[string]string{}
	for key, value := range raw {
		if err := validateClaimKey(key); err != nil {
			return nil, err
		}
		str, ok := value.(string)
		if !ok {
			return nil, fmt.Errorf("claim %q must be a string", key)
		}
		if str == "" {
			return nil, fmt.Errorf("claim %q must not be empty", key)
		}
		if len(str) > maxClaimValue {
			return nil, fmt.Errorf(
				"claim %q must be at most %d bytes", key, maxClaimValue)
		}
		for _, r := range str {
			if !unicode.IsPrint(r) {
				return nil, fmt.Errorf(
					"claim %q must contain only printable characters", key)
			}
		}
		claims[key] = str
	}
	return claims, nil
}

// sortedClaimKeys returns claim keys in stable order.
func sortedClaimKeys(claims map[string]string) []string {
	keys := make([]string, 0, len(claims))
	for key := range claims {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
