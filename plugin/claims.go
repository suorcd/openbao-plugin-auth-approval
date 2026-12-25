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
// non-printable and invisible characters and empty values.
// That includes control, bidi, zero-width, line separator,
// Hangul filler, braille blank, and variation selector
// characters. A bad map fails before any notification.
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
			if !unicode.IsPrint(r) || isInvisibleRune(r) {
				return nil, fmt.Errorf(
					"claim %q must contain only visible printable characters", key)
			}
		}
		claims[key] = str
	}
	return claims, nil
}

// isInvisibleRune reports whether r has a visible Unicode
// category but no visible glyph. unicode.IsPrint accepts
// these code points, so the checks must name them. The
// list covers the printable Default_Ignorable_Code_Point
// code points.
func isInvisibleRune(r rune) bool {
	switch r {
	case 0x034f, // combining grapheme joiner
		0x115f, 0x1160, // Hangul choseong and jungseong fillers
		0x17b4, 0x17b5, // Khmer vowel inherent Aq and Aa
		0x180b, 0x180c, 0x180d, 0x180f, // Mongolian free variation selectors
		0x2800, // braille pattern blank
		0x3164, // Hangul filler
		0xffa0: // halfwidth Hangul filler
		return true
	}
	if r >= 0xfe00 && r <= 0xfe0f {
		return true
	}
	if r >= 0xe0100 && r <= 0xe01ef {
		return true
	}
	return false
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
