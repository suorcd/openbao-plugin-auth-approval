package plugin

import "strings"

// Secret key convention for notifier_config (#14). A key is
// write-only when either:
//   - the provider declared it secret at registration, or
//   - its name ends in _token, _password, or _secret.
//
// Secret values are stored, passed to the provider factory, and
// never returned by a config read. Reads return a boolean
// "<key>_set" indicator instead. Updates that omit a secret
// preserve the stored value. A "clear_<key>": true entry in a
// notifier_config update removes it explicitly. Clear flags are
// instructions, never stored.
var secretKeySuffixes = []string{"_token", "_password", "_secret"}

func isSecretKey(declared map[string]bool, key string) bool {
	if declared[key] {
		return true
	}
	for _, suffix := range secretKeySuffixes {
		if strings.HasSuffix(key, suffix) {
			return true
		}
	}
	return false
}

// mergeNotifierConfig merges an update map into the stored map
// with secret preservation and explicit clear semantics. It
// returns a new map; inputs are not mutated.
func mergeNotifierConfig(declared map[string]bool, stored, update map[string]interface{}) map[string]interface{} {
	merged := make(map[string]interface{}, len(stored)+len(update))
	for k, v := range stored {
		merged[k] = v
	}
	for k, v := range update {
		if strings.HasPrefix(k, "clear_") {
			if clear, ok := v.(bool); ok && clear {
				delete(merged, strings.TrimPrefix(k, "clear_"))
			}
			continue
		}
		if v == nil {
			// Explicit null deletes the key, secret or not.
			delete(merged, k)
			continue
		}
		merged[k] = v
	}
	return merged
}

// redactNotifierConfig returns the read view of the config map:
// non-secret keys as stored, secret keys replaced by a boolean
// "<key>_set" indicator. Secret values never leave storage
// through a read.
func redactNotifierConfig(declared map[string]bool, stored map[string]interface{}) map[string]interface{} {
	if stored == nil {
		return nil
	}
	out := make(map[string]interface{}, len(stored))
	for k, v := range stored {
		if isSecretKey(declared, k) {
			out[k+"_set"] = v != nil && v != ""
			continue
		}
		out[k] = v
	}
	return out
}
