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

// isSecretKey reports whether a config key is a secret.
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
// returns a new map; inputs are not mutated. A changed URL
// clears the stored secrets, because a secret bound to the
// old endpoint must not go to the new endpoint.
func mergeNotifierConfig(declared map[string]bool, stored, update map[string]interface{}) map[string]interface{} {
	merged := make(map[string]interface{}, len(stored)+len(update))
	for k, v := range stored {
		merged[k] = v
	}
	if endpointChanged(stored, update) {
		for k := range merged {
			if isSecretKey(declared, k) {
				delete(merged, k)
			}
		}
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

// isEndpointKey reports whether a config key is a URL that
// a stored secret is bound to.
func isEndpointKey(key string) bool {
	return key == "url" || strings.HasSuffix(key, "_url")
}

// endpointChanged reports whether the update changes a URL
// key. A new URL must not receive a stored secret.
func endpointChanged(stored, update map[string]interface{}) bool {
	for key, raw := range update {
		if strings.HasPrefix(key, "clear_") {
			target := strings.TrimPrefix(key, "clear_")
			if clear, ok := raw.(bool); ok && clear && isEndpointKey(target) {
				if _, exists := stored[target]; exists {
					return true
				}
			}
			continue
		}
		if raw == nil {
			if _, exists := stored[key]; exists && isEndpointKey(key) {
				return true
			}
			continue
		}
		if !isEndpointKey(key) {
			continue
		}
		if old, exists := stored[key]; !exists || old != raw {
			return true
		}
	}
	return false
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
