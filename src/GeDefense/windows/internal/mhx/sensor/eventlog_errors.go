// STATUS: DIAMANT VGT SUPREME
package sensor

import "strings"

// IsEventLogAccessDeniedError reports whether an EventLog error indicates
// missing read permissions on the target channel.
func IsEventLogAccessDeniedError(err error) bool {
	if err == nil {
		return false
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "access is denied") || strings.Contains(message, "zugriff verweigert") || strings.Contains(message, "access denied")
}

// IsEventLogChannelUnavailableError reports whether an EventLog error indicates
// the target channel is absent on the current host.
func IsEventLogChannelUnavailableError(err error) bool {
	if err == nil {
		return false
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "channel") && (strings.Contains(message, "not found") || strings.Contains(message, "nicht gefunden"))
}
