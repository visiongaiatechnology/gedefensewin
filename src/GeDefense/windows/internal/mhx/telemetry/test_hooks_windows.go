// STATUS: DIAMANT VGT SUPREME
//go:build windows

package telemetry

// OverrideHostsFile redirects Ghost Mode hosts writes for isolated tests and
// returns a restore function. It intentionally avoids importing testing in
// non-test package files.
func OverrideHostsFile(path string) func() {
	previous := hostsFilePath
	hostsFilePath = path
	return func() { hostsFilePath = previous }
}

// OverrideFirewallApply swaps Ghost Mode firewall mutations for isolated tests
// and returns a restore function.
func OverrideFirewallApply(fn func(bool) error) func() {
	previous := ghostFirewallApply
	ghostFirewallApply = fn
	return func() { ghostFirewallApply = previous }
}
