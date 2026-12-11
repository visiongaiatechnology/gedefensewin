// STATUS: PLATIN VGT SUPREME

// Package kernel is the honest user-mode abstraction for the optional
// VgtShield.sys kernel component.
//
// Trust boundary: the driver is a defensive pre-execution gate, not a policy
// engine. All policy decisions stay in user mode; the driver only carries the
// bounded verdict cache and three narrow primitives (process creation
// notification, minifilter create/write/set-information, object callbacks).
//
// This package never claims kernel enforcement it did not verify. Capability()
// reports KERNEL_SYNCHRONOUS only after the driver answered the bounded
// protocol-status IOCTL and reported an active, enforcing boot state. In every
// other case (not installed, not reachable, protocol mismatch, boot circuit
// breaker engaged) it reports USER_MODE_ONLY or KERNEL_PASSIVE_BYPASS.
package kernel
