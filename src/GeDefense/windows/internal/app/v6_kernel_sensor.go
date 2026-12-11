// STATUS: DIAMANT VGT SUPREME
package app

import (
	"context"
	"time"

	"github.com/visiongaiatechnology/gedefense/windows/internal/gief"
	"github.com/visiongaiatechnology/gedefense/windows/internal/kernel"
)

const (
	// v6KernelCapabilityInterval bounds how often the optional VgtShield.sys
	// device is probed. The driver is absent by default, so this is one cheap
	// CreateFile failure per minute and never a blocking hot path.
	v6KernelCapabilityInterval = time.Minute
	v6KernelCapabilityTimeout  = 5 * time.Second
)

// runKernelCapabilitySensor publishes the honest kernel enforcement mode. Until
// a VgtShield.sys driver answers the bounded status IOCTL the posture stays
// USER_MODE_ONLY; the value is never derived from configuration or presence of
// driver files.
func (r *v6Runtime) runKernelCapabilitySensor(ctx context.Context) {
	if r == nil {
		return
	}
	r.refreshKernelCapability(ctx)
	ticker := time.NewTicker(v6KernelCapabilityInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.refreshKernelCapability(ctx)
		}
	}
}

func (r *v6Runtime) refreshKernelCapability(parent context.Context) {
	if r == nil || parent == nil {
		return
	}
	ctx, cancel := context.WithTimeout(parent, v6KernelCapabilityTimeout)
	defer cancel()
	posture, err := kernel.Capability(ctx)
	if parent.Err() != nil {
		return
	}
	mode := string(posture.Mode)
	if err != nil {
		// An unreadable driver is not enforcement. The posture returned by
		// Capability already carries the safe mode for that case.
		mode = string(posture.Mode)
	}
	normalized := gief.NormalizeKernelEnforcement(mode)
	r.mu.Lock()
	r.kernelEnforcement = normalized
	r.mu.Unlock()
}

// KernelEnforcement returns the last measured kernel enforcement vocabulary
// value (the empty string is reported as gief.KernelEnforcementNone by callers).
func (r *v6Runtime) KernelEnforcement() string {
	if r == nil {
		return gief.KernelEnforcementUserModeOnly
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.kernelEnforcement
}
