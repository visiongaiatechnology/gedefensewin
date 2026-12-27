// STATUS: DIAMANT VGT SUPREME
package sensor

// DeliverFault sends a sensor fault without blocking the supervised loop.
func DeliverFault(faults chan<- error, err error) {
	if faults == nil || err == nil {
		return
	}
	select {
	case faults <- err:
	default:
	}
}
