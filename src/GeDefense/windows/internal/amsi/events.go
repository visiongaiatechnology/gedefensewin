// STATUS: DIAMANT VGT SUPREME
package amsi

// dispatchEvents is the single observer dispatcher goroutine. It exits only
// after the broker context is cancelled, after draining the bounded queue, so a
// blocked verdict that was already accepted is still delivered during shutdown.
func (broker *Broker) dispatchEvents() {
	defer broker.dispatcher.Done()
	for {
		select {
		case result := <-broker.events:
			broker.deliverResult(result)
		case <-broker.ctx.Done():
			for {
				select {
				case result := <-broker.events:
					broker.deliverResult(result)
				default:
					return
				}
			}
		}
	}
}

// enqueueResult never blocks a scan. A full queue drops the event and surfaces
// the loss in Snapshot.ObserverDropped; it never changes the verdict.
func (broker *Broker) enqueueResult(result Result) {
	select {
	case broker.events <- result:
	default:
		broker.stats.observerDropped.Add(1)
	}
}

// deliverResult contains observer panics and failures at this boundary. An
// observer (evidence ledger) must never be able to kill scan handling.
func (broker *Broker) deliverResult(result Result) {
	if broker.cfg.Observer == nil {
		return
	}
	delivered := false
	func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				broker.stats.observerPanics.Add(1)
			}
		}()
		broker.cfg.Observer.Observe(result)
		delivered = true
	}()
	if delivered {
		broker.stats.observerDelivered.Add(1)
	}
}
