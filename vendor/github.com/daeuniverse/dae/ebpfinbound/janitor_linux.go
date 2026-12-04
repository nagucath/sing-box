//go:build linux && !dae_stub_ebpf

// SPDX-License-Identifier: AGPL-3.0-only

package ebpfinbound

import (
	"errors"
	"time"

	"golang.org/x/sys/unix"

	"github.com/cilium/ebpf"
)

func (r *captureRuntime) runJanitor() {
	defer close(r.janitorDone)
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	var nextConnectionSweep uint64
	for {
		select {
		case <-r.lifecycle.Done():
			return
		case <-ticker.C:
		}
		if err := r.gate.enter(); err != nil {
			return
		}
		r.reconcileInterfaces()
		r.stateMu.RLock()
		objects := r.bpf
		r.stateMu.RUnlock()
		if objects != nil && objects.RoutingHandoffMap != nil {
			now, err := monotonicNowNano()
			if err == nil {
				if objects.ConnStateMap != nil && now >= nextConnectionSweep {
					nextConnectionSweep = now + uint64(30*time.Second)
					if err := sweepConnectionState(objects.ConnStateMap, now); err != nil && r.log != nil {
						r.log.Warn("expire connection state", "error", err)
					}
				}
				iterator := objects.RoutingHandoffMap.Iterate()
				var key bpfTuplesKey
				var value bpfRoutingHandoffEntry
				for iterator.Next(&key, &value) {
					if staleTimestamp(now, value.LastSeenNs, routingHandoffTimeout) {
						_ = objects.RoutingHandoffMap.Delete(&key)
					}
				}
				if err := iterator.Err(); err != nil && err != ebpf.ErrKeyNotExist && r.log != nil {
					r.log.Debug("scan routing handoff map", "error", err)
				}
			}
		}
		r.gate.leave()
	}
}

// Match the kernel UDP and closing-TCP timeouts and the upstream janitor's
// five-minute backstop for TCP observations without a routing decision.
func expiredConnectionState(now uint64, protocol uint8, state bpfConnState) bool {
	switch protocol {
	case unix.IPPROTO_UDP:
		return staleTimestamp(now, state.LastSeenNs, 5*time.Minute)
	case unix.IPPROTO_TCP:
		if state.State == 1 { // FIN or RST observed
			return staleTimestamp(now, state.LastSeenNs, 10*time.Second)
		}
		return state.Meta.Data.HasRouting == 0 && staleTimestamp(now, state.LastSeenNs, 5*time.Minute)
	default:
		return false
	}
}

func sweepConnectionState(states *ebpf.Map, now uint64) error {
	var cursor ebpf.MapBatchCursor
	keys := make([]bpfTuplesKey, 256)
	values := make([]bpfConnState, len(keys))
	for {
		n, err := states.BatchLookup(&cursor, keys, values, nil)
		last := errors.Is(err, ebpf.ErrKeyNotExist)
		if err != nil && !last {
			return err
		}
		for i := 0; i < n; i++ {
			if !expiredConnectionState(now, keys[i].L4proto, values[i]) {
				continue
			}
			// Traffic may have refreshed the tuple after the batched read.
			var current bpfConnState
			if err := states.Lookup(&keys[i], &current); err != nil {
				if errors.Is(err, ebpf.ErrKeyNotExist) {
					continue
				}
				return err
			}
			if current != values[i] {
				continue
			}
			if err := states.Delete(&keys[i]); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
				return err
			}
		}
		if last || n == 0 {
			return nil
		}
	}
}
