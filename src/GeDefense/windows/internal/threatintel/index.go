// STATUS: DIAMANT VGT SUPREME
package threatintel

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"sort"
)

// v4HostEntry stores one canonical /32 IPv4 threat indicator without heap
// pointers (12 bytes total), so the Go GC scans zero bytes across hundreds of
// thousands of indicators. sourceMask bits index into Index.sourceKeys.
type v4HostEntry struct {
	ip         uint32
	sourceMask uint32
	action     uint8
}

// v4CIDREntry stores one masked IPv4 CIDR indicator (bits < 32).
type v4CIDREntry struct {
	net        uint32
	sourceMask uint32
	bits       uint8
	action     uint8
}

// v6PrefixEntry stores one masked IPv6 prefix indicator without heap pointers.
type v6PrefixEntry struct {
	addr       [16]byte
	sourceMask uint32
	bits       uint8
	action     uint8
}

// Index is a compact, GC-friendly, immutable threat-intelligence lookup table.
type Index struct {
	sourceKeys            []string
	extraSources          map[netip.Prefix][]string // only populated if len(sourceKeys) > 32
	v4Hosts               []v4HostEntry             // sorted strictly ascending by ip
	v4CIDRs               []v4CIDREntry             // sorted by (bits DESC, net ASC)
	v4CIDRLengths         []uint8                   // distinct prefix lengths descending
	v4CIDRBounds          []int                     // slice offset pairs (len = len(v4CIDRLengths)+1)
	v6Prefixes            []v6PrefixEntry           // sorted by (bits DESC, addr ASC)
	v6Lengths             []uint8
	v6Bounds              []int
	generation            string
	enforcementGeneration string
	indicators            int
	blocking              int
	correlation           int
	annotation            int
	blockIndicators       []string
}

func actionToCode(action Action) uint8 {
	switch action {
	case ActionBlock:
		return 3
	case ActionCorrelateOnly:
		return 2
	case ActionAnnotateOnly:
		return 1
	default:
		return 0
	}
}

func codeToAction(code uint8) Action {
	switch code {
	case 3:
		return ActionBlock
	case 2:
		return ActionCorrelateOnly
	case 1:
		return ActionAnnotateOnly
	default:
		return ""
	}
}

func ipv4ToUint32(addr netip.Addr) uint32 {
	b := addr.As4()
	return binary.BigEndian.Uint32(b[:])
}

func maskIPv4(ip uint32, bits uint8) uint32 {
	if bits == 0 {
		return 0
	}
	if bits >= 32 {
		return ip
	}
	return ip & (^uint32(0) << (32 - bits))
}

func buildIndex(snapshots map[string]sourceSnapshot) *Index {
	// Sort feed keys once so source-bit assignments are deterministic across builds.
	keys := make([]string, 0, len(snapshots))
	totalIndicators := 0
	for key, snapshot := range snapshots {
		keys = append(keys, key)
		totalIndicators += len(snapshot.Indicators)
	}
	sort.Strings(keys)

	var (
		v4Hosts      = make([]v4HostEntry, 0, totalIndicators)
		v4CIDRs      = make([]v4CIDREntry, 0, 1024)
		v6Prefixes   = make([]v6PrefixEntry, 0, 512)
		extraSources map[netip.Prefix][]string
	)
	for sourceIdx, key := range keys {
		snapshot := snapshots[key]
		// FIND-WIN-015 defense in depth: the catalog declaration is the action
		// ceiling even if a caller hands in an already-escalated snapshot. An
		// ANNOTATE_ONLY feed can never contribute a blocking decision.
		declared := snapshot.Action
		if source, exists := sourceByKey(key); exists {
			declared = source.Action
		}
		actionCode := actionToCode(capDeclaredAction(declared, snapshot.Action))
		var mask uint32
		if sourceIdx < 32 {
			mask = uint32(1) << uint(sourceIdx)
		}
		for _, value := range snapshot.Indicators {
			prefix, err := netip.ParsePrefix(value)
			if err != nil || !validThreatPrefix(prefix) {
				continue
			}
			prefix = canonicalPrefix(prefix)
			if !prefix.IsValid() {
				continue
			}
			addr := prefix.Addr()
			bits := uint8(prefix.Bits())
			if addr.Is4() {
				ip := ipv4ToUint32(addr)
				if bits == 32 {
					v4Hosts = append(v4Hosts, v4HostEntry{ip: ip, sourceMask: mask, action: actionCode})
				} else {
					v4CIDRs = append(v4CIDRs, v4CIDREntry{net: maskIPv4(ip, bits), sourceMask: mask, bits: bits, action: actionCode})
				}
			} else {
				v6Prefixes = append(v6Prefixes, v6PrefixEntry{addr: addr.As16(), sourceMask: mask, bits: bits, action: actionCode})
			}
			if sourceIdx >= 32 {
				if extraSources == nil {
					extraSources = make(map[netip.Prefix][]string)
				}
				extraSources[prefix] = append(extraSources[prefix], key)
			}
		}
	}

	// Deduplicate flat IPv4 hosts in place (zero per-indicator map allocations).
	sort.Slice(v4Hosts, func(i, j int) bool { return v4Hosts[i].ip < v4Hosts[j].ip })
	writeHost := 0
	for i := 0; i < len(v4Hosts); i++ {
		if writeHost > 0 && v4Hosts[writeHost-1].ip == v4Hosts[i].ip {
			prev := &v4Hosts[writeHost-1]
			prev.sourceMask |= v4Hosts[i].sourceMask
			if v4Hosts[i].action > prev.action {
				prev.action = v4Hosts[i].action
			}
			continue
		}
		v4Hosts[writeHost] = v4Hosts[i]
		writeHost++
	}
	v4Hosts = v4Hosts[:writeHost:writeHost]

	// Deduplicate flat IPv4 CIDRs sorted by (bits DESC, net ASC).
	sort.Slice(v4CIDRs, func(i, j int) bool {
		if v4CIDRs[i].bits != v4CIDRs[j].bits {
			return v4CIDRs[i].bits > v4CIDRs[j].bits
		}
		return v4CIDRs[i].net < v4CIDRs[j].net
	})
	writeCIDR := 0
	for i := 0; i < len(v4CIDRs); i++ {
		if writeCIDR > 0 && v4CIDRs[writeCIDR-1].bits == v4CIDRs[i].bits && v4CIDRs[writeCIDR-1].net == v4CIDRs[i].net {
			prev := &v4CIDRs[writeCIDR-1]
			prev.sourceMask |= v4CIDRs[i].sourceMask
			if v4CIDRs[i].action > prev.action {
				prev.action = v4CIDRs[i].action
			}
			continue
		}
		v4CIDRs[writeCIDR] = v4CIDRs[i]
		writeCIDR++
	}
	v4CIDRs = v4CIDRs[:writeCIDR:writeCIDR]

	// Deduplicate flat IPv6 prefixes sorted by (bits DESC, addr ASC).
	sort.Slice(v6Prefixes, func(i, j int) bool {
		if v6Prefixes[i].bits != v6Prefixes[j].bits {
			return v6Prefixes[i].bits > v6Prefixes[j].bits
		}
		return bytes.Compare(v6Prefixes[i].addr[:], v6Prefixes[j].addr[:]) < 0
	})
	writeV6 := 0
	for i := 0; i < len(v6Prefixes); i++ {
		if writeV6 > 0 && v6Prefixes[writeV6-1].bits == v6Prefixes[i].bits && v6Prefixes[writeV6-1].addr == v6Prefixes[i].addr {
			prev := &v6Prefixes[writeV6-1]
			prev.sourceMask |= v6Prefixes[i].sourceMask
			if v6Prefixes[i].action > prev.action {
				prev.action = v6Prefixes[i].action
			}
			continue
		}
		v6Prefixes[writeV6] = v6Prefixes[i]
		writeV6++
	}
	v6Prefixes = v6Prefixes[:writeV6:writeV6]

	result := &Index{
		sourceKeys:   keys,
		extraSources: extraSources,
		v4Hosts:      v4Hosts,
		v4CIDRs:      v4CIDRs,
		v6Prefixes:   v6Prefixes,
	}
	result.v4CIDRLengths, result.v4CIDRBounds = buildV4CIDRBounds(v4CIDRs)
	result.v6Lengths, result.v6Bounds = buildV6Bounds(v6Prefixes)

	// Stream generation digest directly without holding a giant strings.Builder.
	// Also count effective classes and collect blocking prefixes on the fly.
	hasher := sha256.New()
	var buf [64]byte
	rawBlock := make([]string, 0, 256)
	writeEntry := func(prefix netip.Prefix, mask uint32, actionCode uint8) {
		result.indicators++
		action := codeToAction(actionCode)
		switch action {
		case ActionBlock:
			rawBlock = append(rawBlock, prefix.String())
		case ActionCorrelateOnly:
			result.correlation++
		case ActionAnnotateOnly:
			result.annotation++
		}
		_, _ = hasher.Write(buf[:0])
		b := prefix.AppendTo(buf[:0])
		b = append(b, '|')
		b = append(b, action...)
		b = append(b, '|')
		_, _ = hasher.Write(b)
		first := true
		for i := 0; i < len(keys) && i < 32; i++ {
			if mask&(uint32(1)<<uint(i)) == 0 {
				continue
			}
			if !first {
				_, _ = hasher.Write([]byte{','})
			}
			first = false
			_, _ = hasher.Write([]byte(keys[i]))
		}
		if extraSources != nil {
			if extras := extraSources[prefix]; len(extras) > 0 {
				sort.Strings(extras)
				for _, key := range extras {
					if !first {
						_, _ = hasher.Write([]byte{','})
					}
					first = false
					_, _ = hasher.Write([]byte(key))
				}
			}
		}
		_, _ = hasher.Write([]byte{'\n'})
	}

	for i := range v4Hosts {
		var raw [4]byte
		binary.BigEndian.PutUint32(raw[:], v4Hosts[i].ip)
		writeEntry(netip.PrefixFrom(netip.AddrFrom4(raw), 32), v4Hosts[i].sourceMask, v4Hosts[i].action)
	}
	for i := range v4CIDRs {
		var raw [4]byte
		binary.BigEndian.PutUint32(raw[:], v4CIDRs[i].net)
		writeEntry(netip.PrefixFrom(netip.AddrFrom4(raw), int(v4CIDRs[i].bits)), v4CIDRs[i].sourceMask, v4CIDRs[i].action)
	}
	for i := range v6Prefixes {
		writeEntry(netip.PrefixFrom(netip.AddrFrom16(v6Prefixes[i].addr), int(v6Prefixes[i].bits)), v6Prefixes[i].sourceMask, v6Prefixes[i].action)
	}
	result.generation = hex.EncodeToString(hasher.Sum(nil))
	sort.Strings(rawBlock)
	if err := result.compileEnforcementFrom(rawBlock, nil); err != nil {
		result.blocking = 0
		result.blockIndicators = nil
		result.enforcementGeneration = ""
	}
	return result
}

func buildV4CIDRBounds(entries []v4CIDREntry) ([]uint8, []int) {
	if len(entries) == 0 {
		return nil, nil
	}
	lengths := make([]uint8, 0, 16)
	bounds := make([]int, 0, 17)
	for i := range entries {
		if len(lengths) == 0 || entries[i].bits != lengths[len(lengths)-1] {
			lengths = append(lengths, entries[i].bits)
			bounds = append(bounds, i)
		}
	}
	bounds = append(bounds, len(entries))
	return lengths, bounds
}

func buildV6Bounds(entries []v6PrefixEntry) ([]uint8, []int) {
	if len(entries) == 0 {
		return nil, nil
	}
	lengths := make([]uint8, 0, 16)
	bounds := make([]int, 0, 17)
	for i := range entries {
		if len(lengths) == 0 || entries[i].bits != lengths[len(lengths)-1] {
			lengths = append(lengths, entries[i].bits)
			bounds = append(bounds, i)
		}
	}
	bounds = append(bounds, len(entries))
	return lengths, bounds
}

func (i *Index) collectBlockPrefixes() []string {
	if i == nil {
		return nil
	}
	blockCode := actionToCode(ActionBlock)
	rawBlock := make([]string, 0, 256)
	for idx := range i.v4Hosts {
		if i.v4Hosts[idx].action != blockCode {
			continue
		}
		var raw [4]byte
		binary.BigEndian.PutUint32(raw[:], i.v4Hosts[idx].ip)
		rawBlock = append(rawBlock, netip.PrefixFrom(netip.AddrFrom4(raw), 32).String())
	}
	for idx := range i.v4CIDRs {
		if i.v4CIDRs[idx].action != blockCode {
			continue
		}
		var raw [4]byte
		binary.BigEndian.PutUint32(raw[:], i.v4CIDRs[idx].net)
		rawBlock = append(rawBlock, netip.PrefixFrom(netip.AddrFrom4(raw), int(i.v4CIDRs[idx].bits)).String())
	}
	for idx := range i.v6Prefixes {
		if i.v6Prefixes[idx].action != blockCode {
			continue
		}
		rawBlock = append(rawBlock, netip.PrefixFrom(netip.AddrFrom16(i.v6Prefixes[idx].addr), int(i.v6Prefixes[idx].bits)).String())
	}
	sort.Strings(rawBlock)
	return rawBlock
}

func (i *Index) compileEnforcement(protected []netip.Prefix) error {
	if i == nil {
		return nil
	}
	return i.compileEnforcementFrom(i.collectBlockPrefixes(), protected)
}

func (i *Index) compileEnforcementFrom(rawBlock []string, protected []netip.Prefix) error {
	compiled, err := compileEnforcementIndicators(rawBlock, protected)
	if err != nil {
		return err
	}
	i.blockIndicators = compiled
	i.blocking = len(compiled)
	hasher := sha256.New()
	_, _ = hasher.Write([]byte("VGT-GEDEFENSE-TI-BLOCK-V2\n"))
	for idx, s := range compiled {
		if idx > 0 {
			_, _ = hasher.Write([]byte{'\n'})
		}
		_, _ = hasher.Write([]byte(s))
	}
	i.enforcementGeneration = hex.EncodeToString(hasher.Sum(nil))
	return nil
}

func (i *Index) Lookup(address netip.Addr) Match {
	if i == nil || !address.IsValid() {
		return Match{}
	}
	address = address.Unmap()
	var (
		found      bool
		actionCode uint8
		mask       uint32
		extras     []string
	)
	recordExtra := func(prefix netip.Prefix) {
		if i.extraSources == nil {
			return
		}
		extras = append(extras, i.extraSources[prefix]...)
	}
	if address.Is4() {
		ip := ipv4ToUint32(address)
		// Binary search flat sorted /32 hosts.
		lo, hi := 0, len(i.v4Hosts)
		for lo < hi {
			mid := int(uint(lo+hi) >> 1)
			if i.v4Hosts[mid].ip < ip {
				lo = mid + 1
			} else {
				hi = mid
			}
		}
		if lo < len(i.v4Hosts) && i.v4Hosts[lo].ip == ip {
			found = true
			mask |= i.v4Hosts[lo].sourceMask
			if i.v4Hosts[lo].action > actionCode {
				actionCode = i.v4Hosts[lo].action
			}
			recordExtra(netip.PrefixFrom(address, 32))
		}
		// Binary search each distinct IPv4 CIDR prefix length bucket.
		for bi, bits := range i.v4CIDRLengths {
			masked := maskIPv4(ip, bits)
			slice := i.v4CIDRs[i.v4CIDRBounds[bi]:i.v4CIDRBounds[bi+1]]
			lo, hi := 0, len(slice)
			for lo < hi {
				mid := int(uint(lo+hi) >> 1)
				if slice[mid].net < masked {
					lo = mid + 1
				} else {
					hi = mid
				}
			}
			if lo < len(slice) && slice[lo].net == masked {
				found = true
				mask |= slice[lo].sourceMask
				if slice[lo].action > actionCode {
					actionCode = slice[lo].action
				}
				var raw [4]byte
				binary.BigEndian.PutUint32(raw[:], masked)
				recordExtra(netip.PrefixFrom(netip.AddrFrom4(raw), int(bits)))
			}
		}
	} else {
		raw16 := address.As16()
		for bi, bits := range i.v6Lengths {
			prefix := netip.PrefixFrom(netip.AddrFrom16(raw16), int(bits)).Masked()
			masked := prefix.Addr().As16()
			slice := i.v6Prefixes[i.v6Bounds[bi]:i.v6Bounds[bi+1]]
			lo, hi := 0, len(slice)
			for lo < hi {
				mid := int(uint(lo+hi) >> 1)
				if bytes.Compare(slice[mid].addr[:], masked[:]) < 0 {
					lo = mid + 1
				} else {
					hi = mid
				}
			}
			if lo < len(slice) && slice[lo].addr == masked {
				found = true
				mask |= slice[lo].sourceMask
				if slice[lo].action > actionCode {
					actionCode = slice[lo].action
				}
				recordExtra(prefix)
			}
		}
	}
	if !found {
		return Match{}
	}
	var keys []string
	for bit := 0; bit < len(i.sourceKeys) && bit < 32; bit++ {
		if mask&(uint32(1)<<uint(bit)) != 0 {
			keys = append(keys, i.sourceKeys[bit])
		}
	}
	if len(extras) > 0 {
		seen := make(map[string]struct{}, len(keys)+len(extras))
		for _, k := range keys {
			seen[k] = struct{}{}
		}
		for _, k := range extras {
			if _, dup := seen[k]; !dup {
				seen[k] = struct{}{}
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
	}
	return Match{Found: true, Action: codeToAction(actionCode), Sources: keys}
}
