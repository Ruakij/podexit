// SPDX-License-Identifier: GPL-3.0-only

package nft

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
)

// val is one value of a set element: the text of the golden file and the key the
// elements are sorted and deduplicated by.
type val struct{ text, order string }

func vAddr(a netip.Addr) val {
	b := a.As16()
	return val{a.String(), string(b[:])}
}

func vPort(p uint16) val {
	return val{strconv.Itoa(int(p)), string(binary.BigEndian.AppendUint16(nil, p))}
}

func vIf(name string) val { return val{name, name} }

func vMark(m uint32) val {
	return val{strconv.FormatUint(uint64(m), 10), string(binary.BigEndian.AppendUint32(nil, m))}
}

// entry is the key and, for a map, the data of one element.
type entry struct {
	key  []val
	data *val
}

func (e entry) order() string {
	var s string
	for _, k := range e.key {
		s += k.order + "\x00"
	}
	return s
}

// buildSet sorts the entries and drops duplicates. A key with two different data
// values is an error.
func buildSet(name string, key []KeyType, data KeyType, entries []entry) (Set, error) {
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].order() < entries[j].order() })
	s := Set{Name: name, Key: key, Data: data}
	for i, e := range entries {
		if i > 0 && e.order() == entries[i-1].order() {
			prev, cur := entries[i-1].data, e.data
			if (prev == nil) != (cur == nil) || (prev != nil && prev.text != cur.text) {
				return Set{}, fmt.Errorf("set %s: conflicting entries for one key", name)
			}
			continue
		}
		el := Element{Key: make([]string, len(e.key))}
		for j, k := range e.key {
			el.Key[j] = k.text
		}
		if e.data != nil {
			el.Data = e.data.text
		}
		s.Elements = append(s.Elements, el)
	}
	return s, nil
}

// intervalSet builds a set of the address ranges covered by prefixes. Overlapping
// and adjacent prefixes merge, because the kernel rejects overlapping intervals.
func intervalSet(name string, t KeyType, prefixes []netip.Prefix) Set {
	type span struct{ lo, hi netip.Addr }
	spans := make([]span, 0, len(prefixes))
	for _, p := range prefixes {
		p = p.Masked()
		spans = append(spans, span{p.Addr(), lastAddr(p)})
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].lo.Less(spans[j].lo) })
	var merged []span
	for _, s := range spans {
		if n := len(merged); n > 0 {
			last := &merged[n-1]
			if next := last.hi.Next(); !next.IsValid() || s.lo.Compare(next) <= 0 {
				if s.hi.Compare(last.hi) > 0 {
					last.hi = s.hi
				}
				continue
			}
		}
		merged = append(merged, s)
	}
	set := Set{Name: name, Key: []KeyType{t}, Interval: true}
	for _, s := range merged {
		set.Elements = append(set.Elements, Element{Key: []string{spanText(s.lo, s.hi)}})
	}
	return set
}

// lastAddr returns the last address of a masked prefix.
func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().As16()
	bits := p.Bits()
	if p.Addr().Is4() {
		bits += 96
	}
	for i := bits; i < 128; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	a := netip.AddrFrom16(b)
	if p.Addr().Is4() {
		return a.Unmap()
	}
	return a
}

// spanText writes lo..hi as a prefix if it is exactly one, else as "lo-hi".
func spanText(lo, hi netip.Addr) string {
	for bits := lo.BitLen(); bits >= 0; bits-- {
		p := netip.PrefixFrom(lo, bits)
		if p.Masked() == p && lastAddr(p) == hi {
			return p.String()
		}
	}
	return lo.String() + "-" + hi.String()
}
