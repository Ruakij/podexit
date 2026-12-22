// SPDX-License-Identifier: GPL-3.0-only

package dns

import (
	"net/netip"
	"strconv"
	"strings"

	"github.com/miekg/dns"

	"github.com/Ruakij/podexit/internal/addr"
)

const (
	// podTTL keeps pod answers short, a pod name can move to another address.
	podTTL = 5
	// gatewayTTL is longer, the gateway addresses are fixed.
	gatewayTTL = 30
	// negativeTTL is the SOA minimum and so the negative caching time.
	negativeTTL = 5

	gatewayLabel = "gateway"
)

// zones answers the names of the routed pods and the reverse names of the tunnel
// prefixes. Nothing inside them is ever forwarded.
type zones struct {
	addr addr.Config
	dir  Directory
	// zone is the lower case, fully qualified name of the forward zone.
	zone string
}

// answer returns the response if the query is inside the zones and false if it
// belongs to the forwarder. The name is lower case.
func (z *zones) answer(r *dns.Msg, name string) (*dns.Msg, bool) {
	q := r.Question[0]
	if rest, ok := z.relative(name); ok {
		if q.Qclass != dns.ClassINET {
			return reply(r, dns.RcodeRefused), true
		}
		return z.forward(r, rest), true
	}
	if rev, ok := z.reverse(name); ok {
		if q.Qclass != dns.ClassINET {
			return reply(r, dns.RcodeRefused), true
		}
		return z.answerReverse(r, rev), true
	}
	return nil, false
}

// relative returns the labels of name below the zone, none for the apex.
func (z *zones) relative(name string) ([]string, bool) {
	if name == z.zone {
		return nil, true
	}
	if rest, ok := strings.CutSuffix(name, "."+z.zone); ok {
		return strings.Split(rest, "."), true
	}
	return nil, false
}

func (z *zones) forward(r *dns.Msg, rest []string) *dns.Msg {
	var v4, v6 netip.Addr
	ttl := uint32(podTTL)
	switch {
	case len(rest) == 0:
		return z.noData(r, z.zone, r.Question[0].Qtype == dns.TypeSOA || r.Question[0].Qtype == dns.TypeANY)
	case len(rest) == 1 && rest[0] == gatewayLabel:
		v4, v6 = z.addr.Gateway(addr.IPv4), z.addr.Gateway(addr.IPv6)
		ttl = gatewayTTL
	case len(rest) >= 2:
		// A pod name may contain dots, a namespace cannot.
		last := len(rest) - 1
		var ok bool
		if v4, v6, ok = z.dir.Lookup(rest[last], strings.Join(rest[:last], ".")); !ok {
			return z.nxdomain(r, z.zone)
		}
	default:
		return z.nxdomain(r, z.zone)
	}

	m := newReply(r)
	m.Authoritative = true
	name := r.Question[0].Name
	switch r.Question[0].Qtype {
	case dns.TypeA:
		m.Answer = appendAddr(m.Answer, name, v4, ttl)
	case dns.TypeAAAA:
		m.Answer = appendAddr(m.Answer, name, v6, ttl)
	case dns.TypeANY:
		m.Answer = appendAddr(m.Answer, name, v4, ttl)
		m.Answer = appendAddr(m.Answer, name, v6, ttl)
	}
	if len(m.Answer) == 0 {
		m.Ns = []dns.RR{z.soa(z.zone)}
	}
	return m
}

func appendAddr(rrs []dns.RR, name string, a netip.Addr, ttl uint32) []dns.RR {
	switch {
	case !a.IsValid():
	case a.Is4():
		rrs = append(rrs, &dns.A{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl}, A: a.AsSlice()})
	default:
		rrs = append(rrs, &dns.AAAA{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: ttl}, AAAA: a.AsSlice()})
	}
	return rrs
}

func (z *zones) answerReverse(r *dns.Msg, rev revName) *dns.Msg {
	q := r.Question[0]
	if !rev.exists {
		return z.nxdomain(r, rev.apex)
	}
	if !rev.full {
		return z.noData(r, rev.apex, false)
	}
	target, ttl := z.reverseTarget(rev.addr)
	if target == "" {
		return z.nxdomain(r, rev.apex)
	}
	if q.Qtype != dns.TypePTR && q.Qtype != dns.TypeANY {
		return z.noData(r, rev.apex, false)
	}
	m := newReply(r)
	m.Authoritative = true
	m.Answer = []dns.RR{&dns.PTR{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: ttl}, Ptr: target}}
	return m
}

// reverseTarget returns the name of a tunnel address, empty if it has none.
func (z *zones) reverseTarget(a netip.Addr) (string, uint32) {
	for _, f := range z.addr.Active() {
		if z.addr.Gateway(f) == a {
			return gatewayLabel + "." + z.zone, gatewayTTL
		}
	}
	if ns, pod, ok := z.dir.Reverse(a); ok {
		return pod + "." + ns + "." + z.zone, podTTL
	}
	return "", 0
}

// noData answers a name that exists but has no record of the type. soaOK adds the
// SOA as the answer for an SOA or ANY query of the apex.
func (z *zones) noData(r *dns.Msg, apex string, soaOK bool) *dns.Msg {
	m := newReply(r)
	m.Authoritative = true
	if soaOK {
		m.Answer = []dns.RR{z.soa(apex)}
		return m
	}
	m.Ns = []dns.RR{z.soa(apex)}
	return m
}

func (z *zones) nxdomain(r *dns.Msg, apex string) *dns.Msg {
	m := newReply(r)
	m.Authoritative = true
	m.Rcode = dns.RcodeNameError
	m.Ns = []dns.RR{z.soa(apex)}
	return m
}

func (z *zones) soa(owner string) dns.RR {
	return &dns.SOA{
		Hdr:     dns.RR_Header{Name: owner, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: negativeTTL},
		Ns:      gatewayLabel + "." + z.zone,
		Mbox:    "hostmaster." + z.zone,
		Serial:  1,
		Refresh: 3600,
		Retry:   600,
		Expire:  86400,
		Minttl:  negativeTTL,
	}
}

// revName is a name inside a reverse zone of a tunnel prefix.
type revName struct {
	// exists is false for a name below the zone apex that no address can have.
	exists bool
	// full is true for the name of one address, addr is set then. Shorter names
	// are the parents of such names and exist without records.
	full bool
	addr netip.Addr
	// apex is the owner of the SOA record: the shortest name of the zone that is
	// inside the tunnel prefix.
	apex string
}

// reverse classifies name against the reverse zones of the active tunnel
// prefixes. A name that is the parent of the prefix or lies elsewhere is not
// inside (false).
func (z *zones) reverse(name string) (revName, bool) {
	for _, f := range z.addr.Active() {
		p := z.addr.Prefix(f)
		var labels []string
		var ok bool
		switch f {
		case addr.IPv4:
			labels, ok = reverseLabels(name, "in-addr.arpa.")
		case addr.IPv6:
			labels, ok = reverseLabels(name, "ip6.arpa.")
		}
		if !ok {
			continue
		}
		if rev, inside := classifyReverse(labels, f, p, name); inside {
			return rev, true
		}
	}
	return revName{}, false
}

// reverseLabels returns the labels of name in front of suffix, nearest to the
// root last.
func reverseLabels(name, suffix string) ([]string, bool) {
	if name == suffix {
		return nil, true
	}
	rest, ok := strings.CutSuffix(name, "."+suffix)
	if !ok {
		return nil, false
	}
	return strings.Split(rest, "."), true
}

func classifyReverse(labels []string, f addr.Family, p netip.Prefix, name string) (revName, bool) {
	// unit is the number of address bits per label, total the labels of a full name.
	unit, total := 8, 4
	if f == addr.IPv6 {
		unit, total = 4, 32
	}
	var b [16]byte
	valid := 0
	for i := len(labels) - 1; i >= 0 && valid < total; i-- {
		v, ok := parseReverseLabel(labels[i], f)
		if !ok {
			break
		}
		if unit == 8 {
			b[valid] = v
		} else {
			b[valid/2] |= v << (4 * (1 - valid%2))
		}
		valid++
	}
	bits := valid * unit
	var a netip.Addr
	if f == addr.IPv4 {
		a = netip.AddrFrom4([4]byte(b[:4]))
	} else {
		a = netip.AddrFrom16(b)
	}
	if bits < p.Bits() || !p.Contains(a) {
		return revName{}, false
	}
	rev := revName{exists: valid == len(labels)}
	rev.full = rev.exists && valid == total
	if rev.full {
		rev.addr = a
	}
	// The apex has as many labels as the prefix needs, rounded up.
	keep := (p.Bits() + unit - 1) / unit
	rev.apex = strings.Join(labels[len(labels)-keep:], ".") + name[len(strings.Join(labels, ".")):]
	return rev, true
}

// parseReverseLabel parses one octet (IPv4) or one nibble (IPv6) label.
func parseReverseLabel(s string, f addr.Family) (byte, bool) {
	if f == addr.IPv6 {
		if len(s) != 1 {
			return 0, false
		}
		v, err := strconv.ParseUint(s, 16, 4)
		return byte(v), err == nil
	}
	if len(s) == 0 || len(s) > 3 || (len(s) > 1 && s[0] == '0') {
		return 0, false
	}
	v, err := strconv.ParseUint(s, 10, 8)
	return byte(v), err == nil
}
