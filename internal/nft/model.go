// SPDX-License-Identifier: GPL-3.0-only

// Package nft builds the nftables rule sets of the gateway and the client. A Spec
// of plain structs is rendered into a Ruleset, a model that prints in nft syntax
// for the golden tests. On Linux, ApplyGateway and ApplyClient compile a Ruleset
// into one netlink transaction that replaces the table of podexit and touches no
// other table.
package nft

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/Ruakij/podexit/internal/addr"
)

// Table names. Each side owns exactly one table of the inet family.
const (
	GatewayTable = "podexit"
	// GatewayLimitTable holds the connection limit of the gateway. It has a table
	// of its own because the counters must survive the replacement of GatewayTable.
	GatewayLimitTable = "podexit-limit"
	ClientTable       = "podexit-client"
)

// Field is an expression a Match loads, written as in nft.
type Field string

// Fields a Match can load. The ip, ip6, tcp, udp, icmp and icmpv6 fields carry
// their dependencies (family, protocol) implicitly, as in nft.
const (
	IIfName   Field = "iifname"
	OIfName   Field = "oifname"
	NFProto   Field = "meta nfproto"
	L4Proto   Field = "meta l4proto"
	Mark      Field = "meta mark"
	IPSaddr   Field = "ip saddr"
	IPDaddr   Field = "ip daddr"
	IP6Saddr  Field = "ip6 saddr"
	IP6Daddr  Field = "ip6 daddr"
	TCPDport  Field = "tcp dport"
	UDPDport  Field = "udp dport"
	ICMPType  Field = "icmp type"
	ICMP6Type Field = "icmpv6 type"
)

// Payload returns the field of a raw payload expression at a byte aligned bit
// offset from the transport header, as nft writes it ("@th,336,32").
func Payload(bitOffset, bitLen int) Field {
	return Field("@th," + strconv.Itoa(bitOffset) + "," + strconv.Itoa(bitLen))
}

// Stmt is one statement of a rule: a match or an action.
type Stmt interface {
	fmt.Stringer
	stmt()
}

// Match compares the concatenation of Fields with a named set or with literal
// values. Several values form an anonymous set. Literal values are written as nft
// writes them: names for interfaces and protocols, numbers for ports, addresses or
// prefixes for address fields, 0x... for raw payloads.
type Match struct {
	Fields []Field
	// Not inverts the match.
	Not bool
	// Set names a set of the table. It is used when Values is empty.
	Set    string
	Values []string
}

// Is matches one field against literal values.
func Is(f Field, values ...string) Match { return Match{Fields: []Field{f}, Values: values} }

// IsNot matches one field against anything but the literal values.
func IsNot(f Field, values ...string) Match {
	return Match{Fields: []Field{f}, Not: true, Values: values}
}

// In matches the concatenation of fields against the elements of a named set.
func In(set string, fields ...Field) Match { return Match{Fields: fields, Set: set} }

// NotIn matches the concatenation of fields against anything but the elements of
// a named set.
func NotIn(set string, fields ...Field) Match {
	return Match{Fields: fields, Not: true, Set: set}
}

func (Match) stmt() {}

func (m Match) String() string {
	parts := make([]string, len(m.Fields))
	for i, f := range m.Fields {
		parts[i] = string(f)
	}
	s := strings.Join(parts, " . ")
	if m.Not {
		s += " !="
	}
	if len(m.Values) == 0 {
		return s + " @" + m.Set
	}
	vals := make([]string, len(m.Values))
	for i, v := range m.Values {
		vals[i] = quoteValue(m.Fields[0], v)
	}
	if len(vals) == 1 {
		return s + " " + vals[0]
	}
	return s + " { " + strings.Join(vals, ", ") + " }"
}

// quoteValue quotes interface names.
func quoteValue(f Field, v string) string {
	if f == IIfName || f == OIfName {
		return strconv.Quote(v)
	}
	return v
}

// CTMatch matches flags of the conntrack state ("state") or status ("status"). It
// matches if any of the flags is set.
type CTMatch struct {
	Key   string
	Flags []string
	// Not matches when none of the flags is set.
	Not bool
}

func (CTMatch) stmt() {}

func (c CTMatch) String() string {
	op := " "
	if c.Not {
		op = " != "
	}
	return "ct " + c.Key + op + strings.Join(c.Flags, ",")
}

// ConnLimit adds the value of Field to the dynamic set Set and matches while the
// set counts more than Over open connections for that value.
type ConnLimit struct {
	Set   string
	Field Field
	Over  uint32
}

func (ConnLimit) stmt() {}

func (l ConnLimit) String() string {
	return fmt.Sprintf("add @%s { %s ct count over %d }", l.Set, l.Field, l.Over)
}

// Verdict ends the evaluation of a rule with accept or drop.
type Verdict string

// Verdicts.
const (
	Accept Verdict = "accept"
	Drop   Verdict = "drop"
)

func (Verdict) stmt() {}

func (v Verdict) String() string { return string(v) }

// Reject answers with an ICMP admin-prohibited error, in the family of the packet.
type Reject struct{ Family addr.Family }

func (Reject) stmt() {}

func (r Reject) String() string {
	if r.Family == addr.IPv6 {
		return "reject with icmpv6 admin-prohibited"
	}
	return "reject with icmp admin-prohibited"
}

// SetMark sets the packet mark from a map keyed by From.
type SetMark struct {
	From Field
	Map  string
}

func (SetMark) stmt() {}

func (s SetMark) String() string { return "meta mark set " + string(s.From) + " map @" + s.Map }

// ClearMark clears the bits of Mask in the packet mark.
type ClearMark struct{ Mask uint32 }

func (ClearMark) stmt() {}

func (c ClearMark) String() string {
	return fmt.Sprintf("meta mark set meta mark & 0x%08x", ^c.Mask)
}

// CTMarkSet sets Bits in the conntrack mark and keeps its other bits.
type CTMarkSet struct{ Bits uint32 }

func (CTMarkSet) stmt() {}

func (c CTMarkSet) String() string { return fmt.Sprintf("ct mark set ct mark | 0x%08x", c.Bits) }

// CTMarkHas matches when any of Bits is set in the conntrack mark.
type CTMarkHas struct{ Bits uint32 }

func (CTMarkHas) stmt() {}

func (c CTMarkHas) String() string { return fmt.Sprintf("ct mark & 0x%08x != 0", c.Bits) }

// MarkSetBits sets Bits in the packet mark and keeps its other bits.
type MarkSetBits struct{ Bits uint32 }

func (MarkSetBits) stmt() {}

func (m MarkSetBits) String() string { return fmt.Sprintf("meta mark set meta mark | 0x%08x", m.Bits) }

// DNAT rewrites the destination. A zero Addr keeps the address, a zero Port keeps
// the port.
type DNAT struct {
	Family addr.Family
	Addr   netip.Addr
	Port   uint16
}

func (DNAT) stmt() {}

func (d DNAT) String() string { return natString("dnat", d.Family, d.Addr, d.Port) }

// SNAT rewrites the source address.
type SNAT struct{ Addr netip.Addr }

func (SNAT) stmt() {}

func (s SNAT) String() string { return natString("snat", addr.FamilyOf(s.Addr), s.Addr, 0) }

func natString(verb string, f addr.Family, a netip.Addr, port uint16) string {
	fam := "ip"
	if f == addr.IPv6 {
		fam = "ip6"
	}
	var to string
	switch {
	case a.IsValid() && f == addr.IPv6 && port != 0:
		to = "[" + a.String() + "]:" + strconv.Itoa(int(port))
	case a.IsValid() && port != 0:
		to = a.String() + ":" + strconv.Itoa(int(port))
	case a.IsValid():
		to = a.String()
	default:
		to = ":" + strconv.Itoa(int(port))
	}
	return verb + " " + fam + " to " + to
}

// Masquerade is source NAT to the address of the output interface.
type Masquerade struct{}

func (Masquerade) stmt() {}

func (Masquerade) String() string { return "masquerade" }

// ClampMSS lowers the MSS of TCP SYN packets to the MTU of the route.
type ClampMSS struct{}

func (ClampMSS) stmt() {}

func (ClampMSS) String() string {
	return "tcp flags & (syn | rst) == syn tcp option maxseg size set rt mtu"
}

// Rule is statements evaluated in order. Statements after a failed match are
// skipped.
type Rule struct{ Stmts []Stmt }

func (r Rule) String() string {
	parts := make([]string, len(r.Stmts))
	for i, s := range r.Stmts {
		parts[i] = s.String()
	}
	return strings.Join(parts, " ")
}

// Chain is a base chain with its rules.
type Chain struct {
	Name string
	// Type is "filter", "nat" or "route". A route chain at the output hook looks up
	// the route again when a rule changes the packet.
	Type string
	// Hook is prerouting, input, forward, output or postrouting.
	Hook     string
	Priority int
	// Policy is "drop" or "accept" for filter chains, empty for nat chains.
	Policy string
	Rules  []Rule
}

// KeyType is the data type of a set key or map value.
type KeyType string

// Key types.
const (
	TypeIPv4    KeyType = "ipv4_addr"
	TypeIPv6    KeyType = "ipv6_addr"
	TypeIfName  KeyType = "ifname"
	TypePort    KeyType = "inet_service"
	TypeMark    KeyType = "mark"
	TypeInetPrt KeyType = "inet_proto"
)

// Element is one entry of a set or map. Key has one value per key type. For an
// interval set the single key value is a prefix, an address range "a-b" or an
// address.
type Element struct {
	Key  []string
	Data string
}

// Set is a named set or, with a Data type, a map.
type Set struct {
	Name string
	Key  []KeyType
	// Data is the value type of a map, empty for a set.
	Data KeyType
	// Interval marks a set of address ranges. It has exactly one key type.
	Interval bool
	// Dynamic marks a set that rules add to.
	Dynamic  bool
	Elements []Element
}

// Ruleset is the content of one table.
type Ruleset struct {
	Name string
	// Keep leaves the table and what the kernel collected in its dynamic sets in
	// place and replaces only the rules. Without it the whole table is replaced.
	Keep   bool
	Sets   []Set
	Chains []Chain
}

// String prints the rule set in nft syntax, for the golden files. The text is
// not guaranteed to parse with nft.
func (rs Ruleset) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "table inet %s {\n", rs.Name)
	for _, s := range rs.Sets {
		kind := "set"
		if s.Data != "" {
			kind = "map"
		}
		keys := make([]string, len(s.Key))
		for i, k := range s.Key {
			keys[i] = string(k)
		}
		fmt.Fprintf(&b, "\t%s %s {\n\t\ttype %s", kind, s.Name, strings.Join(keys, " . "))
		if s.Data != "" {
			fmt.Fprintf(&b, " : %s", s.Data)
		}
		b.WriteString("\n")
		if s.Interval {
			b.WriteString("\t\tflags interval\n")
		}
		if s.Dynamic {
			b.WriteString("\t\tflags dynamic\n")
		}
		if len(s.Elements) > 0 {
			b.WriteString("\t\telements = {\n")
			for i, e := range s.Elements {
				vals := make([]string, len(e.Key))
				for j, v := range e.Key {
					vals[j] = quoteKey(s.Key[j], v)
				}
				line := strings.Join(vals, " . ")
				if s.Data != "" {
					line += " : " + e.Data
				}
				sep := ","
				if i == len(s.Elements)-1 {
					sep = ""
				}
				fmt.Fprintf(&b, "\t\t\t%s%s\n", line, sep)
			}
			b.WriteString("\t\t}\n")
		}
		b.WriteString("\t}\n")
	}
	for _, c := range rs.Chains {
		fmt.Fprintf(&b, "\tchain %s {\n\t\ttype %s hook %s priority %d;", c.Name, c.Type, c.Hook, c.Priority)
		if c.Policy != "" {
			fmt.Fprintf(&b, " policy %s;", c.Policy)
		}
		b.WriteString("\n")
		for _, r := range c.Rules {
			fmt.Fprintf(&b, "\t\t%s\n", r)
		}
		b.WriteString("\t}\n")
	}
	b.WriteString("}\n")
	return b.String()
}

func quoteKey(t KeyType, v string) string {
	if t == TypeIfName {
		return strconv.Quote(v)
	}
	return v
}
