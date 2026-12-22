// SPDX-License-Identifier: GPL-3.0-only

package nft

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"

	"github.com/Ruakij/podexit/internal/addr"
)

// reg0 is the first 32 bit register. Concatenated keys need the registers of their
// fields back to back, which the 16 byte registers 1 to 4 do not give for fields
// shorter than 16 bytes.
const reg0 = unix.NFT_REG32_00

// compiler turns a Ruleset into messages of one netlink batch.
type compiler struct {
	conn  *nftables.Conn
	table *nftables.Table
	sets  map[string]*nftables.Set
	// keys are the key types of the named sets.
	keys map[string][]KeyType
}

// compile queues the replacement of the table of rs: create it if missing, delete
// it with everything in it and create it again, all in the batch of conn. The
// kernel applies the batch atomically. A table with Keep is not deleted, the
// rules of its chains are flushed and added again.
func compile(conn *nftables.Conn, rs Ruleset) error {
	c := &compiler{
		conn:  conn,
		table: &nftables.Table{Name: rs.Name, Family: nftables.TableFamilyINet},
		sets:  map[string]*nftables.Set{},
		keys:  map[string][]KeyType{},
	}
	conn.AddTable(c.table)
	if !rs.Keep {
		conn.DelTable(c.table)
		conn.AddTable(c.table)
	}
	for _, s := range rs.Sets {
		if err := c.addSet(s); err != nil {
			return fmt.Errorf("set %s: %w", s.Name, err)
		}
	}
	for _, ch := range rs.Chains {
		if err := c.addChain(ch, rs.Keep); err != nil {
			return fmt.Errorf("chain %s: %w", ch.Name, err)
		}
	}
	return nil
}

var hooks = map[string]*nftables.ChainHook{
	"prerouting":  nftables.ChainHookPrerouting,
	"input":       nftables.ChainHookInput,
	"forward":     nftables.ChainHookForward,
	"output":      nftables.ChainHookOutput,
	"postrouting": nftables.ChainHookPostrouting,
}

func (c *compiler) addChain(ch Chain, flush bool) error {
	hook, ok := hooks[ch.Hook]
	if !ok {
		return fmt.Errorf("unknown hook %q", ch.Hook)
	}
	nch := &nftables.Chain{
		Name:     ch.Name,
		Table:    c.table,
		Type:     nftables.ChainType(ch.Type),
		Hooknum:  hook,
		Priority: nftables.ChainPriorityRef(nftables.ChainPriority(ch.Priority)),
	}
	switch ch.Policy {
	case "":
	case "drop":
		nch.Policy = new(nftables.ChainPolicy)
		*nch.Policy = nftables.ChainPolicyDrop
	case "accept":
		nch.Policy = new(nftables.ChainPolicy)
		*nch.Policy = nftables.ChainPolicyAccept
	default:
		return fmt.Errorf("unknown policy %q", ch.Policy)
	}
	c.conn.AddChain(nch)
	if flush {
		c.conn.FlushChain(nch)
	}
	for i, r := range ch.Rules {
		exprs, err := c.rule(r)
		if err != nil {
			return fmt.Errorf("rule %d (%s): %w", i+1, r, err)
		}
		c.conn.AddRule(&nftables.Rule{Table: c.table, Chain: nch, Exprs: exprs})
	}
	return nil
}

// keyInfo describes how a key type is encoded.
type keyInfo struct {
	typ  nftables.SetDatatype
	size int
	// parse encodes a text value to size bytes.
	parse func(string) ([]byte, error)
}

func parseAddr(want addr.Family) func(string) ([]byte, error) {
	return func(s string) ([]byte, error) {
		a, err := netip.ParseAddr(s)
		if err != nil || addr.FamilyOf(a) != want {
			return nil, fmt.Errorf("%q is not an IPv%s address", s, famDigit(want))
		}
		return a.AsSlice(), nil
	}
}

// parseIfName encodes an interface name. The empty name is an error: it would
// become an all-zero element that matches no interface and hides a missing name.
func parseIfName(s string) ([]byte, error) {
	if s == "" {
		return nil, errors.New("interface name is empty")
	}
	if len(s) >= 16 {
		return nil, fmt.Errorf("interface name %q is too long", s)
	}
	b := make([]byte, 16)
	copy(b, s)
	return b, nil
}

func parseUint(bits int, names map[string]uint64, order binary.AppendByteOrder) func(string) ([]byte, error) {
	return func(s string) ([]byte, error) {
		v, ok := names[s]
		if !ok {
			var err error
			if v, err = strconv.ParseUint(s, 0, bits); err != nil {
				return nil, fmt.Errorf("invalid number %q", s)
			}
		}
		switch bits {
		case 8:
			return []byte{byte(v)}, nil
		case 16:
			return order.AppendUint16(nil, uint16(v)), nil
		}
		return order.AppendUint32(nil, uint32(v)), nil
	}
}

var protoNames = map[string]uint64{"icmp": unix.IPPROTO_ICMP, "tcp": unix.IPPROTO_TCP, "udp": unix.IPPROTO_UDP, "icmpv6": unix.IPPROTO_ICMPV6}

var keyInfos = map[KeyType]keyInfo{
	TypeIPv4:    {nftables.TypeIPAddr, 4, parseAddr(addr.IPv4)},
	TypeIPv6:    {nftables.TypeIP6Addr, 16, parseAddr(addr.IPv6)},
	TypeIfName:  {nftables.TypeIFName, 16, parseIfName},
	TypePort:    {nftables.TypeInetService, 2, parseUint(16, nil, binary.BigEndian)},
	TypeMark:    {nftables.TypeMark, 4, parseUint(32, nil, binary.NativeEndian)},
	TypeInetPrt: {nftables.TypeInetProto, 1, parseUint(8, protoNames, binary.BigEndian)},
}

// padded is the size of a value in a concatenation, rounded up to a register.
func padded(n int) int { return (n + 3) &^ 3 }

// maxElems bounds the elements of one netlink message. They are nested in one
// attribute, whose length field has 16 bits.
const maxElems = 512

func (c *compiler) addSet(s Set) error {
	if len(s.Key) == 0 || s.Interval && len(s.Key) != 1 {
		return errors.New("invalid key")
	}
	set := &nftables.Set{
		Table:         c.table,
		Name:          s.Name,
		Interval:      s.Interval,
		Dynamic:       s.Dynamic,
		Concatenation: len(s.Key) > 1,
		KeyByteOrder:  binaryutil.BigEndian,
	}
	var types []nftables.SetDatatype
	for _, k := range s.Key {
		info, ok := keyInfos[k]
		if !ok {
			return fmt.Errorf("unknown key type %q", k)
		}
		types = append(types, info.typ)
	}
	if len(types) == 1 {
		set.KeyType = types[0]
		if s.Key[0] == TypeMark {
			set.KeyByteOrder = binaryutil.NativeEndian
		}
	} else {
		var err error
		if set.KeyType, err = nftables.ConcatSetType(types...); err != nil {
			return err
		}
	}
	if s.Data != "" {
		info, ok := keyInfos[s.Data]
		if !ok {
			return fmt.Errorf("unknown data type %q", s.Data)
		}
		set.IsMap, set.DataType = true, info.typ
	}
	var elems []nftables.SetElement
	for _, e := range s.Elements {
		if len(e.Key) != len(s.Key) {
			return fmt.Errorf("element %v has %d key values, want %d", e.Key, len(e.Key), len(s.Key))
		}
		if s.Interval {
			lo, hi, err := parseSpan(e.Key[0])
			if err != nil {
				return err
			}
			end := hi.Next()
			if !end.IsValid() {
				return fmt.Errorf("range %s reaches the end of the address space", e.Key[0])
			}
			elems = append(elems, nftables.SetElement{Key: lo.AsSlice()}, nftables.SetElement{Key: end.AsSlice(), IntervalEnd: true})
			continue
		}
		key, err := encodeKey(s.Key, e.Key)
		if err != nil {
			return err
		}
		el := nftables.SetElement{Key: key}
		if s.Data != "" {
			if el.Val, err = keyInfos[s.Data].parse(e.Data); err != nil {
				return err
			}
		}
		elems = append(elems, el)
	}
	if err := c.conn.AddSet(set, nil); err != nil {
		return err
	}
	for chunk := range slices.Chunk(elems, maxElems) {
		if err := c.conn.SetAddElements(set, chunk); err != nil {
			return err
		}
	}
	c.sets[s.Name] = set
	c.keys[s.Name] = s.Key
	return nil
}

// encodeKey encodes the values of one element. A concatenation pads each value to
// a register.
func encodeKey(types []KeyType, vals []string) ([]byte, error) {
	var out []byte
	for i, t := range types {
		b, err := keyInfos[t].parse(vals[i])
		if err != nil {
			return nil, err
		}
		if len(types) > 1 {
			b = append(b, make([]byte, padded(len(b))-len(b))...)
		}
		out = append(out, b...)
	}
	return out, nil
}

// parseSpan reads a prefix, an address or an address range "lo-hi".
func parseSpan(s string) (lo, hi netip.Addr, err error) {
	if l, h, ok := strings.Cut(s, "-"); ok {
		if lo, err = netip.ParseAddr(l); err == nil {
			hi, err = netip.ParseAddr(h)
		}
		return lo, hi, err
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		p = p.Masked()
		return p.Addr(), lastAddr(p), nil
	}
	lo, err = netip.ParseAddr(s)
	return lo, lo, err
}

// field describes how a Field is loaded and compared.
type field struct {
	size int
	// load puts the value into reg.
	load func(reg uint32) []expr.Any
	typ  KeyType
	// parse encodes a literal, empty for the types of keyInfos.
	parse func(string) ([]byte, error)
	// mask is true for address fields, which accept prefixes.
	prefix bool
	// deps are the conditions the field only makes sense under, as "nfproto=ipv4".
	deps []string
}

func meta(key expr.MetaKey) func(uint32) []expr.Any {
	return func(reg uint32) []expr.Any { return []expr.Any{&expr.Meta{Key: key, Register: reg}} }
}

func payload(base expr.PayloadBase, off, n uint32) func(uint32) []expr.Any {
	return func(reg uint32) []expr.Any {
		return []expr.Any{&expr.Payload{DestRegister: reg, Base: base, Offset: off, Len: n}}
	}
}

var icmpTypes = map[string]uint64{
	"echo-reply": 0, "destination-unreachable": 3, "echo-request": 8, "time-exceeded": 11, "parameter-problem": 12,
}

var icmp6Types = map[string]uint64{
	"destination-unreachable": 1, "packet-too-big": 2, "time-exceeded": 3, "parameter-problem": 4,
	"echo-request": 128, "echo-reply": 129,
	"nd-router-solicit": 133, "nd-router-advert": 134, "nd-neighbor-solicit": 135, "nd-neighbor-advert": 136,
}

var nfprotoNames = map[string]uint64{"ipv4": unix.NFPROTO_IPV4, "ipv6": unix.NFPROTO_IPV6}

var (
	nh = expr.PayloadBaseNetworkHeader
	th = expr.PayloadBaseTransportHeader
)

var fields = map[Field]field{
	IIfName:   {16, meta(expr.MetaKeyIIFNAME), TypeIfName, nil, false, nil},
	OIfName:   {16, meta(expr.MetaKeyOIFNAME), TypeIfName, nil, false, nil},
	NFProto:   {1, meta(expr.MetaKeyNFPROTO), TypeInetPrt, parseUint(8, nfprotoNames, binary.BigEndian), false, nil},
	L4Proto:   {1, meta(expr.MetaKeyL4PROTO), TypeInetPrt, nil, false, nil},
	Mark:      {4, meta(expr.MetaKeyMARK), TypeMark, nil, false, nil},
	IPSaddr:   {4, payload(nh, 12, 4), TypeIPv4, nil, true, []string{"nfproto=ipv4"}},
	IPDaddr:   {4, payload(nh, 16, 4), TypeIPv4, nil, true, []string{"nfproto=ipv4"}},
	IP6Saddr:  {16, payload(nh, 8, 16), TypeIPv6, nil, true, []string{"nfproto=ipv6"}},
	IP6Daddr:  {16, payload(nh, 24, 16), TypeIPv6, nil, true, []string{"nfproto=ipv6"}},
	TCPDport:  {2, payload(th, 2, 2), TypePort, nil, false, []string{"l4proto=tcp"}},
	UDPDport:  {2, payload(th, 2, 2), TypePort, nil, false, []string{"l4proto=udp"}},
	ICMPType:  {1, payload(th, 0, 1), TypeInetPrt, parseUint(8, icmpTypes, binary.BigEndian), false, []string{"nfproto=ipv4", "l4proto=icmp"}},
	ICMP6Type: {1, payload(th, 0, 1), TypeInetPrt, parseUint(8, icmp6Types, binary.BigEndian), false, []string{"nfproto=ipv6", "l4proto=icmpv6"}},
}

// lookupField resolves a Field, including raw payloads like "@th,336,32".
func lookupField(f Field) (field, error) {
	if fi, ok := fields[f]; ok {
		return fi, nil
	}
	rest, ok := strings.CutPrefix(string(f), "@th,")
	if !ok {
		return field{}, fmt.Errorf("unknown field %q", f)
	}
	offS, lenS, ok := strings.Cut(rest, ",")
	off, err1 := strconv.Atoi(offS)
	n, err2 := strconv.Atoi(lenS)
	if !ok || err1 != nil || err2 != nil || off%8 != 0 || n%8 != 0 || n <= 0 {
		return field{}, fmt.Errorf("invalid raw payload %q, want @th,<bit offset>,<bit length> in whole bytes", f)
	}
	size := n / 8
	return field{
		size: size,
		load: payload(th, uint32(off/8), uint32(size)),
		parse: func(s string) ([]byte, error) {
			b, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
			if err != nil || len(b) != size {
				return nil, fmt.Errorf("raw payload value %q is not %d bytes of hex", s, size)
			}
			return b, nil
		},
	}, nil
}

func (f field) encode(s string) ([]byte, error) {
	switch {
	case f.parse != nil:
		return f.parse(s)
	case f.typ == TypeInetPrt:
		return keyInfos[TypeInetPrt].parse(s)
	}
	return keyInfos[f.typ].parse(s)
}

// ruleCtx tracks the conditions already in the rule, so each dependency is added once.
type ruleCtx struct {
	seen map[string]bool
	out  []expr.Any
}

func (r *ruleCtx) dep(key string) {
	if r.seen[key] {
		return
	}
	r.seen[key] = true
	name, v, _ := strings.Cut(key, "=")
	if name == "nfproto" {
		r.out = append(r.out,
			&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: reg0},
			&expr.Cmp{Op: expr.CmpOpEq, Register: reg0, Data: []byte{byte(nfprotoNames[v])}})
		return
	}
	r.out = append(r.out,
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: reg0},
		&expr.Cmp{Op: expr.CmpOpEq, Register: reg0, Data: []byte{byte(protoNames[v])}})
}

func (c *compiler) rule(r Rule) ([]expr.Any, error) {
	rc := &ruleCtx{seen: map[string]bool{}}
	for _, s := range r.Stmts {
		if err := c.stmt(rc, s); err != nil {
			return nil, err
		}
	}
	return rc.out, nil
}

func (c *compiler) stmt(rc *ruleCtx, s Stmt) error {
	switch s := s.(type) {
	case Match:
		return c.match(rc, s)
	case CTMatch:
		return ctMatch(rc, s)
	case ConnLimit:
		return c.connLimit(rc, s)
	case Verdict:
		kind := expr.VerdictAccept
		if s == Drop {
			kind = expr.VerdictDrop
		}
		rc.out = append(rc.out, &expr.Verdict{Kind: kind})
	case Reject:
		code := uint8(13) // ICMP administratively prohibited
		if s.Family == addr.IPv6 {
			code = 1 // ICMPv6 administratively prohibited
		}
		rc.out = append(rc.out, &expr.Reject{Type: unix.NFT_REJECT_ICMP_UNREACH, Code: code})
	case SetMark:
		return c.setMark(rc, s)
	case ClearMark:
		rc.out = append(rc.out,
			&expr.Meta{Key: expr.MetaKeyMARK, Register: reg0},
			&expr.Bitwise{SourceRegister: reg0, DestRegister: reg0, Len: 4, Mask: binaryutil.NativeEndian.PutUint32(^s.Mask), Xor: make([]byte, 4)},
			&expr.Meta{Key: expr.MetaKeyMARK, SourceRegister: true, Register: reg0},
		)
	case CTMarkSet:
		rc.out = append(rc.out, markSetBits(&expr.Ct{Key: expr.CtKeyMARK, Register: reg0}, &expr.Ct{Key: expr.CtKeyMARK, SourceRegister: true, Register: reg0}, s.Bits)...)
	case MarkSetBits:
		rc.out = append(rc.out, markSetBits(&expr.Meta{Key: expr.MetaKeyMARK, Register: reg0}, &expr.Meta{Key: expr.MetaKeyMARK, SourceRegister: true, Register: reg0}, s.Bits)...)
	case CTMarkHas:
		rc.out = append(rc.out,
			&expr.Ct{Key: expr.CtKeyMARK, Register: reg0},
			&expr.Bitwise{SourceRegister: reg0, DestRegister: reg0, Len: 4, Mask: binaryutil.NativeEndian.PutUint32(s.Bits), Xor: make([]byte, 4)},
			&expr.Cmp{Op: expr.CmpOpNeq, Register: reg0, Data: make([]byte, 4)},
		)
	case DNAT:
		return dnat(rc, s)
	case SNAT:
		return snat(rc, s)
	case Masquerade:
		rc.out = append(rc.out, &expr.Masq{})
	case ClampMSS:
		clampMSS(rc)
	default:
		return fmt.Errorf("unknown statement %T", s)
	}
	return nil
}

func (c *compiler) match(rc *ruleCtx, m Match) error {
	if len(m.Fields) == 0 {
		return errors.New("match without a field")
	}
	infos := make([]field, len(m.Fields))
	for i, f := range m.Fields {
		fi, err := lookupField(f)
		if err != nil {
			return err
		}
		infos[i] = fi
		for _, d := range fi.deps {
			rc.dep(d)
		}
	}
	if len(m.Values) == 0 {
		return c.matchSet(rc, m, infos)
	}
	if len(m.Fields) != 1 {
		return errors.New("literal values need one field")
	}
	fi := infos[0]
	op := expr.CmpOpEq
	if m.Not {
		op = expr.CmpOpNeq
	}
	rc.out = append(rc.out, fi.load(reg0)...)
	if len(m.Values) > 1 {
		return c.anonymousSet(rc, m, fi)
	}
	data, mask, err := encodeLiteral(fi, m.Values[0])
	if err != nil {
		return err
	}
	if mask != nil {
		rc.out = append(rc.out, &expr.Bitwise{SourceRegister: reg0, DestRegister: reg0, Len: uint32(fi.size), Mask: mask, Xor: make([]byte, fi.size)})
	}
	rc.out = append(rc.out, &expr.Cmp{Op: op, Register: reg0, Data: data})
	if !m.Not && len(m.Fields) == 1 && (m.Fields[0] == NFProto || m.Fields[0] == L4Proto) {
		name := "nfproto"
		if m.Fields[0] == L4Proto {
			name = "l4proto"
		}
		rc.seen[name+"="+m.Values[0]] = true
	}
	return nil
}

// encodeLiteral returns the compare data and, for a prefix shorter than the
// address, the mask to apply first.
func encodeLiteral(fi field, v string) (data, mask []byte, err error) {
	if fi.prefix {
		if p, err := netip.ParsePrefix(v); err == nil {
			p = p.Masked()
			mask = make([]byte, fi.size)
			for i := 0; i < p.Bits(); i++ {
				mask[i/8] |= 0x80 >> (i % 8)
			}
			if p.Bits() == fi.size*8 {
				mask = nil
			}
			return p.Addr().AsSlice(), mask, nil
		}
	}
	data, err = fi.encode(v)
	return data, nil, err
}

func (c *compiler) matchSet(rc *ruleCtx, m Match, infos []field) error {
	set, ok := c.sets[m.Set]
	if !ok {
		return fmt.Errorf("unknown set %q", m.Set)
	}
	reg := uint32(reg0)
	for _, fi := range infos {
		rc.out = append(rc.out, fi.load(reg)...)
		reg += uint32(padded(fi.size) / 4)
	}
	rc.out = append(rc.out, &expr.Lookup{SourceRegister: reg0, SetName: set.Name, SetID: set.ID, Invert: m.Not})
	return nil
}

// anonymousSet matches a field against several literals, with a set that lives in
// the rule.
func (c *compiler) anonymousSet(rc *ruleCtx, m Match, fi field) error {
	if fi.prefix {
		return errors.New("a list of addresses needs a named set")
	}
	var typ nftables.SetDatatype
	switch m.Fields[0] {
	case ICMPType:
		typ = nftables.TypeICMPType
	case ICMP6Type:
		typ = nftables.TypeICMP6Type
	default:
		typ = keyInfos[fi.typ].typ
	}
	set := &nftables.Set{Table: c.table, Anonymous: true, Constant: true, KeyType: typ, KeyByteOrder: binaryutil.BigEndian}
	var elems []nftables.SetElement
	for _, v := range m.Values {
		b, err := fi.encode(v)
		if err != nil {
			return err
		}
		elems = append(elems, nftables.SetElement{Key: b})
	}
	if err := c.conn.AddSet(set, elems); err != nil {
		return err
	}
	rc.out = append(rc.out, &expr.Lookup{SourceRegister: reg0, SetName: set.Name, SetID: set.ID, Invert: m.Not})
	return nil
}

// markSetBits loads a mark, sets bits in it and stores it again.
func markSetBits(load, store expr.Any, bits uint32) []expr.Any {
	return []expr.Any{
		load,
		&expr.Bitwise{SourceRegister: reg0, DestRegister: reg0, Len: 4, Mask: binaryutil.NativeEndian.PutUint32(^bits), Xor: binaryutil.NativeEndian.PutUint32(bits)},
		store,
	}
}

func ctMatch(rc *ruleCtx, m CTMatch) error {
	key, bits := expr.CtKeySTATE, map[string]uint32{
		"invalid": expr.CtStateBitINVALID, "established": expr.CtStateBitESTABLISHED,
		"related": expr.CtStateBitRELATED, "new": expr.CtStateBitNEW,
	}
	switch m.Key {
	case "state":
	case "status":
		key, bits = expr.CtKeySTATUS, map[string]uint32{"confirmed": 1 << 3, "dnat": 1 << 5}
	default:
		return fmt.Errorf("unknown ct key %q", m.Key)
	}
	var mask uint32
	for _, f := range m.Flags {
		b, ok := bits[f]
		if !ok {
			return fmt.Errorf("unknown ct %s flag %q", m.Key, f)
		}
		mask |= b
	}
	op := expr.CmpOpNeq
	if m.Not {
		op = expr.CmpOpEq
	}
	rc.out = append(rc.out,
		&expr.Ct{Register: reg0, Key: key},
		&expr.Bitwise{SourceRegister: reg0, DestRegister: reg0, Len: 4, Mask: binaryutil.NativeEndian.PutUint32(mask), Xor: make([]byte, 4)},
		&expr.Cmp{Op: op, Register: reg0, Data: make([]byte, 4)},
	)
	return nil
}

// connLimit adds the field to the dynamic set, with a connlimit expression of its
// own for every value, and ends the rule unless that counts more than the limit.
func (c *compiler) connLimit(rc *ruleCtx, l ConnLimit) error {
	set, ok := c.sets[l.Set]
	if !ok {
		return fmt.Errorf("unknown set %q", l.Set)
	}
	fi, err := lookupField(l.Field)
	if err != nil {
		return err
	}
	for _, d := range fi.deps {
		rc.dep(d)
	}
	rc.out = append(rc.out, fi.load(reg0)...)
	rc.out = append(rc.out, &expr.Dynset{
		SrcRegKey: reg0, SetName: set.Name, SetID: set.ID, Operation: uint32(unix.NFT_DYNSET_OP_ADD),
		Exprs: []expr.Any{&expr.Connlimit{Count: l.Over, Flags: expr.NFT_CONNLIMIT_F_INV}},
	})
	return nil
}

func (c *compiler) setMark(rc *ruleCtx, s SetMark) error {
	set, ok := c.sets[s.Map]
	if !ok {
		return fmt.Errorf("unknown map %q", s.Map)
	}
	fi, err := lookupField(s.From)
	if err != nil {
		return err
	}
	for _, d := range fi.deps {
		rc.dep(d)
	}
	rc.out = append(rc.out, fi.load(reg0)...)
	rc.out = append(rc.out,
		&expr.Lookup{SourceRegister: reg0, DestRegister: reg0, IsDestRegSet: true, SetName: set.Name, SetID: set.ID},
		&expr.Meta{Key: expr.MetaKeyMARK, SourceRegister: true, Register: reg0},
	)
	return nil
}

func natFamily(f addr.Family) uint32 {
	if f == addr.IPv6 {
		return unix.NFPROTO_IPV6
	}
	return unix.NFPROTO_IPV4
}

func dnat(rc *ruleCtx, d DNAT) error {
	n := &expr.NAT{Type: expr.NATTypeDestNAT, Family: natFamily(d.Family)}
	if !d.Addr.IsValid() && d.Port == 0 {
		return errors.New("dnat without address and port")
	}
	// The address takes up to four registers, so the port goes behind them.
	if d.Addr.IsValid() {
		rc.out = append(rc.out, &expr.Immediate{Register: reg0, Data: d.Addr.AsSlice()})
		n.RegAddrMin = reg0
	}
	if d.Port != 0 {
		rc.out = append(rc.out, &expr.Immediate{Register: reg0 + 4, Data: binaryutil.BigEndian.PutUint16(d.Port)})
		n.RegProtoMin = reg0 + 4
	}
	rc.out = append(rc.out, n)
	return nil
}

func snat(rc *ruleCtx, s SNAT) error {
	if !s.Addr.IsValid() {
		return errors.New("snat without address")
	}
	rc.out = append(rc.out,
		&expr.Immediate{Register: reg0, Data: s.Addr.AsSlice()},
		&expr.NAT{Type: expr.NATTypeSourceNAT, Family: natFamily(addr.FamilyOf(s.Addr)), RegAddrMin: reg0})
	return nil
}

// clampMSS sets the MSS option of SYN packets (SYN set, RST clear) to the MSS of
// the route.
func clampMSS(rc *ruleCtx) {
	rc.dep("l4proto=tcp")
	rc.out = append(rc.out,
		&expr.Payload{DestRegister: reg0, Base: th, Offset: 13, Len: 1},
		&expr.Bitwise{SourceRegister: reg0, DestRegister: reg0, Len: 1, Mask: []byte{0x06}, Xor: []byte{0}},
		&expr.Cmp{Op: expr.CmpOpEq, Register: reg0, Data: []byte{0x02}},
		&expr.Rt{Register: reg0, Key: expr.RtTCPMSS},
		&expr.Byteorder{DestRegister: reg0, SourceRegister: reg0, Op: expr.ByteorderHton, Len: 2, Size: 2},
		&expr.Exthdr{SourceRegister: reg0, Type: 2, Offset: 2, Len: 2, Op: expr.ExthdrOpTcpopt},
	)
}
