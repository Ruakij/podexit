// SPDX-License-Identifier: GPL-3.0-only

// Package api defines the control protocol between the client sidecar and the
// gateway: JSON messages in single UDP datagrams, each with a protocol version.
//
// hello is a query from the client to the gateway pod IP on ControlPort, over
// eth0. The gateway identifies the pod by the source IP. echo goes to the gateway
// tunnel address over the tunnel and proves the tunnel works in both directions.
// Neither message changes state on the gateway, and neither carries a secret.
package api

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"

	"github.com/Ruakij/podexit/internal/addr"
)

const (
	// ProtocolVersion is the version this build speaks and writes.
	ProtocolVersion = 1
	// MinProtocolVersion is the oldest version this build still reads. A client
	// below the gateway minimum gets StatusStale and stays locked.
	MinProtocolVersion = 1
	// NonceBytes is the size of the nonce before hex encoding.
	NonceBytes = 16

	// ControlPort is the UDP port of the control server on the gateway pod IP.
	ControlPort = 4790

	// MaxDatagram is the largest message in bytes. It fits one unfragmented UDP
	// datagram on the IPv6 minimum MTU of 1280 (minus 40 bytes IPv6 and 8 bytes UDP
	// header), so neither side ever depends on fragmentation.
	MaxDatagram = 1232
)

// Type names a message on the wire.
type Type string

const (
	TypeHello      Type = "hello"
	TypeHelloReply Type = "hello-reply"
	TypeEcho       Type = "echo"
	TypeEchoReply  Type = "echo-reply"
)

// Status is the outcome of a hello.
type Status string

const (
	// StatusOK means the reply carries the tunnel parameters.
	StatusOK Status = "ok"
	// StatusUnknown means the pod is not in the gateway watch cache yet. The client
	// retries.
	StatusUnknown Status = "unknown"
	// StatusCollision means another pod holds the static address of this one. The
	// client stays locked.
	StatusCollision Status = "collision"
	// StatusStale means the client protocol version is below the gateway minimum.
	// The client stays locked until the pod is replaced.
	StatusStale Status = "stale"
)

// Valid reports whether s is one of the defined statuses.
func (s Status) Valid() bool {
	switch s {
	case StatusOK, StatusUnknown, StatusCollision, StatusStale:
		return true
	}
	return false
}

// UnmarshalText implements encoding.TextUnmarshaler, so an unknown status fails
// decoding instead of passing through.
func (s *Status) UnmarshalText(b []byte) error {
	v := Status(b)
	if !v.Valid() {
		return fmt.Errorf("invalid status %q", b)
	}
	*s = v
	return nil
}

// Header is the part every message starts with. Marshal fills it in, a message
// built by hand leaves it zero.
type Header struct {
	Version int  `json:"v"`
	Type    Type `json:"type"`
}

// Message is one of Hello, HelloReply, Echo and EchoReply, always as a pointer
// from Unmarshal.
type Message interface {
	// Validate checks the content beyond what decoding checks.
	Validate() error
	// MessageType returns the type tag of the message.
	MessageType() Type
}

// Addrs holds the tunnel addresses of one side per inner family. A zero address
// means the family is not routed.
type Addrs struct {
	IPv4 netip.Addr `json:"ipv4,omitzero"`
	IPv6 netip.Addr `json:"ipv6,omitzero"`
}

// MaxVXLANID is the largest VXLAN network identifier, which has 24 bits.
const MaxVXLANID = 1<<24 - 1

// Port is a UDP port the tunnel driver uses on the gateway pod IP.
type Port struct {
	// Family is the inner family the port carries. Zero: both.
	Family addr.Family `json:"family,omitempty"`
	// Proto is "udp".
	Proto  string `json:"proto"`
	Number uint16 `json:"port"`
}

// Hello asks the gateway for the tunnel parameters of the calling pod.
type Hello struct {
	Header
	// ClientVersion is the version of the client binary, for logs and for
	// the stale-sidecar warning.
	ClientVersion string `json:"clientVersion"`
}

// HelloReply carries the tunnel parameters for StatusOK. For every other status
// only Status, Message, GatewayVersion and InstanceID are set.
type HelloReply struct {
	Header
	Status Status `json:"status"`
	// Message is a short human readable reason for a status other than ok.
	Message string `json:"message,omitempty"`
	// Pod and Gateway are the tunnel addresses of both ends.
	Pod     Addrs `json:"pod,omitzero"`
	Gateway Addrs `json:"gateway,omitzero"`
	// Driver is the tunnel driver name.
	Driver string `json:"driver,omitempty"`
	// Ports are the UDP ports of the driver on the gateway pod IP. Empty for ipip.
	Ports []Port `json:"ports,omitempty"`
	// VXLANID is the VNI of the vxlan driver. Zero or absent means the driver
	// default, which the gateway and the client share.
	VXLANID uint32 `json:"vxlanId,omitempty"`
	// Outer is the family of the outer packets, the pod IP family.
	Outer addr.Family `json:"outer,omitempty"`
	// Families are the inner families the tunnel carries for this pod.
	Families []addr.Family `json:"families,omitempty"`
	// MTU is the tunnel MTU the gateway computed. The client lowers it to what its
	// own eth0 allows.
	MTU int `json:"mtu,omitempty"`
	// DNS are the gateway tunnel addresses that serve DNS.
	DNS []netip.Addr `json:"dns,omitempty"`
	// GatewayVersion is the version of the gateway binary.
	GatewayVersion string `json:"gatewayVersion,omitempty"`
	// InstanceID is random per gateway agent start. A change tells the client to
	// hello again.
	InstanceID string `json:"instanceId,omitempty"`
	// ParamsDigest is an opaque digest over everything above that configures the
	// tunnel. A change tells the client to hello again.
	ParamsDigest string `json:"paramsDigest,omitempty"`
	// Nonce is a random value per peer, 16 bytes in hex. The echo replies repeat
	// it, so only the gateway that answered the hello, not a pod that took over
	// its address, can answer an echo. It travels over eth0 to the pod only.
	// Required with status ok.
	Nonce string `json:"nonce,omitempty"`
}

// Echo is the keepalive probe, sent per inner family to the gateway tunnel address.
type Echo struct {
	Header
	// Seq is copied into the reply, so the client matches replies to requests.
	Seq uint64 `json:"seq"`
}

// EchoReply answers an Echo.
type EchoReply struct {
	Header
	Seq          uint64 `json:"seq"`
	InstanceID   string `json:"instanceId"`
	ParamsDigest string `json:"paramsDigest"`
	// Nonce is the nonce of the hello reply, required.
	Nonce string `json:"nonce,omitempty"`
	// Families are the inner families that are available on the gateway right now.
	// A family that disappears (exit without IPv6) shows here before any hello.
	Families []addr.Family `json:"families"`
}

func (*Hello) MessageType() Type      { return TypeHello }
func (*HelloReply) MessageType() Type { return TypeHelloReply }
func (*Echo) MessageType() Type       { return TypeEcho }
func (*EchoReply) MessageType() Type  { return TypeEchoReply }

const maxVersionString = 64

// Validate implements Message.
func (m *Hello) Validate() error {
	if m.ClientVersion == "" || len(m.ClientVersion) > maxVersionString {
		return errors.New("clientVersion must be 1 to 64 bytes")
	}
	return nil
}

// Validate implements Message.
func (m *HelloReply) Validate() error {
	if !m.Status.Valid() {
		return fmt.Errorf("invalid status %q", m.Status)
	}
	if m.InstanceID == "" {
		return errors.New("instanceId is missing")
	}
	if m.Status != StatusOK {
		return nil
	}
	var errs []error
	if m.Driver == "" {
		errs = append(errs, errors.New("driver is missing"))
	}
	if m.MTU < 576 || m.MTU > 65535 {
		errs = append(errs, fmt.Errorf("mtu %d out of range", m.MTU))
	}
	if m.Outer != addr.IPv4 && m.Outer != addr.IPv6 {
		errs = append(errs, errors.New("outer family is missing"))
	}
	if len(m.Families) == 0 {
		errs = append(errs, errors.New("families is empty"))
	}
	for _, f := range m.Families {
		if f != addr.IPv4 && f != addr.IPv6 {
			errs = append(errs, fmt.Errorf("invalid family %d", uint8(f)))
			continue
		}
		if err := checkAddr(m.Pod, f, "pod"); err != nil {
			errs = append(errs, err)
		}
		if err := checkAddr(m.Gateway, f, "gateway"); err != nil {
			errs = append(errs, err)
		}
	}
	for _, p := range m.Ports {
		if p.Proto != "udp" || p.Number == 0 {
			errs = append(errs, fmt.Errorf("invalid port %s/%d", p.Proto, p.Number))
		}
	}
	if m.VXLANID > MaxVXLANID {
		errs = append(errs, fmt.Errorf("vxlanId %d out of range", m.VXLANID))
	}
	if m.ParamsDigest == "" {
		errs = append(errs, errors.New("paramsDigest is missing"))
	}
	if err := checkNonce(m.Nonce, m.Status == StatusOK); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// checkAddr requires the address of family f in a, and of the right family.
func checkAddr(a Addrs, f addr.Family, who string) error {
	v := a.IPv4
	if f == addr.IPv6 {
		v = a.IPv6
	}
	if !v.IsValid() || addr.FamilyOf(v) != f || v.Is4In6() {
		return fmt.Errorf("%s %s address is missing or of the wrong family", who, f)
	}
	return nil
}

// Validate implements Message.
func (m *Echo) Validate() error { return nil }

// Validate implements Message.
func (m *EchoReply) Validate() error {
	if m.InstanceID == "" {
		return errors.New("instanceId is missing")
	}
	return checkNonce(m.Nonce, true)
}

// checkNonce requires n of NonceBytes in lowercase hex, or accepts its absence
// when it is not required.
func checkNonce(n string, required bool) error {
	if n == "" {
		if required {
			return errors.New("nonce is missing")
		}
		return nil
	}
	if b, err := hex.DecodeString(n); err != nil || len(b) != NonceBytes || n != hex.EncodeToString(b) {
		return fmt.Errorf("nonce must be %d bytes in lowercase hex", NonceBytes)
	}
	return nil
}

// VersionError reports a protocol version outside [MinProtocolVersion,
// ProtocolVersion].
type VersionError struct{ Got int }

func (e *VersionError) Error() string {
	return fmt.Sprintf("unsupported protocol version %d, want %d to %d", e.Got, MinProtocolVersion, ProtocolVersion)
}

// Marshal encodes m with the current protocol version and its type tag. It fails
// if the result exceeds MaxDatagram or m does not validate.
func Marshal(m Message) ([]byte, error) {
	if err := m.Validate(); err != nil {
		return nil, fmt.Errorf("invalid %s: %w", m.MessageType(), err)
	}
	h := Header{Version: ProtocolVersion, Type: m.MessageType()}
	var v any
	switch m := m.(type) {
	case *Hello:
		c := *m
		c.Header = h
		v = c
	case *HelloReply:
		c := *m
		c.Header = h
		v = c
	case *Echo:
		c := *m
		c.Header = h
		v = c
	case *EchoReply:
		c := *m
		c.Header = h
		v = c
	default:
		return nil, fmt.Errorf("unsupported message %T", m)
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	if len(b) > MaxDatagram {
		return nil, fmt.Errorf("%s is %d bytes, over the %d byte datagram limit", h.Type, len(b), MaxDatagram)
	}
	return b, nil
}

// ParseHeader reads only the version and type of a datagram, ignoring other fields, so the
// gateway can answer a client of a version it cannot decode with StatusStale. It
// rejects data that is not exactly one JSON value.
func ParseHeader(data []byte) (Header, error) {
	if len(data) > MaxDatagram {
		return Header{}, fmt.Errorf("datagram is %d bytes, over the %d byte limit", len(data), MaxDatagram)
	}
	var h Header
	if err := json.Unmarshal(data, &h); err != nil {
		return Header{}, fmt.Errorf("decoding header: %w", err)
	}
	return h, nil
}

// Unmarshal decodes one datagram strictly: it rejects oversized data, an
// unsupported version, an unknown type, unknown fields, wrong types, trailing
// data and content that fails Validate. The result is a pointer to the message.
func Unmarshal(data []byte) (Message, error) {
	h, err := ParseHeader(data)
	if err != nil {
		return nil, err
	}
	if h.Version < MinProtocolVersion || h.Version > ProtocolVersion {
		return nil, &VersionError{Got: h.Version}
	}
	var m Message
	switch h.Type {
	case TypeHello:
		m = new(Hello)
	case TypeHelloReply:
		m = new(HelloReply)
	case TypeEcho:
		m = new(Echo)
	case TypeEchoReply:
		m = new(EchoReply)
	default:
		return nil, fmt.Errorf("unknown message type %q", h.Type)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(m); err != nil {
		return nil, fmt.Errorf("decoding %s: %w", h.Type, err)
	}
	if err := m.Validate(); err != nil {
		return nil, fmt.Errorf("invalid %s: %w", h.Type, err)
	}
	return m, nil
}
