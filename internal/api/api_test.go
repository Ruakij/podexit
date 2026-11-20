// SPDX-License-Identifier: GPL-3.0-only

package api

import (
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/Ruakij/podexit/internal/addr"
)

func okReply() *HelloReply {
	return &HelloReply{
		Status:  StatusOK,
		Pod:     Addrs{IPv4: netip.MustParseAddr("198.18.3.17"), IPv6: netip.MustParseAddr("fd00:172:16:0:630d:5286:b616:8d2")},
		Gateway: Addrs{IPv4: netip.MustParseAddr("198.19.0.1"), IPv6: netip.MustParseAddr("fd00:172:16::1")},
		Driver:  "fou",
		Ports: []Port{
			{Family: addr.IPv4, Proto: "udp", Number: 5555},
			{Family: addr.IPv6, Proto: "udp", Number: 5556},
		},
		Outer:          addr.IPv4,
		Families:       []addr.Family{addr.IPv4, addr.IPv6},
		MTU:            1320 - 28,
		DNS:            []netip.Addr{netip.MustParseAddr("198.19.0.1"), netip.MustParseAddr("fd00:172:16::1")},
		GatewayVersion: "1.0.0",
		InstanceID:     "7d1c0a3e",
		ParamsDigest:   "0123456789abcdef",
		Nonce:          testNonce,
	}
}

const testNonce = "00112233445566778899aabbccddeeff"

func TestRoundTrip(t *testing.T) {
	msgs := []Message{
		&Hello{ClientVersion: "1.0.0"},
		okReply(),
		&HelloReply{Status: StatusUnknown, Message: "pod not in the watch yet", InstanceID: "x", GatewayVersion: "1.0.0"},
		&HelloReply{Status: StatusCollision, Message: "198.19.0.20 is held by vpn/other", InstanceID: "x"},
		&HelloReply{Status: StatusStale, InstanceID: "x"},
		&Echo{Seq: 7},
		&EchoReply{Seq: 7, InstanceID: "x", ParamsDigest: "d", Nonce: testNonce, Families: []addr.Family{addr.IPv4}},
	}
	for _, m := range msgs {
		t.Run(string(m.MessageType()), func(t *testing.T) {
			b, err := Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			if len(b) > MaxDatagram {
				t.Fatalf("%d bytes", len(b))
			}
			got, err := Unmarshal(b)
			if err != nil {
				t.Fatalf("%v for %s", err, b)
			}
			// Marshal stamps the header, so compare the content.
			want := reflect.ValueOf(m).Elem().Interface()
			gotV := reflect.ValueOf(got).Elem()
			gotV.FieldByName("Header").Set(reflect.ValueOf(Header{}))
			if !reflect.DeepEqual(gotV.Interface(), want) {
				t.Errorf("round trip\n got %+v\nwant %+v", gotV.Interface(), want)
			}
		})
	}
}

func TestMarshalStampsHeaderWithoutMutating(t *testing.T) {
	m := &Echo{Seq: 1}
	b, err := Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"v":1,"type":"echo","seq":1}`; string(b) != want {
		t.Errorf("got %s, want %s", b, want)
	}
	if m.Header != (Header{}) {
		t.Errorf("Marshal changed the message header: %+v", m.Header)
	}
}

func TestHelloReplyWire(t *testing.T) {
	b, err := Marshal(okReply())
	if err != nil {
		t.Fatal(err)
	}
	want := `{"v":1,"type":"hello-reply","status":"ok",` +
		`"pod":{"ipv4":"198.18.3.17","ipv6":"fd00:172:16:0:630d:5286:b616:8d2"},` +
		`"gateway":{"ipv4":"198.19.0.1","ipv6":"fd00:172:16::1"},"driver":"fou",` +
		`"ports":[{"family":"ipv4","proto":"udp","port":5555},{"family":"ipv6","proto":"udp","port":5556}],` +
		`"outer":"ipv4","families":["ipv4","ipv6"],"mtu":1292,"dns":["198.19.0.1","fd00:172:16::1"],` +
		`"gatewayVersion":"1.0.0","instanceId":"7d1c0a3e","paramsDigest":"0123456789abcdef","nonce":"` + testNonce + `"}`
	if string(b) != want {
		t.Errorf("wire format changed\n got %s\nwant %s", b, want)
	}
}

func TestHelloReplyVXLANID(t *testing.T) {
	r := okReply()
	r.Driver, r.Ports, r.VXLANID = "vxlan", []Port{{Proto: "udp", Number: 4789}}, 77
	b, err := Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"ports":[{"proto":"udp","port":4789}],"vxlanId":77,"outer"`) {
		t.Errorf("wire format: %s", b)
	}
	m, err := Unmarshal(b)
	if err != nil {
		t.Fatal(err)
	}
	if got := m.(*HelloReply).VXLANID; got != 77 {
		t.Errorf("VXLANID = %d, want 77", got)
	}
	// An absent field decodes to zero, the driver default.
	b, _ = Marshal(okReply())
	m, err = Unmarshal(b)
	if err != nil || m.(*HelloReply).VXLANID != 0 {
		t.Errorf("absent vxlanId: %v, %v", m, err)
	}
	r.VXLANID = MaxVXLANID + 1
	if _, err := Marshal(r); err == nil || !strings.Contains(err.Error(), "vxlanId") {
		t.Errorf("a 25 bit VNI: %v", err)
	}
}

func TestMarshalErrors(t *testing.T) {
	big := okReply()
	for range 100 {
		big.DNS = append(big.DNS, netip.MustParseAddr("fd00:172:16::1"))
	}
	noV6 := okReply()
	noV6.Pod.IPv6 = netip.Addr{}
	wrongFam := okReply()
	wrongFam.Gateway.IPv4 = netip.MustParseAddr("fd00::1")
	noDriver := okReply()
	noDriver.Driver = ""
	badPort := okReply()
	badPort.Ports = []Port{{Proto: "tcp", Number: 5555}}
	badMTU := okReply()
	badMTU.MTU = 100
	tests := []struct {
		name string
		m    Message
		want string
	}{
		{"oversized", big, "datagram limit"},
		{"family without pod address", noV6, "pod ipv6 address"},
		{"gateway address of the wrong family", wrongFam, "gateway ipv4 address"},
		{"missing driver", noDriver, "driver is missing"},
		{"tcp port", badPort, "invalid port"},
		{"low mtu", badMTU, "mtu"},
		{"empty hello", &Hello{}, "clientVersion"},
		{"hello reply without status", &HelloReply{InstanceID: "x"}, "invalid status"},
		{"echo reply without instance", &EchoReply{}, "instanceId"},
		{"echo reply without nonce", &EchoReply{InstanceID: "x"}, "nonce is missing"},
		{"hello reply without nonce", func() Message { r := okReply(); r.Nonce = ""; return r }(), "nonce is missing"},
		{"bad nonce", &EchoReply{InstanceID: "x", Nonce: "zz"}, "nonce must be"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Marshal(tt.m)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Marshal() error = %v, want it to contain %q", err, tt.want)
			}
		})
	}
}

func TestUnmarshalErrors(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"not json", `hello`, "decoding header"},
		{"empty", ``, "decoding header"},
		{"version too new", `{"v":2,"type":"echo","seq":1}`, "unsupported protocol version 2"},
		{"echo reply without nonce", `{"v":1,"type":"echo-reply","seq":1,"instanceId":"x","paramsDigest":"d","families":["ipv4"]}`, "nonce is missing"},
		{"short nonce", `{"v":1,"type":"echo-reply","seq":1,"instanceId":"x","paramsDigest":"d","nonce":"0011","families":["ipv4"]}`, "nonce must be 16 bytes"},
		{"uppercase nonce", `{"v":1,"type":"echo-reply","seq":1,"instanceId":"x","paramsDigest":"d","nonce":"00112233445566778899AABBCCDDEEFF","families":["ipv4"]}`, "nonce must be 16 bytes"},
		{"version zero", `{"type":"echo","seq":1}`, "unsupported protocol version 0"},
		{"unknown type", `{"v":1,"type":"bye"}`, "unknown message type"},
		{"unknown field", `{"v":1,"type":"echo","seq":1,"extra":true}`, "unknown field"},
		{"wrong field type", `{"v":1,"type":"echo","seq":"1"}`, "decoding echo"},
		{"negative seq", `{"v":1,"type":"echo","seq":-1}`, "decoding echo"},
		{"trailing data", `{"v":1,"type":"echo","seq":1} {"v":1}`, "after top-level value"},
		{"trailing garbage", `{"v":1,"type":"echo","seq":1}x`, "after top-level value"},
		{"unknown status", `{"v":1,"type":"hello-reply","status":"maybe","instanceId":"x"}`, "invalid status"},
		{"bad address", `{"v":1,"type":"hello-reply","status":"unknown","instanceId":"x","dns":["nope"]}`, "decoding hello-reply"},
		{"bad family", `{"v":1,"type":"echo-reply","seq":1,"instanceId":"x","paramsDigest":"d","families":["ipv5"]}`, "decoding echo-reply"},
		{"hello without version", `{"v":1,"type":"hello"}`, "clientVersion"},
		{"oversized", `{"v":1,"type":"hello","clientVersion":"` + strings.Repeat("a", MaxDatagram) + `"}`, "datagram"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := Unmarshal([]byte(tt.in))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Unmarshal() = %v, %v, want an error containing %q", m, err, tt.want)
			}
		})
	}
}

func TestVersionErrorType(t *testing.T) {
	_, err := Unmarshal([]byte(`{"v":99,"type":"hello","clientVersion":"x"}`))
	var ve *VersionError
	if !errors.As(err, &ve) || ve.Got != 99 {
		t.Fatalf("error = %v, want a *VersionError for 99", err)
	}
	// The header stays readable, so the gateway can answer with StatusStale.
	h, err := ParseHeader([]byte(`{"v":99,"type":"hello","unknown":1}`))
	if err != nil || h.Version != 99 || h.Type != TypeHello {
		t.Errorf("ParseHeader = %+v, %v", h, err)
	}
}

func TestHelloReplyNotOKNeedsNoParameters(t *testing.T) {
	m, err := Unmarshal([]byte(`{"v":1,"type":"hello-reply","status":"unknown","message":"retry","instanceId":"i"}`))
	if err != nil {
		t.Fatal(err)
	}
	if r := m.(*HelloReply); r.Status != StatusUnknown || r.Message != "retry" {
		t.Errorf("got %+v", r)
	}
}

func TestMaxDatagramFitsIPv6MinimumMTU(t *testing.T) {
	if MaxDatagram+40+8 > 1280 {
		t.Errorf("MaxDatagram %d does not fit the IPv6 minimum MTU", MaxDatagram)
	}
	// A realistic dual-stack reply is well below the limit.
	b, _ := Marshal(okReply())
	if len(b) > MaxDatagram/2 {
		t.Errorf("a normal reply uses %d of %d bytes", len(b), MaxDatagram)
	}
}

func TestHelloReplyWithoutOKNeedsNoNonce(t *testing.T) {
	if _, err := Marshal(&HelloReply{Status: StatusCollision, InstanceID: "x"}); err != nil {
		t.Error(err)
	}
}
