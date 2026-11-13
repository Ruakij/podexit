// SPDX-License-Identifier: GPL-3.0-only

//go:build netnstest

package nstest

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// dontFragment sets the path MTU discovery mode "do", so a datagram that does not
// fit fails and is never fragmented.
func dontFragment(network, _ string, c syscall.RawConn) error {
	var serr error
	err := c.Control(func(fd uintptr) {
		if network == "udp6" {
			serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER, unix.IPV6_PMTUDISC_DO)
		} else {
			serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_DO)
		}
	})
	return errors.Join(err, serr)
}

func udpNetwork(a netip.Addr) string {
	if a.Is4() {
		return "udp4"
	}
	return "udp6"
}

// Echo is a UDP server that answers every datagram with the same payload. It
// counts the payloads it saw.
type Echo struct {
	conn net.PacketConn
	mu   sync.Mutex
	seen map[string]int
}

// StartEcho listens on addr:port in n until the test ends.
func (n *NS) StartEcho(t testing.TB, addr netip.Addr, port uint16) *Echo {
	t.Helper()
	e := &Echo{seen: map[string]int{}}
	n.Do(t, func() {
		lc := net.ListenConfig{Control: dontFragment}
		c, err := lc.ListenPacket(t.Context(), udpNetwork(addr), netip.AddrPortFrom(addr, port).String())
		if err != nil {
			t.Fatalf("echo in %s on %s: %v", n.Name, addr, err)
		}
		e.conn = c
	})
	t.Cleanup(func() { e.conn.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			k, from, err := e.conn.ReadFrom(buf)
			if err != nil {
				return
			}
			e.mu.Lock()
			e.seen[string(buf[:min(k, 16)])]++
			e.mu.Unlock()
			// A reply that does not fit fails, which the probe sees as a timeout.
			_, _ = e.conn.WriteTo(buf[:k], from)
		}
	}()
	return e
}

// Count returns how many datagrams began with marker (at most 16 bytes).
func (e *Echo) Count(marker string) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.seen[marker]
}

// Probe sends a datagram of size payload bytes from src to dst:port in n with DF
// and waits for the echo. A datagram that exceeds the path MTU fails.
func (n *NS) Probe(t testing.TB, src, dst netip.Addr, port uint16, size int) error {
	t.Helper()
	var conn net.Conn
	var err error
	n.Do(t, func() {
		d := net.Dialer{Control: dontFragment, LocalAddr: net.UDPAddrFromAddrPort(netip.AddrPortFrom(src, 0))}
		conn, err = d.DialContext(t.Context(), udpNetwork(dst), netip.AddrPortFrom(dst, port).String())
	})
	if err != nil {
		return fmt.Errorf("dial: %w", err)
	}
	defer conn.Close()
	msg := bytes.Repeat([]byte("p"), size)
	buf := make([]byte, size+1)
	var last error
	// The first datagram may wait for neighbour resolution of the outer path.
	for range 3 {
		if _, err := conn.Write(msg); err != nil {
			return fmt.Errorf("send %d bytes: %w", size, err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		k, err := conn.Read(buf)
		if err == nil {
			if k != size {
				return fmt.Errorf("echo has %d bytes, want %d", k, size)
			}
			return nil
		}
		last = err
	}
	return fmt.Errorf("no echo of %d bytes: %w", size, last)
}

func checksum(b []byte, sum uint32) uint16 {
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

// InnerUDP builds an IP packet with a UDP datagram from src to dst.
func InnerUDP(src, dst netip.Addr, sport, dport uint16, payload []byte) []byte {
	udp := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(udp[0:], sport)
	binary.BigEndian.PutUint16(udp[2:], dport)
	binary.BigEndian.PutUint16(udp[4:], uint16(len(udp)))
	copy(udp[8:], payload)
	if src.Is4() {
		ip := make([]byte, 20, 20+len(udp))
		ip[0] = 0x45
		binary.BigEndian.PutUint16(ip[2:], uint16(20+len(udp)))
		ip[8], ip[9] = 64, unix.IPPROTO_UDP
		s, d := src.As4(), dst.As4()
		copy(ip[12:], s[:])
		copy(ip[16:], d[:])
		binary.BigEndian.PutUint16(ip[10:], checksum(ip, 0))
		return append(ip, udp...)
	}
	s, d := src.As16(), dst.As16()
	pseudo := append(append([]byte{}, s[:]...), d[:]...)
	pseudo = binary.BigEndian.AppendUint32(pseudo, uint32(len(udp)))
	pseudo = binary.BigEndian.AppendUint32(pseudo, unix.IPPROTO_UDP)
	var sum uint32
	for i := 0; i < len(pseudo); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(pseudo[i:]))
	}
	binary.BigEndian.PutUint16(udp[6:], checksum(udp, sum))
	ip := make([]byte, 40, 40+len(udp))
	ip[0] = 0x60
	binary.BigEndian.PutUint16(ip[4:], uint16(len(udp)))
	ip[6], ip[7] = unix.IPPROTO_UDP, 64
	copy(ip[8:], s[:])
	copy(ip[24:], d[:])
	return append(ip, udp...)
}

// SendUDP sends payload from the pod address src in n to dst:port.
func (n *NS) SendUDP(t testing.TB, src, dst netip.Addr, port uint16, payload []byte) {
	t.Helper()
	n.Do(t, func() {
		d := net.Dialer{LocalAddr: net.UDPAddrFromAddrPort(netip.AddrPortFrom(src, 0))}
		c, err := d.DialContext(t.Context(), udpNetwork(dst), netip.AddrPortFrom(dst, port).String())
		if err != nil {
			t.Fatalf("dial %s from %s: %v", dst, n.Name, err)
		}
		defer c.Close()
		if _, err := c.Write(payload); err != nil {
			t.Fatalf("send to %s from %s: %v", dst, n.Name, err)
		}
	})
}

// SendIPProto sends payload as the body of an IP packet with protocol proto.
func (n *NS) SendIPProto(t testing.TB, src, dst netip.Addr, proto int, payload []byte) {
	t.Helper()
	netw := "ip4:"
	if dst.Is6() {
		netw = "ip6:"
	}
	n.Do(t, func() {
		c, err := net.DialIP(fmt.Sprintf("%s%d", netw, proto),
			&net.IPAddr{IP: src.AsSlice()}, &net.IPAddr{IP: dst.AsSlice()})
		if err != nil {
			t.Fatalf("raw dial %s from %s: %v", dst, n.Name, err)
		}
		defer c.Close()
		if _, err := c.Write(payload); err != nil {
			t.Fatalf("raw send to %s from %s: %v", dst, n.Name, err)
		}
	})
}
