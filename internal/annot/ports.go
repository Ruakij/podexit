// SPDX-License-Identifier: GPL-3.0-only

package annot

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/Ruakij/podexit/internal/addr"
)

// Proto is the transport protocol of a forwarded port.
type Proto string

const (
	TCP Proto = "tcp"
	UDP Proto = "udp"
)

// Port is one forwarded port: "tcp/6517" for both families, "tcp/8080@6" for IPv6
// only, "udp/53@4" for IPv4 only.
type Port struct {
	Proto  Proto
	Number uint16
	// Family restricts the port to one inner family. Zero: both.
	Family addr.Family
}

// String returns the syntax ParsePort reads.
func (p Port) String() string {
	s := string(p.Proto) + "/" + strconv.Itoa(int(p.Number))
	switch p.Family {
	case addr.IPv4:
		s += "@4"
	case addr.IPv6:
		s += "@6"
	}
	return s
}

// Families returns the inner families the port applies to.
func (p Port) Families() []addr.Family {
	if p.Family == 0 {
		return addr.Families
	}
	return []addr.Family{p.Family}
}

// Within reports whether every family of p is covered by an entry of allowed with
// the same protocol and number.
func (p Port) Within(allowed []Port) bool {
	for _, f := range p.Families() {
		covered := false
		for _, a := range allowed {
			if a.Proto == p.Proto && a.Number == p.Number && (a.Family == 0 || a.Family == f) {
				covered = true
				break
			}
		}
		if !covered {
			return false
		}
	}
	return true
}

// ParsePort parses "<tcp|udp>/<1..65535>[@4|@6]".
func ParsePort(s string) (Port, error) {
	body, fam, hasFam := strings.Cut(s, "@")
	proto, num, ok := strings.Cut(body, "/")
	if !ok {
		return Port{}, fmt.Errorf("port %q: want <tcp|udp>/<port>[@4|@6]", s)
	}
	var p Port
	switch Proto(proto) {
	case TCP, UDP:
		p.Proto = Proto(proto)
	default:
		return Port{}, fmt.Errorf("port %q: protocol must be tcp or udp", s)
	}
	n, err := strconv.ParseUint(num, 10, 16)
	if err != nil || n == 0 || num != strconv.FormatUint(n, 10) {
		return Port{}, fmt.Errorf("port %q: number must be 1 to 65535", s)
	}
	p.Number = uint16(n)
	if hasFam {
		switch fam {
		case "4":
			p.Family = addr.IPv4
		case "6":
			p.Family = addr.IPv6
		default:
			return Port{}, fmt.Errorf("port %q: family suffix must be @4 or @6", s)
		}
	}
	return p, nil
}

// ParsePorts parses a list of ports separated by sep (the annotation uses ",", the
// -forward-allow flag "+"). Spaces around entries are ignored. It rejects an empty
// list, empty entries and two entries that claim the same protocol and number for
// an overlapping family. It returns every error found.
func ParsePorts(s, sep string) ([]Port, error) {
	if strings.TrimSpace(s) == "" {
		return nil, errors.New("no ports")
	}
	var (
		out  []Port
		errs []error
	)
	for _, part := range strings.Split(s, sep) {
		p, err := ParsePort(strings.TrimSpace(part))
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, q := range out {
			if q.Proto == p.Proto && q.Number == p.Number && (q.Family == 0 || p.Family == 0 || q.Family == p.Family) {
				errs = append(errs, fmt.Errorf("port %s overlaps %s", p, q))
				break
			}
		}
		out = append(out, p)
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return out, nil
}
