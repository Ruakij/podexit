// SPDX-License-Identifier: GPL-3.0-only

package iptun

import (
	"encoding/binary"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// fouAdd opens a fou receive port. netlink.FouAdd always sends an IP protocol
// attribute, which newer kernels reject as out of range when it is 0, so a GUE
// port (no protocol) is built here without it.
func (d *Driver) fouAdd(p rxPort) error {
	famID, err := netlink.FouFamilyId()
	if err != nil {
		return err
	}
	sock, err := nl.GetNetlinkSocketAt(d.ns, netns.None(), unix.NETLINK_GENERIC)
	if err != nil {
		return err
	}
	defer sock.Close()

	port := make([]byte, 2)
	binary.BigEndian.PutUint16(port, p.port)
	attrs := []*nl.RtAttr{
		nl.NewRtAttr(netlink.FOU_ATTR_PORT, port),
		nl.NewRtAttr(netlink.FOU_ATTR_TYPE, []byte{uint8(p.typ)}),
		nl.NewRtAttr(netlink.FOU_ATTR_AF, []byte{uint8(p.af)}),
	}
	if p.proto != 0 {
		attrs = append(attrs, nl.NewRtAttr(netlink.FOU_ATTR_IPPROTO, []byte{uint8(p.proto)}))
	}
	raw := []byte{netlink.FOU_CMD_ADD, 1, 0, 0}
	for _, a := range attrs {
		raw = append(raw, a.Serialize()...)
	}
	req := nl.NewNetlinkRequest(famID, unix.NLM_F_ACK)
	req.Sockets = map[int]*nl.SocketHandle{unix.NETLINK_GENERIC: {Socket: sock}}
	req.AddRawData(raw)
	_, err = req.Execute(unix.NETLINK_GENERIC, 0)
	return err
}
