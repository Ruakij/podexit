// SPDX-License-Identifier: GPL-3.0-only

package exit

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
	"k8s.io/klog/v2"

	"github.com/Ruakij/podexit/internal/addr"
)

// Timing defaults. Settle merges the burst of link, address and route events a
// VPN client causes when it comes up into one snapshot. Resync reads the kernel
// again without any event, which covers a sysctl change that sends none and an
// event the socket dropped.
const (
	DefaultSettle = 250 * time.Millisecond
	DefaultResync = 30 * time.Second
	resubscribe   = time.Second
)

// Watcher follows the exit interface of one network namespace.
type Watcher struct {
	cfg Config
	ns  netns.NsHandle
	h   *netlink.Handle

	// Settle and Resync can be changed before Run.
	Settle, Resync time.Duration

	mu     sync.RWMutex
	state  State
	idx    int
	events chan Event

	// logged is what the last log lines described, nil before the first.
	logged *State
	warn   func(string)
	info   func(string)
}

// New returns a watcher of the network namespace of the calling thread and takes
// the first snapshot, so State is valid at once.
func New(cfg Config) (*Watcher, error) { return NewAt(netns.None(), cfg) }

// NewAt returns a watcher of the network namespace ns.
func NewAt(ns netns.NsHandle, cfg Config) (*Watcher, error) {
	if cfg.Interface == "" {
		return nil, errors.New("exit interface is empty")
	}
	h, err := netlink.NewHandleAt(ns)
	if err != nil {
		return nil, err
	}
	w := &Watcher{
		cfg: cfg, ns: ns, h: h,
		Settle: DefaultSettle, Resync: DefaultResync,
		events: make(chan Event, 8),
		// The gateway logs every change of the families once. These lines add detail
		// for debugging.
		warn: func(s string) { klog.V(2).Info(s) },
		info: func(s string) { klog.V(2).Info(s) },
	}
	st, idx, err := w.snapshot()
	if err != nil {
		h.Close()
		return nil, err
	}
	w.state, w.idx = st, idx
	return w, nil
}

// State returns the latest snapshot.
func (w *Watcher) State() State {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.state
}

// Events returns the channel of state changes. Run sends on it and blocks while
// nobody receives, so a consumer must keep reading. It is never closed.
func (w *Watcher) Events() <-chan Event { return w.events }

// Close releases the netlink handle. Run must have returned.
func (w *Watcher) Close() { w.h.Close() }

// subscription is the three netlink groups of one subscribe round.
type subscription struct {
	links  chan netlink.LinkUpdate
	addrs  chan netlink.AddrUpdate
	routes chan netlink.RouteUpdate
	done   chan struct{}
}

// stop ends the subscription and drains the channels, so a library goroutine
// blocked on a send can finish.
func (s *subscription) stop() {
	close(s.done)
	go func() {
		for range s.links {
		}
	}()
	go func() {
		for range s.addrs {
		}
	}()
	go func() {
		for range s.routes {
		}
	}()
}

func (w *Watcher) subscribe() (*subscription, error) {
	s := &subscription{
		links:  make(chan netlink.LinkUpdate, 64),
		addrs:  make(chan netlink.AddrUpdate, 64),
		routes: make(chan netlink.RouteUpdate, 64),
		done:   make(chan struct{}),
	}
	onErr := func(err error) {
		klog.V(2).InfoS("Exit watch netlink problem", "interface", w.cfg.Interface, "err", err)
	}
	var nsp *netns.NsHandle
	if w.ns.IsOpen() {
		nsp = &w.ns
	}
	if err := netlink.LinkSubscribeWithOptions(s.links, s.done, netlink.LinkSubscribeOptions{Namespace: nsp, ErrorCallback: onErr}); err != nil {
		close(s.done)
		return nil, fmt.Errorf("subscribe to links: %w", err)
	}
	// The library closes only the channel of a subscription it started, and stop
	// drains a channel until it is closed.
	if err := netlink.AddrSubscribeWithOptions(s.addrs, s.done, netlink.AddrSubscribeOptions{Namespace: nsp, ErrorCallback: onErr}); err != nil {
		close(s.addrs)
		close(s.routes)
		s.stop()
		return nil, fmt.Errorf("subscribe to addresses: %w", err)
	}
	if err := netlink.RouteSubscribeWithOptions(s.routes, s.done, netlink.RouteSubscribeOptions{Namespace: nsp, ErrorCallback: onErr}); err != nil {
		close(s.routes)
		s.stop()
		return nil, fmt.Errorf("subscribe to routes: %w", err)
	}
	return s, nil
}

// Run watches until ctx ends and returns nil then. It subscribes before it reads
// the state, so no change falls between the two. A failed subscription is
// retried, with a fresh snapshot each time.
func (w *Watcher) Run(ctx context.Context) error {
	for ctx.Err() == nil {
		sub, err := w.subscribe()
		if err != nil {
			klog.ErrorS(err, "Exit watch cannot subscribe, retrying", "interface", w.cfg.Interface)
			if !sleep(ctx, resubscribe) {
				break
			}
			continue
		}
		if err := w.refresh(ctx); err != nil && ctx.Err() == nil {
			klog.ErrorS(err, "Exit state not read", "interface", w.cfg.Interface)
		}
		w.loop(ctx, sub)
		sub.stop()
		if ctx.Err() == nil && !sleep(ctx, resubscribe) {
			break
		}
	}
	return nil
}

// loop returns when ctx ends or a subscription breaks.
func (w *Watcher) loop(ctx context.Context, s *subscription) {
	resync := time.NewTicker(w.Resync)
	defer resync.Stop()
	settle := time.NewTimer(time.Hour)
	settle.Stop()
	defer settle.Stop()
	armed := false
	arm := func() {
		if !armed {
			armed = true
			settle.Reset(w.Settle)
		}
	}
	for {
		select {
		case <-ctx.Done():
			return
		case u, ok := <-s.links:
			if !ok {
				return
			}
			if u.Attrs() != nil && (u.Attrs().Name == w.cfg.Interface || u.Attrs().Index == w.index()) {
				arm()
			}
		case u, ok := <-s.addrs:
			if !ok {
				return
			}
			if idx := w.index(); idx != 0 && u.LinkIndex == idx {
				arm()
			}
		case u, ok := <-s.routes:
			if !ok {
				return
			}
			if idx := w.index(); idx != 0 && (u.LinkIndex == idx || len(u.MultiPath) > 0) {
				arm()
			}
		case <-resync.C:
			arm()
		case <-settle.C:
			armed = false
			if err := w.refresh(ctx); err != nil && ctx.Err() == nil {
				klog.ErrorS(err, "Exit state not read", "interface", w.cfg.Interface)
			}
		}
	}
}

func (w *Watcher) index() int {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.idx
}

// refresh reads the kernel, logs the transitions and sends an event when the
// state changed.
func (w *Watcher) refresh(ctx context.Context) error {
	st, idx, err := w.snapshot()
	if err != nil {
		return err
	}
	w.mu.Lock()
	old := w.state
	w.state, w.idx = st, idx
	w.mu.Unlock()

	for _, l := range transitions(w.logged, st, w.cfg.Families) {
		if l.warn {
			w.warn(l.text)
		} else {
			w.info(l.text)
		}
	}
	cur := st
	w.logged = &cur

	if old != st {
		select {
		case w.events <- Event{Old: old, New: st}:
		case <-ctx.Done():
		}
	}
	return nil
}

// snapshot reads the interface, its addresses, the default routes and
// disable_ipv6 from the kernel.
func (w *Watcher) snapshot() (State, int, error) {
	st := State{Interface: w.cfg.Interface}
	disabled, err := w.ipv6Disabled()
	if err != nil {
		return st, 0, err
	}
	st.DisableIPv6 = disabled

	link, err := w.h.LinkByName(w.cfg.Interface)
	if err != nil {
		var nf netlink.LinkNotFoundError
		if errors.As(err, &nf) {
			return st, 0, nil
		}
		return st, 0, fmt.Errorf("find %s: %w", w.cfg.Interface, err)
	}
	attrs := link.Attrs()
	st.Exists = true
	st.MTU = attrs.MTU
	st.Up = attrs.Flags&net.FlagUp != 0 &&
		attrs.OperState != netlink.OperDown && attrs.OperState != netlink.OperLowerLayerDown && attrs.OperState != netlink.OperNotPresent

	for _, f := range addr.Families {
		nlf := netlink.FAMILY_V4
		if f == addr.IPv6 {
			nlf = netlink.FAMILY_V6
		}
		fs := &st.IPv4
		if f == addr.IPv6 {
			fs = &st.IPv6
		}
		addrs, err := retryDump(func() ([]netlink.Addr, error) { return w.h.AddrList(link, nlf) })
		if err != nil && (f != addr.IPv6 || !errors.Is(err, unix.EAFNOSUPPORT)) {
			return st, 0, fmt.Errorf("list %s addresses of %s: %w", f, w.cfg.Interface, err)
		}
		for _, a := range addrs {
			ip, ok := netip.AddrFromSlice(a.IP)
			if ok && usableAddr(ip.Unmap()) && a.Flags&(unix.IFA_F_TENTATIVE|unix.IFA_F_DADFAILED) == 0 {
				fs.HasAddr = true
			}
		}
		// Every table is listed, since a VPN client keeps its default route in one of
		// its own. The library skips the other tables unless a table filter is set,
		// and a zero table in it means all.
		routes, err := retryDump(func() ([]netlink.Route, error) {
			return w.h.RouteListFiltered(nlf, &netlink.Route{}, netlink.RT_FILTER_TABLE)
		})
		if err != nil && (f != addr.IPv6 || !errors.Is(err, unix.EAFNOSUPPORT)) {
			return st, 0, fmt.Errorf("list %s routes: %w", f, err)
		}
		fs.HasDefault = hasDefaultVia(routes, attrs.Index)
	}
	return st, attrs.Index, nil
}

// hasDefaultVia reports whether routes send all addresses of a family out of device
// idx: by a default route, or by the two routes of prefix length 1 in one table
// that OpenVPN adds with redirect-gateway def1.
func hasDefaultVia(routes []netlink.Route, idx int) bool {
	halves := map[int]byte{} // by table, one bit per half
	for _, r := range routes {
		if isDefaultVia(r, idx) {
			return true
		}
		if r.Type != unix.RTN_UNICAST || r.LinkIndex != idx || r.Dst == nil {
			continue
		}
		if ones, _ := r.Dst.Mask.Size(); ones == 1 {
			halves[r.Table] |= 1 << (r.Dst.IP[0] >> 7)
			if halves[r.Table] == 3 {
				return true
			}
		}
	}
	return false
}

// isDefaultVia reports whether r is a unicast default route that leaves through
// device idx, as a single route or as one of the next hops of a multipath route.
func isDefaultVia(r netlink.Route, idx int) bool {
	if r.Type != unix.RTN_UNICAST {
		return false
	}
	if r.Dst != nil {
		if ones, _ := r.Dst.Mask.Size(); ones != 0 {
			return false
		}
	}
	if r.LinkIndex == idx {
		return true
	}
	for _, nh := range r.MultiPath {
		if nh.LinkIndex == idx {
			return true
		}
	}
	return false
}

// retryDump reads a dump again when the kernel interrupted it.
func retryDump[T any](f func() ([]T, error)) ([]T, error) {
	var out []T
	var err error
	for range 3 {
		out, err = f()
		if !errors.Is(err, netlink.ErrDumpInterrupted) {
			return out, err
		}
	}
	return out, err
}

// ipv6Disabled reports whether IPv6 is off in the watched namespace for the exit:
// the sysctl is set for all interfaces or for the exit interface, or the kernel
// has no IPv6 at all.
func (w *Watcher) ipv6Disabled() (bool, error) {
	all, err := w.readSysctl("/proc/sys/net/ipv6/conf/all/disable_ipv6")
	if errors.Is(err, os.ErrNotExist) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	if all {
		return true, nil
	}
	own, err := w.readSysctl("/proc/sys/net/ipv6/conf/" + w.cfg.Interface + "/disable_ipv6")
	if errors.Is(err, os.ErrNotExist) {
		// The interface is not there yet. Its value starts from the default one.
		own, err = w.readSysctl("/proc/sys/net/ipv6/conf/default/disable_ipv6")
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	return own, nil
}

// readSysctl reads a boolean sysctl in the watched namespace. /proc/sys/net shows
// the namespace of the reading thread, so a foreign namespace is read from a
// short-lived goroutine locked to a thread that has entered it.
func (w *Watcher) readSysctl(path string) (bool, error) {
	if !w.ns.IsOpen() {
		return parseBool(os.ReadFile(path))
	}
	type result struct {
		v   bool
		err error
	}
	ch := make(chan result, 1)
	go func() {
		runtime.LockOSThread()
		orig, err := netns.Get()
		if err != nil {
			// The thread stays locked and ends with this goroutine.
			ch <- result{err: err}
			return
		}
		defer orig.Close()
		if err := netns.Set(w.ns); err != nil {
			ch <- result{err: err}
			return
		}
		v, err := parseBool(os.ReadFile(path))
		if setErr := netns.Set(orig); setErr != nil {
			// A thread that cannot return must not run other goroutines, so it stays
			// locked and dies with this one.
			ch <- result{err: setErr}
			return
		}
		runtime.UnlockOSThread()
		ch <- result{v, err}
	}()
	r := <-ch
	return r.v, r.err
}

func parseBool(b []byte, err error) (bool, error) {
	if err != nil {
		return false, err
	}
	return strings.TrimSpace(string(b)) != "0", nil
}

// sleep waits for d or ctx and reports whether ctx is still alive.
func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
