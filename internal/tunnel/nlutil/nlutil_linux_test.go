// SPDX-License-Identifier: GPL-3.0-only

package nlutil

import (
	"errors"
	"testing"

	"github.com/vishvananda/netlink"
)

func TestDumpReadsAnInterruptedDumpAgain(t *testing.T) {
	broken := errors.New("broken")
	for name, tc := range map[string]struct {
		errs  []error
		calls int
		want  error
	}{
		"interrupted once":  {[]error{netlink.ErrDumpInterrupted, nil}, 2, nil},
		"stays interrupted": {[]error{netlink.ErrDumpInterrupted, netlink.ErrDumpInterrupted, netlink.ErrDumpInterrupted, nil}, 3, netlink.ErrDumpInterrupted},
		"other error":       {[]error{broken, nil}, 1, broken},
		"complete at once":  {[]error{nil}, 1, nil},
	} {
		t.Run(name, func(t *testing.T) {
			calls := 0
			got, err := Dump(func() (int, error) {
				calls++
				return calls, tc.errs[calls-1]
			})
			if got != tc.calls || calls != tc.calls || !errors.Is(err, tc.want) {
				t.Errorf("got %d, %v after %d calls, want %d calls and %v", got, err, calls, tc.calls, tc.want)
			}
		})
	}
}
