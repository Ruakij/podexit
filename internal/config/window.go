// SPDX-License-Identifier: GPL-3.0-only

package config

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"time"
)

// Window is a daily span of UTC time. The zero value covers every time.
type Window struct {
	set bool
	// start and end are minutes of the day, end exclusive.
	start, end int
}

var windowRE = regexp.MustCompile(`^([01][0-9]|2[0-3]):([0-5][0-9])-([01][0-9]|2[0-3]):([0-5][0-9])$`)

// ParseWindow parses HH:MM-HH:MM in UTC. The end may be before the start, then the
// window crosses midnight. An empty s is a window that covers every time.
func ParseWindow(s string) (Window, error) {
	if s == "" {
		return Window{}, nil
	}
	m := windowRE.FindStringSubmatch(s)
	if m == nil {
		return Window{}, errors.New("want HH:MM-HH:MM with 00:00 to 23:59")
	}
	n := func(i int) int { v, _ := strconv.Atoi(m[i]); return v }
	w := Window{set: true, start: n(1)*60 + n(2), end: n(3)*60 + n(4)}
	if w.start == w.end {
		return Window{}, fmt.Errorf("start and end are both %s:%s", m[1], m[2])
	}
	return w, nil
}

// Contains reports whether t, taken in UTC, is inside the window: from the start
// minute up to, not including, the end minute.
func (w Window) Contains(t time.Time) bool {
	if !w.set {
		return true
	}
	t = t.UTC()
	m := t.Hour()*60 + t.Minute()
	if w.start < w.end {
		return m >= w.start && m < w.end
	}
	return m >= w.start || m < w.end
}

// String is the HH:MM-HH:MM form, empty for the window that covers every time.
func (w Window) String() string {
	if !w.set {
		return ""
	}
	return fmt.Sprintf("%02d:%02d-%02d:%02d", w.start/60, w.start%60, w.end/60, w.end%60)
}
