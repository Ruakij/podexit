// SPDX-License-Identifier: GPL-3.0-only

package config

import (
	"testing"
	"time"
)

func TestParseWindowRefuses(t *testing.T) {
	for _, s := range []string{"abc", "25:00-01:00", "01:00-24:00", "01:60-02:00", "1:00-2:00", "01:00", "01:00-02:00 ", "01:00-02:00-03:00", "03:00-03:00", "00:00-00:00", "-01:00-02:00"} {
		if _, err := ParseWindow(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}

func TestWindowContains(t *testing.T) {
	at := func(hm string) time.Time {
		v, err := time.Parse("15:04", hm)
		if err != nil {
			t.Fatal(err)
		}
		return time.Date(2026, 1, 1, v.Hour(), v.Minute(), 30, 0, time.UTC)
	}
	for _, tt := range []struct {
		window string
		in     []string
		out    []string
	}{
		{"", []string{"00:00", "12:00", "23:59"}, nil},
		{"02:00-04:30", []string{"02:00", "03:15", "04:29"}, []string{"01:59", "04:30", "12:00", "23:59"}},
		{"22:00-04:00", []string{"22:00", "23:59", "00:00", "03:59"}, []string{"04:00", "12:00", "21:59"}},
		{"00:00-23:59", []string{"00:00", "23:58"}, []string{"23:59"}},
		{"23:59-00:00", []string{"23:59"}, []string{"00:00", "12:00"}},
	} {
		w, err := ParseWindow(tt.window)
		if err != nil {
			t.Fatalf("%q: %v", tt.window, err)
		}
		for _, hm := range tt.in {
			if !w.Contains(at(hm)) {
				t.Errorf("%q does not contain %s", tt.window, hm)
			}
		}
		for _, hm := range tt.out {
			if w.Contains(at(hm)) {
				t.Errorf("%q contains %s", tt.window, hm)
			}
		}
		if w.String() != tt.window {
			t.Errorf("String of %q is %q", tt.window, w.String())
		}
	}
}

// The window is in UTC whatever the zone of the time is.
func TestWindowContainsUsesUTC(t *testing.T) {
	w, err := ParseWindow("02:00-03:00")
	if err != nil {
		t.Fatal(err)
	}
	plus2 := time.FixedZone("plus2", 2*3600)
	if !w.Contains(time.Date(2026, 1, 1, 4, 30, 0, 0, plus2)) {
		t.Error("02:30 UTC given as 04:30 +02:00 is outside")
	}
	if w.Contains(time.Date(2026, 1, 1, 2, 30, 0, 0, plus2)) {
		t.Error("00:30 UTC given as 02:30 +02:00 is inside")
	}
}
