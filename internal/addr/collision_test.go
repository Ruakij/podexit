// SPDX-License-Identifier: GPL-3.0-only

package addr

import (
	"testing"
	"time"
)

func TestWinner(t *testing.T) {
	t0 := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		name  string
		cands []Candidate
		want  int
	}{
		{"empty", nil, -1},
		{"single", []Candidate{{Key: "a", Created: t0, UID: "1"}}, 0},
		{"oldest wins", []Candidate{
			{Key: "new", Created: t0.Add(time.Minute), UID: "1"},
			{Key: "old", Created: t0, UID: "9"},
			{Key: "newest", Created: t0.Add(time.Hour), UID: "0"},
		}, 1},
		{"tie goes to the lower UID", []Candidate{
			{Key: "b", Created: t0, UID: "bbb"},
			{Key: "a", Created: t0, UID: "aaa"},
		}, 1},
		{"tie with equal order independent", []Candidate{
			{Key: "a", Created: t0, UID: "aaa"},
			{Key: "b", Created: t0, UID: "bbb"},
		}, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Winner(tt.cands); got != tt.want {
				t.Errorf("Winner() = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestWinnerIsOrderIndependent(t *testing.T) {
	t0 := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	a := Candidate{Key: "a", Created: t0, UID: "2"}
	b := Candidate{Key: "b", Created: t0, UID: "1"}
	c := Candidate{Key: "c", Created: t0.Add(time.Second), UID: "0"}
	for _, order := range [][]Candidate{{a, b, c}, {c, b, a}, {b, c, a}, {a, c, b}} {
		if w := order[Winner(order)]; w.Key != "b" {
			t.Errorf("winner %s for %v", w.Key, order)
		}
	}
}
