// SPDX-License-Identifier: GPL-3.0-only

package tunnel

import (
	"reflect"
	"strings"
	"testing"
)

type fake struct{ Driver }

// reset empties the registry for the test and restores it afterwards.
func reset(t *testing.T) {
	t.Helper()
	mu.Lock()
	saved := registry
	registry = map[string]Factory{}
	mu.Unlock()
	t.Cleanup(func() {
		mu.Lock()
		registry = saved
		mu.Unlock()
	})
}

func TestNewWithoutDrivers(t *testing.T) {
	reset(t)
	if _, err := New("fou"); err == nil || !strings.Contains(err.Error(), "not compiled") {
		t.Errorf("New(fou) error = %v", err)
	}
	if _, err := New("geneve"); err == nil || !strings.Contains(err.Error(), "unknown tunnel driver") || !strings.Contains(err.Error(), "fou, gue, ipip, vxlan") {
		t.Errorf("New(geneve) error = %v", err)
	}
}

func TestRegister(t *testing.T) {
	reset(t)
	Register(GUE, func() Driver { return fake{} })
	Register(FOU, func() Driver { return &fake{} })
	d, err := New(GUE)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := d.(fake); !ok {
		t.Errorf("New(gue) = %T", d)
	}
	if got := Registered(); !reflect.DeepEqual(got, []string{"fou", "gue"}) {
		t.Errorf("Registered() = %v", got)
	}
	for name, fn := range map[string]func(){
		"duplicate": func() { Register(GUE, func() Driver { return fake{} }) },
		"bad name":  func() { Register("geneve", func() Driver { return fake{} }) },
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s: no panic", name)
				}
			}()
			fn()
		}()
	}
}

func TestNewIsAFreshInstance(t *testing.T) {
	reset(t)
	Register(VXLAN, func() Driver { return &fake{} })
	a, _ := New(VXLAN)
	b, _ := New(VXLAN)
	if a == b {
		t.Error("New returned the same instance twice")
	}
}
