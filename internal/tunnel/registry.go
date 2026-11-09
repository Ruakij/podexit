// SPDX-License-Identifier: GPL-3.0-only

package tunnel

import (
	"fmt"
	"sort"
	"strings"
	"sync"
)

// Factory creates a Driver.
type Factory func() Driver

var (
	mu       sync.Mutex
	registry = map[string]Factory{}
)

// Register makes a driver available under name. A driver package calls it from
// init. It panics on a name that is not a driver name or is registered twice, both
// programming errors.
func Register(name string, f Factory) {
	mu.Lock()
	defer mu.Unlock()
	if !IsName(name) {
		panic(fmt.Sprintf("tunnel: %q is not a driver name", name))
	}
	if _, dup := registry[name]; dup {
		panic(fmt.Sprintf("tunnel: driver %q registered twice", name))
	}
	registry[name] = f
}

// New returns a new driver instance by name.
func New(name string) (Driver, error) {
	mu.Lock()
	f, ok := registry[name]
	mu.Unlock()
	if ok {
		return f(), nil
	}
	if !IsName(name) {
		return nil, fmt.Errorf("unknown tunnel driver %q, want one of %s", name, strings.Join(Names(), ", "))
	}
	return nil, fmt.Errorf("tunnel driver %q is not compiled into this binary", name)
}

// Registered returns the names of the registered drivers, sorted.
func Registered() []string {
	mu.Lock()
	defer mu.Unlock()
	out := make([]string, 0, len(registry))
	for n := range registry {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}
