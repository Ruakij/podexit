// SPDX-License-Identifier: GPL-3.0-only

// Package e2e runs podexit in a kind cluster with Cilium and checks it from real
// pods. The tests are behind the e2e build tag, see "make e2e". E2E_DRIVER picks the
// tunnel driver (fou, gue, vxlan or ipip), E2E_KEEP=1 leaves the cluster running and
// E2E_SKIP_BUILD=1 reuses the last built images.
package e2e
