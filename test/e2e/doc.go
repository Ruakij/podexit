// SPDX-License-Identifier: GPL-3.0-only

// Package e2e runs podexit in a kind cluster and checks it from real pods. The tests
// are behind the e2e build tag, see "make e2e". E2E_DRIVER picks the tunnel driver (fou,
// gue, vxlan or ipip), E2E_VXLAN_PORT the vxlan port, E2E_CNI the CNI (cilium,
// kindnet, calico, flannel or kube-router), E2E_CLUSTER the kind cluster
// name, E2E_KEEP=1 leaves the cluster running, E2E_SKIP_BUILD=1 reuses the last built
// images and E2E_DIAGNOSE=1 prints the cluster state of a passing run.
package e2e
