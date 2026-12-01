// SPDX-License-Identifier: GPL-3.0-only

package apiserver

import (
	"context"
	"net/netip"
	"slices"
	"testing"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func TestAddrs(t *testing.T) {
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: Namespace, Name: Name},
		Spec:       corev1.ServiceSpec{ClusterIP: "10.43.0.1", ClusterIPs: []string{"10.43.0.1", "fd00:43::1"}},
	}
	eps := &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{Namespace: Namespace, Name: Name},
		Endpoints: []discoveryv1.Endpoint{
			{Addresses: []string{"192.168.1.11"}},
			{Addresses: []string{"192.168.1.10", "10.43.0.1"}},
		},
	}
	got, err := Addrs(context.Background(), fake.NewSimpleClientset(svc, eps))
	if err != nil {
		t.Fatal(err)
	}
	want := []netip.Addr{
		netip.MustParseAddr("10.43.0.1"), netip.MustParseAddr("192.168.1.10"),
		netip.MustParseAddr("192.168.1.11"), netip.MustParseAddr("fd00:43::1"),
	}
	if !slices.Equal(got, want) {
		t.Errorf("Addrs = %v, want %v", got, want)
	}
}

func TestAddrsErrors(t *testing.T) {
	svc := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: Namespace, Name: Name}, Spec: corev1.ServiceSpec{ClusterIP: "10.43.0.1"}}
	eps := &discoveryv1.EndpointSlice{ObjectMeta: metav1.ObjectMeta{Namespace: Namespace, Name: Name}}
	if _, err := Addrs(context.Background(), fake.NewSimpleClientset()); err == nil {
		t.Error("missing service: want an error")
	}
	if _, err := Addrs(context.Background(), fake.NewSimpleClientset(svc)); err == nil {
		t.Error("missing endpointslice: want an error")
	}
	got, err := Addrs(context.Background(), fake.NewSimpleClientset(svc, eps))
	if err != nil || len(got) != 1 {
		t.Errorf("service only: Addrs = %v, %v, want the ClusterIP", got, err)
	}
}
