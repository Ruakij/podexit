// SPDX-License-Identifier: GPL-3.0-only

package webhook

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	admissionv1 "k8s.io/api/admission/v1"
	corev1 "k8s.io/api/core/v1"

	"github.com/Ruakij/podexit/internal/config"
	"github.com/Ruakij/podexit/internal/inject"
)

var update = flag.Bool("update", false, "rewrite the golden files")

func testResolved(t *testing.T) *config.ResolvedController {
	t.Helper()
	var w config.Controller
	fs := flag.NewFlagSet("webhook", flag.ContinueOnError)
	w.Register(fs)
	err := fs.Parse([]string{
		"-gateway-service=podexit-gateway.vpn.svc.cluster.local",
		"-local-cidrs=10.0.0.0/8,fd42::/55", "-routed-namespaces=vpn,media", "-pod-cidr-ipv4=10.42.0.0/16",
		"-tunnel-ipv4=198.18.0.0/15", "-tunnel-ipv6=fd00:172:16::/64", "-image=ghcr.io/ruakij/podexit:1.0.0",
		"-tls-dir=" + t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	r, err := w.Resolve()
	if err != nil {
		t.Fatal(err)
	}
	r.Version = "1.0.0"
	return r
}

func testServer(t *testing.T) *server {
	t.Helper()
	s, err := newServer(testResolved(t), testHooks())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

var testClusterIPs = []netip.Addr{netip.MustParseAddr("10.43.0.5"), netip.MustParseAddr("fd43::5")}

func testHooks() Hooks {
	return Hooks{
		Resolve: func(context.Context) ([]netip.Addr, error) { return testClusterIPs, nil },
		Ready:   func(context.Context) error { return nil },
	}
}

func post(t *testing.T, h http.Handler, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, MutatePath, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// readable decodes the base64 patch of a response, so the golden files show the
// operations.
func readable(t *testing.T, body []byte) []byte {
	t.Helper()
	var review map[string]any
	if err := json.Unmarshal(body, &review); err != nil {
		t.Fatalf("response is not JSON: %v\n%s", err, body)
	}
	var typed admissionv1.AdmissionReview
	if err := json.Unmarshal(body, &typed); err != nil {
		t.Fatal(err)
	}
	if typed.Response != nil && typed.Response.Patch != nil {
		review["response"].(map[string]any)["patch"] = json.RawMessage(typed.Response.Patch)
	}
	out, err := json.MarshalIndent(review, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(out, '\n')
}

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", name+".response.json")
	if *update {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%s differs from %s (run with -update)\ngot:\n%s\nwant:\n%s", name, path, got, want)
	}
}

func request(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name+".request.json"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestAdmissionGolden(t *testing.T) {
	s := testServer(t)
	for _, tt := range []struct {
		name    string
		allowed bool
		patched bool
		code    int32
	}{
		{"allowed", true, true, 0},
		{"dryrun", true, true, 0},
		{"unrouted", true, false, 0},
		{"staticinside", true, true, 0},
		{"hostnetwork", false, false, http.StatusForbidden},
		{"privileged", false, false, http.StatusForbidden},
		{"netadmininit", false, false, http.StatusForbidden},
		{"sysadmin", false, false, http.StatusForbidden},
		{"capall", false, false, http.StatusForbidden},
		{"capprefix", false, false, http.StatusForbidden},
		{"ptraceshared", false, false, http.StatusForbidden},
		{"ptracealone", true, true, 0},
		{"ownsidecarname", true, true, 0},
		{"badannotation", false, false, http.StatusUnprocessableEntity},
		{"staticoutside", false, false, http.StatusUnprocessableEntity},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rec := post(t, s.handler(), request(t, tt.name))
			if rec.Code != http.StatusOK {
				t.Fatalf("status %d: %s", rec.Code, rec.Body)
			}
			var review admissionv1.AdmissionReview
			if err := json.Unmarshal(rec.Body.Bytes(), &review); err != nil {
				t.Fatal(err)
			}
			r := review.Response
			if review.APIVersion != "admission.k8s.io/v1" || review.Kind != "AdmissionReview" ||
				r == nil || r.UID != "705ab4f5-6393-11e8-b7cc-42010a800002" {
				t.Fatalf("envelope does not echo the request: %s", rec.Body)
			}
			if r.Allowed != tt.allowed || (r.Patch != nil) != tt.patched {
				t.Errorf("allowed=%v patch=%v, want allowed=%v patched=%v", r.Allowed, r.Patch != nil, tt.allowed, tt.patched)
			}
			if tt.patched && (r.PatchType == nil || *r.PatchType != admissionv1.PatchTypeJSONPatch) {
				t.Errorf("patchType = %v", r.PatchType)
			}
			if !tt.allowed && (r.Result == nil || r.Result.Code != tt.code || r.Result.Message == "") {
				t.Errorf("result = %+v, want code %d with a message", r.Result, tt.code)
			}
			golden(t, tt.name, readable(t, rec.Body.Bytes()))
		})
	}
}

// A pod that already carries the current render, as on reinvocation, gets no
// patch, so a second sidecar is never added.
func TestReinvocationEmptyPatch(t *testing.T) {
	s := testServer(t)
	var review map[string]any
	if err := json.Unmarshal(request(t, "allowed"), &review); err != nil {
		t.Fatal(err)
	}
	req := review["request"].(map[string]any)
	raw, err := json.Marshal(req["object"])
	if err != nil {
		t.Fatal(err)
	}
	var pod corev1.Pod
	if err := json.Unmarshal(raw, &pod); err != nil {
		t.Fatal(err)
	}
	injected, err := inject.Apply(s.inject, &pod, "vpn", testClusterIPs)
	if err != nil {
		t.Fatal(err)
	}
	req["object"] = injected
	body, err := json.Marshal(review)
	if err != nil {
		t.Fatal(err)
	}
	rec := post(t, s.handler(), body)
	var got admissionv1.AdmissionReview
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Response == nil || !got.Response.Allowed || got.Response.Patch != nil || got.Response.PatchType != nil {
		t.Errorf("response = %+v, want allowed without patch", got.Response)
	}
	golden(t, "reinvocation", readable(t, rec.Body.Bytes()))
}

// The patch of a dry run is the one of a real request, since the webhook has no
// side effects.
func TestDryRunMatchesRealRequest(t *testing.T) {
	s := testServer(t)
	a := post(t, s.handler(), request(t, "allowed")).Body.Bytes()
	b := post(t, s.handler(), request(t, "dryrun")).Body.Bytes()
	if !bytes.Equal(a, b) {
		t.Errorf("dry run answers differently:\n%s\n%s", a, b)
	}
}

func TestMalformedRequests(t *testing.T) {
	s := testServer(t)
	for name, tt := range map[string]struct {
		contentType string
		body        string
		want        int
	}{
		"not json":     {"application/json", "{", http.StatusBadRequest},
		"no request":   {"application/json", `{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview"}`, http.StatusBadRequest},
		"content type": {"text/plain", "{}", http.StatusUnsupportedMediaType},
	} {
		req := httptest.NewRequest(http.MethodPost, MutatePath, strings.NewReader(tt.body))
		req.Header.Set("Content-Type", tt.contentType)
		rec := httptest.NewRecorder()
		s.handler().ServeHTTP(rec, req)
		if rec.Code != tt.want {
			t.Errorf("%s: status %d, want %d", name, rec.Code, tt.want)
		}
	}
	rec := httptest.NewRecorder()
	s.handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, MutatePath, nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET /mutate: status %d", rec.Code)
	}
}

// Anything but the creation of a pod is a misregistration and is denied, so a
// pod never slips through unmutated.
func TestOtherRequestsDenied(t *testing.T) {
	s := testServer(t)
	for name, edit := range map[string]func(map[string]any){
		"update":      func(r map[string]any) { r["operation"] = "UPDATE" },
		"subresource": func(r map[string]any) { r["subResource"] = "status" },
		"kind": func(r map[string]any) {
			r["kind"] = map[string]any{"group": "apps", "version": "v1", "kind": "Deployment"}
		},
	} {
		var review map[string]any
		if err := json.Unmarshal(request(t, "allowed"), &review); err != nil {
			t.Fatal(err)
		}
		edit(review["request"].(map[string]any))
		body, _ := json.Marshal(review)
		var got admissionv1.AdmissionReview
		if err := json.Unmarshal(post(t, s.handler(), body).Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got.Response == nil || got.Response.Allowed {
			t.Errorf("%s: allowed", name)
		}
	}
}

func writeCert(t *testing.T, dir string, serial int64) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "podexit-webhook"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	// Written to a temporary name and renamed, as the kubelet swaps a Secret. The
	// key goes first, a reader that sees the new certificate finds its key.
	for name, block := range map[string]*pem.Block{
		keyFile:  {Type: "EC PRIVATE KEY", Bytes: keyDER},
		certFile: {Type: "CERTIFICATE", Bytes: der},
	} {
		tmp := filepath.Join(dir, name+".tmp")
		if err := os.WriteFile(tmp, pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
}

type running struct {
	httpsURL, healthURL string
	httpsAddr           string
	stop                func() error
}

// start serves s on loopback ports with a short certificate poll interval.
func start(t *testing.T, s *server) *running {
	t.Helper()
	s.certs.interval = 20 * time.Millisecond
	httpsLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	healthLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.serve(ctx, httpsLn, healthLn) }()
	r := &running{
		httpsAddr: httpsLn.Addr().String(),
		httpsURL:  "https://" + httpsLn.Addr().String(),
		healthURL: "http://" + healthLn.Addr().String(),
		stop:      func() error { cancel(); return <-done },
	}
	t.Cleanup(func() { _ = r.stop() })
	return r
}

func tlsClient(maxVersion uint16) *http.Client {
	return &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true, MaxVersion: maxVersion}, //nolint:gosec // the test certificate is self-signed
		},
	}
}

func get(t *testing.T, c *http.Client, url string) (int, string) {
	t.Helper()
	resp, err := c.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func peerSerial(t *testing.T, addr string) int64 {
	t.Helper()
	conn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // the test certificate is self-signed
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if v := conn.ConnectionState().Version; v != tls.VersionTLS13 {
		t.Errorf("negotiated TLS version %x, want 1.3", v)
	}
	return conn.ConnectionState().PeerCertificates[0].SerialNumber.Int64()
}

func TestTLS13Only(t *testing.T) {
	s := testServer(t)
	dir := filepath.Dir(s.certs.certFile)
	writeCert(t, dir, 1)
	r := start(t, s)

	if code, body := get(t, tlsClient(0), r.httpsURL+MutatePath); code != http.StatusMethodNotAllowed {
		t.Fatalf("TLS 1.3 client: %d %s", code, body)
	}
	if resp, err := tlsClient(tls.VersionTLS12).Get(r.httpsURL + MutatePath); err == nil {
		_ = resp.Body.Close()
		t.Fatal("a TLS 1.2 client was served")
	}
}

// A Certificate hook replaces the files: the server serves what it returns, follows a
// change without a reload tick and is not ready while it returns nil.
func TestCertificateHook(t *testing.T) {
	dir := t.TempDir()
	writeCert(t, dir, 7)
	pair, err := tls.LoadX509KeyPair(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"))
	if err != nil {
		t.Fatal(err)
	}
	writeCert(t, dir, 8)
	pair2, err := tls.LoadX509KeyPair(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"))
	if err != nil {
		t.Fatal(err)
	}
	var cur atomic.Pointer[tls.Certificate]
	hooks := testHooks()
	hooks.Certificate = cur.Load
	s, err := newServer(testResolved(t), hooks)
	if err != nil {
		t.Fatal(err)
	}
	r := start(t, s)
	if code, _ := get(t, tlsClient(0), r.healthURL+"/readyz"); code != http.StatusServiceUnavailable {
		t.Fatalf("readyz without a certificate: %d", code)
	}
	cur.Store(&pair)
	if got := peerSerial(t, r.httpsAddr); got != 7 {
		t.Fatalf("serial %d, want 7", got)
	}
	if code, _ := get(t, tlsClient(0), r.healthURL+"/readyz"); code != http.StatusOK {
		t.Fatalf("readyz with a certificate: %d", code)
	}
	cur.Store(&pair2)
	if got := peerSerial(t, r.httpsAddr); got != 8 {
		t.Fatalf("serial %d, want 8", got)
	}
}

func TestCertReload(t *testing.T) {
	s := testServer(t)
	dir := filepath.Dir(s.certs.certFile)
	writeCert(t, dir, 1)
	r := start(t, s)
	if got := peerSerial(t, r.httpsAddr); got != 1 {
		t.Fatalf("serial %d, want 1", got)
	}
	writeCert(t, dir, 2)
	deadline := time.Now().Add(5 * time.Second)
	for peerSerial(t, r.httpsAddr) != 2 {
		if time.Now().After(deadline) {
			t.Fatal("the new certificate was not picked up")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A certificate whose key does not match yet is not served, the previous one stays.
func TestCertReloadKeepsOldOnMismatch(t *testing.T) {
	s := testServer(t)
	dir := filepath.Dir(s.certs.certFile)
	writeCert(t, dir, 1)
	r := start(t, s)
	// The server loads the first pair on its own goroutine. A mismatching pair
	// written before that leaves it without a certificate to keep.
	if got := peerSerial(t, r.httpsAddr); got != 1 {
		t.Fatalf("serial %d, want 1", got)
	}

	other := t.TempDir()
	writeCert(t, other, 2)
	b, err := os.ReadFile(filepath.Join(other, certFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, certFile), b, 0o600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	if got := peerSerial(t, r.httpsAddr); got != 1 {
		t.Errorf("serial %d, want the previous certificate 1", got)
	}
}

func TestReadyzWaitsForCertificate(t *testing.T) {
	s := testServer(t)
	dir := filepath.Dir(s.certs.certFile)
	r := start(t, s)
	c := tlsClient(0)

	if code, _ := get(t, c, r.healthURL+"/healthz"); code != http.StatusOK {
		t.Errorf("healthz = %d without a certificate, want 200", code)
	}
	if code, _ := get(t, c, r.healthURL+"/readyz"); code != http.StatusServiceUnavailable {
		t.Errorf("readyz = %d without a certificate, want 503", code)
	}
	writeCert(t, dir, 1)
	deadline := time.Now().Add(5 * time.Second)
	for {
		if code, _ := get(t, c, r.healthURL+"/readyz"); code == http.StatusOK {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("readyz stays false after the certificate appeared")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if code, _ := get(t, c, r.healthURL+"/mutate"); code != http.StatusNotFound {
		t.Errorf("the probe port serves /mutate: %d", code)
	}
}

// The stamp on an injected pod is the pod digest of the cluster IPs the admission
// resolved, and the admission reports it.
func TestAdmissionStampsPodDigest(t *testing.T) {
	s := testServer(t)
	var observed []string
	s.hooks.Observe = func(d string) { observed = append(observed, d) }
	want := s.inject.PodDigest(testClusterIPs)
	var review admissionv1.AdmissionReview
	if err := json.Unmarshal(post(t, s.handler(), request(t, "allowed")).Body.Bytes(), &review); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(review.Response.Patch, []byte(want)) {
		t.Errorf("patch does not carry pod digest %s: %s", want, review.Response.Patch)
	}
	if !bytes.Contains(review.Response.Patch, []byte("-gateway-ips=10.43.0.5,fd43::5")) {
		t.Errorf("patch does not carry the cluster IPs: %s", review.Response.Patch)
	}
	if len(observed) != 1 || observed[0] != want {
		t.Errorf("observed %v, want [%s]", observed, want)
	}

	// Other cluster IPs give another stamp.
	s.hooks.Resolve = func(context.Context) ([]netip.Addr, error) { return testClusterIPs[:1], nil }
	review = admissionv1.AdmissionReview{}
	if err := json.Unmarshal(post(t, s.handler(), request(t, "allowed")).Body.Bytes(), &review); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(review.Response.Patch, []byte(want)) {
		t.Errorf("the pod digest did not follow the cluster IPs: %s", review.Response.Patch)
	}
}

// A gateway Service that does not resolve denies the admission with a message
// that names it, and the pod gets no sidecar.
func TestAdmissionDeniedWithoutClusterIPs(t *testing.T) {
	s := testServer(t)
	s.hooks.Resolve = func(context.Context) ([]netip.Addr, error) { return nil, errors.New("no such host") }
	rec := post(t, s.handler(), request(t, "allowed"))
	var review admissionv1.AdmissionReview
	if err := json.Unmarshal(rec.Body.Bytes(), &review); err != nil {
		t.Fatal(err)
	}
	r := review.Response
	if r == nil || r.Allowed || r.Patch != nil || r.Result == nil ||
		!strings.Contains(r.Result.Message, "podexit-gateway.vpn.svc.cluster.local") || !strings.Contains(r.Result.Message, "no such host") {
		t.Errorf("response %s, want a denial that names the gateway Service", rec.Body)
	}
}

// A pod that needs no sidecar is not delayed by the DNS lookup.
func TestNoLookupForUnroutedPods(t *testing.T) {
	s := testServer(t)
	s.hooks.Resolve = func(context.Context) ([]netip.Addr, error) { return nil, errors.New("must not be called") }
	rec := post(t, s.handler(), request(t, "hostnetwork"))
	if strings.Contains(rec.Body.String(), "must not be called") {
		t.Errorf("hostNetwork pod triggered a lookup: %s", rec.Body)
	}
}

// The readiness of the controller needs the certificate and a gateway that agrees on
// the configDigest.
func TestReadyzFollowsGateway(t *testing.T) {
	s := testServer(t)
	writeCert(t, filepath.Dir(s.certs.certFile), 1)
	var gwErr atomic.Pointer[error]
	s.hooks.Ready = func(context.Context) error {
		if e := gwErr.Load(); e != nil {
			return *e
		}
		return nil
	}
	r := start(t, s)
	c := tlsClient(0)
	waitReady := func(want int) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for {
			code, body := get(t, c, r.healthURL+"/readyz")
			if code == want {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("readyz = %d %s, want %d", code, body, want)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	waitReady(http.StatusOK)
	e := errors.New("gateway configDigest differs")
	gwErr.Store(&e)
	waitReady(http.StatusServiceUnavailable)
	if _, body := get(t, c, r.healthURL+"/readyz"); !strings.Contains(body, "differs") {
		t.Errorf("readyz body %q does not give the reason", body)
	}
	gwErr.Store(nil)
	waitReady(http.StatusOK)
}

func TestNewServerRejectsUnrenderableConfig(t *testing.T) {
	var w config.Controller
	r := &config.ResolvedController{Flags: w}
	if _, err := newServer(r, testHooks()); err == nil {
		t.Error("an empty config was accepted")
	}
	if _, err := newServer(testResolved(t), Hooks{}); err == nil {
		t.Error("missing hooks were accepted")
	}
}

// With -deny-privileged=false the webhook admits the pods it otherwise rejects for
// a container that can lift the leak lock, and still rejects hostNetwork.
func TestDenyPrivilegedOff(t *testing.T) {
	s := testServer(t)
	s.denyPrivileged = false
	for _, name := range []string{"privileged", "netadmininit", "sysadmin", "capall", "capprefix", "ptraceshared"} {
		t.Run(name, func(t *testing.T) {
			rec := post(t, s.handler(), request(t, name))
			var review admissionv1.AdmissionReview
			if err := json.Unmarshal(rec.Body.Bytes(), &review); err != nil {
				t.Fatal(err)
			}
			if r := review.Response; r == nil || !r.Allowed || r.Patch == nil {
				t.Errorf("response %s, want an admitted and patched pod", rec.Body)
			}
		})
	}
	rec := post(t, s.handler(), request(t, "hostnetwork"))
	if !bytes.Contains(rec.Body.Bytes(), []byte(`"allowed":false`)) {
		t.Errorf("hostNetwork admitted: %s", rec.Body)
	}
}

func TestPrivilegedContainerCoversEveryContainerList(t *testing.T) {
	yes := true
	priv := &corev1.SecurityContext{Privileged: &yes}
	capAdd := func(c ...corev1.Capability) *corev1.SecurityContext {
		return &corev1.SecurityContext{Capabilities: &corev1.Capabilities{Add: c}}
	}
	for _, tt := range []struct {
		name string
		spec corev1.PodSpec
		want string
	}{
		{"none", corev1.PodSpec{Containers: []corev1.Container{{Name: "a", SecurityContext: capAdd("NET_BIND_SERVICE")}}}, ""},
		{"own sidecar", corev1.PodSpec{InitContainers: []corev1.Container{{Name: inject.ContainerName, SecurityContext: priv}}}, ""},
		{"init", corev1.PodSpec{InitContainers: []corev1.Container{{Name: "i", SecurityContext: priv}}}, `init container "i" is privileged`},
		{"app", corev1.PodSpec{Containers: []corev1.Container{{Name: "a", SecurityContext: capAdd("net_admin")}}}, `container "a" adds the capability net_admin`},
		{"prefix", corev1.PodSpec{Containers: []corev1.Container{{Name: "a", SecurityContext: capAdd("CAP_NET_ADMIN")}}}, `container "a" adds the capability CAP_NET_ADMIN`},
		{"prefix lower", corev1.PodSpec{Containers: []corev1.Container{{Name: "a", SecurityContext: capAdd("cap_sys_admin")}}}, `container "a" adds the capability cap_sys_admin`},
		{"ptrace alone", corev1.PodSpec{Containers: []corev1.Container{{Name: "a", SecurityContext: capAdd("SYS_PTRACE")}}}, ""},
		{"ptrace shared", corev1.PodSpec{ShareProcessNamespace: &yes, Containers: []corev1.Container{{Name: "a", SecurityContext: capAdd("sys_ptrace")}}}, `container "a" adds the capability sys_ptrace in a pod with shareProcessNamespace`},
		{"ptrace shared own sidecar", corev1.PodSpec{ShareProcessNamespace: &yes, InitContainers: []corev1.Container{{Name: inject.ContainerName, SecurityContext: capAdd("SYS_PTRACE")}}}, ""},
		{"ephemeral", corev1.PodSpec{EphemeralContainers: []corev1.EphemeralContainer{{EphemeralContainerCommon: corev1.EphemeralContainerCommon{Name: "e", SecurityContext: capAdd("SYS_ADMIN")}}}}, `ephemeral container "e" adds the capability SYS_ADMIN`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := privilegedContainer(&corev1.Pod{Spec: tt.spec}); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

// /healthz answers while the startup checks of the controller run, /readyz fails
// until they have passed.
func TestReadyzWaitsForTheGate(t *testing.T) {
	s := testServer(t)
	writeCert(t, filepath.Dir(s.certs.certFile), 1)
	var passed atomic.Bool
	s.hooks.Gate = func() error {
		if !passed.Load() {
			return errors.New("the startup check has not passed yet")
		}
		return nil
	}
	r := start(t, s)
	c := tlsClient(0)
	if code, _ := get(t, c, r.healthURL+"/healthz"); code != http.StatusOK {
		t.Errorf("healthz = %d, want 200 before the gate opens", code)
	}
	if code, body := get(t, c, r.healthURL+"/readyz"); code != http.StatusServiceUnavailable || !strings.Contains(body, "startup check") {
		t.Errorf("readyz = %d %q, want 503 with the reason", code, body)
	}
	passed.Store(true)
	deadline := time.Now().Add(5 * time.Second)
	for {
		code, body := get(t, c, r.healthURL+"/readyz")
		if code == http.StatusOK {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("readyz = %d %s, want 200 after the gate opens", code, body)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
