//go:build openbao_live

package pilot

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// Only the disposable loopback TLS endpoint uses this in-memory key.
// Core signs every document, device proof, CWT and CRL through Transit.
func statusTLS(t *testing.T, ca string) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, err)
	now := time.Now()
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{"localhost"},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	check(t, err)
	check(t, os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600))
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	}
}

func TestLiveMdocStatus(t *testing.T) {
	policy := os.Getenv("MARTY_MDOC_POLICY_TEST")
	if policy == "" {
		t.Skip("requires the locked Core and Policy executables from mdoc-status.sh")
	}
	dir := t.TempDir()
	ca := filepath.Join(dir, "localhost.pem")
	const bit = "application/statuslist+cwt"
	const identifier = "application/identifierlist+cwt"
	const crl = "application/pkix-crl"
	// Policy exercises clear and revoked for each list, then uses fresh
	// clear observations to isolate the owner-change and expiry checks.
	responses := map[string][]string{
		bit:        {"bit_valid", "bit_revoked", "bit_valid", "bit_valid"},
		identifier: {"identifier_valid", "identifier_revoked"},
		"/a.crl":   {"crl_a"},
		"/b.crl":   {"crl_b"},
	}
	payload := make(map[string][]byte)
	hits := make(map[string]int)
	var mu sync.Mutex
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		kind := r.Header.Get("Accept")
		key := kind
		if kind == crl {
			key = r.URL.Path
		}
		sequence := responses[key]
		if r.Method != http.MethodGet || r.URL.RawQuery != "" || r.Header.Get("Authorization") != "" ||
			r.Header.Get("Cookie") != "" || len(sequence) == 0 ||
			(kind != crl && (r.URL.Path != "/list" || (kind != bit && kind != identifier))) ||
			(kind == crl && key != "/a.crl" && key != "/b.crl") {
			t.Error("unexpected mdoc status request")
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		index := hits[key]
		hits[key]++
		if kind == crl {
			index = 0
		}
		if index >= len(sequence) {
			t.Error("unexpected additional status lookup")
			http.Error(w, "exhausted", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", kind)
		_, _ = w.Write(payload[sequence[index]])
	}))
	defer server.Close()
	server.TLS = statusTLS(t, ca)
	_, port, err := net.SplitHostPort(server.Listener.Addr().String())
	check(t, err)
	origin := "https://localhost:" + port
	generate := exec.CommandContext(t.Context(), "bash", "scripts/test_remote_issuer_live_kms.sh", "live-verification")
	generate.Env = append(os.Environ(), "MARTY_TEST_MDOC_STATUS_ONLY=1",
		"MARTY_TEST_MDOC_STATUS_PUBLIC_FIXTURE_DIR="+dir, "MARTY_TEST_MDOC_STATUS_HTTPS_ORIGIN="+origin)
	generate.Stdout, generate.Stderr = os.Stdout, os.Stderr
	check(t, generate.Run())

	input := filepath.Join(dir, "native-mdoc-public.json")
	raw, err := os.ReadFile(input)
	check(t, err)
	var fixture map[string]json.RawMessage
	check(t, json.Unmarshal(raw, &fixture))
	for _, sequence := range responses {
		for _, name := range sequence {
			var encoded string
			check(t, json.Unmarshal(fixture[name+"_base64"], &encoded))
			payload[name], err = base64.StdEncoding.Strict().DecodeString(encoded)
			check(t, err)
		}
	}
	server.StartTLS()
	run := exec.CommandContext(t.Context(), policy, "--ignored", "--exact",
		"mdoc_external_status::tests::live_native_mdoc_https_status_and_owner_freshness", "--nocapture")
	run.Env = []string{"MDOC_HTTPS_TEST_CA=" + ca, "MDOC_HTTPS_TEST_INPUT=" + input}
	run.Stdout, run.Stderr = os.Stdout, os.Stderr
	check(t, run.Run())
	mu.Lock()
	defer mu.Unlock()
	if hits[bit] != 4 || hits[identifier] != 2 || hits["/a.crl"] == 0 || hits["/b.crl"] == 0 {
		t.Fatalf("incomplete HTTPS status coverage: %v", hits)
	}
}
