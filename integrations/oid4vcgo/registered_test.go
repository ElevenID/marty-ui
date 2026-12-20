//go:build openbao_live

package pilot

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	oid4vci "github.com/idfoundry/oid4vcgo"
	"github.com/idfoundry/oid4vcgo/dcql"
	"github.com/idfoundry/oid4vcgo/verifier"
	"github.com/idfoundry/oid4vcgo/verifier/verifiertest"
	"github.com/idfoundry/oid4vcgo/wallet"
	api "github.com/openbao/openbao/api/v2"
)

// Use the existing disposable PKI and Transit fixture. Only its provisioning
// process receives the ephemeral administrator capability on private stdin.
func provisionPolicyTLS(t *testing.T, admin *api.Client, ca string) map[string]string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "python3", "-I", "-B", "workload.py", admin.Address(), ca)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
	cmd.Stdin = strings.NewReader(admin.Token())
	cmd.Stderr = os.Stderr
	payload, err := cmd.Output()
	check(t, err)
	var files map[string]string
	check(t, json.Unmarshal(payload, &files))
	return files
}

// The test controller owns provisioning and a disposable request signer. Flow
// owns start, query construction, the request bytes and the stored transaction.
func registeredExchange(t *testing.T, admin *api.Client, caFile string, dc bool, walletNonce string, adult bool, workload map[string]string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	const org = "00000000-0000-4000-8000-000000000001"
	const origin = "https://verifier.example"
	ca, caKey := verifiertest.ContractCA(t, "verifier root")
	cert, signer := verifiertest.ContractLeaf(t, "verifier.example", ca, caKey)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	trust := wallet.X5CVerifierRoots{Roots: roots}
	held, issuer, revoked, root, documentKey := testLicence(t, "age_over_18", adult)
	anchor := sha256.Sum256(root.Raw)
	data, err := json.Marshal(map[string]any{
		"tenant": org, "dc": dc, "registration": map[string]any{
			"certificate": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})),
			"verifier":    jose.JSONWebKey{Key: cert.PublicKey}, "issuer": jose.JSONWebKey{Key: documentKey},
			"anchor": fmt.Sprintf("%x", anchor), "wallet_nonce": walletNonce,
			"issuer_ca": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw})),
			"issued":    held.Credential, "workload": workload,
		}})
	check(t, err)
	dir := t.TempDir()
	grant := filepath.Join(dir, "grant")
	check(t, os.WriteFile(grant, nil, 0600))
	cmd := flowCommand(ctx, os.Getenv("MARTY_TEST_GATEWAY"), dir, admin.Address(), caFile, data)
	listener, done, err := startFlow(cmd, dir)
	check(t, err)
	defer listener.Close()
	receive := func(out any) *net.UnixConn {
		conn, err := listener.AcceptUnix()
		check(t, err)
		deadline, _ := ctx.Deadline()
		check(t, conn.SetDeadline(deadline))
		check(t, json.NewDecoder(io.LimitReader(conn, 128<<10)).Decode(out))
		return conn
	}
	reply := func(conn *net.UnixConn, value string) {
		check(t, json.NewEncoder(conn).Encode(value))
		check(t, conn.Close())
	}
	var slot string
	conn := receive(&slot)
	if !regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`).MatchString(slot) {
		t.Fatal("expected a registered instance ID")
	}
	ref, scoped := provision(t, admin, verifierMount, slot)
	check(t, os.WriteFile(grant, []byte(scoped.Token()), 0600))
	key, err := ref.ResponseKey(ctx, scoped.Logical())
	check(t, err)
	reply(conn, ref.Version)
	v := walletVerifier(t, slot, cert, signer, oid4vci.A256GCM)

	// Sign exactly the input Flow supplied. Never accept a different protected
	// header or return a signed replacement request to the wallet.
	var input string
	conn = receive(&input)
	encoded, err := base64.RawURLEncoding.DecodeString(input)
	check(t, err)
	_, payload, ok := strings.Cut(string(encoded), ".")
	if !ok {
		t.Fatal("missing request payload")
	}
	body, err := base64.RawURLEncoding.DecodeString(payload)
	check(t, err)
	opts := (&jose.SignerOptions{}).WithType("oauth-authz-req+jwt").WithHeader("x5c", []string{base64.StdEncoding.EncodeToString(cert.Raw)})
	signing, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: signer}, opts)
	check(t, err)
	signed, err := signing.Sign(body)
	check(t, err)
	jwt, err := signed.CompactSerialize()
	check(t, err)
	signature, ok := strings.CutPrefix(jwt, string(encoded)+".")
	if !ok {
		t.Fatal("signing input mismatch")
	}
	reply(conn, signature)

	var frozen struct {
		JWT, Nonce, Client string
		Query              dcql.Query
	}
	conn = receive(&frozen)
	if frozen.JWT != jwt || frozen.Client != v.ClientID() || frozen.Nonce == "" {
		t.Fatal("request changed during delivery")
	}
	var request wallet.AuthorizationRequest
	state := slot
	if dc {
		state = ""
		request, err = wallet.ParseDCAPIRequestContext(ctx, wallet.ParseDCAPIRequestParams{Request: frozen.JWT, Origin: origin, VerifierTrust: trust})
	} else {
		request, err = wallet.ParseAuthorizationRequestContext(ctx, wallet.ParseAuthorizationRequestParams{RequestObject: frozen.JWT, ClientID: v.ClientID(), VerifierTrust: trust, WalletNonce: walletNonce})
	}
	check(t, err)
	query, err := json.Marshal(request.Query)
	check(t, err)
	expected, err := json.Marshal(frozen.Query)
	check(t, err)
	if !bytes.Equal(query, expected) || len(frozen.Query.Credentials) != 1 || request.State != state || request.Nonce != frozen.Nonce || request.ClientID != frozen.Client || (!dc && request.ResponseURI != origin+"/v1/flows/instances/"+slot+"/submit") || (dc && request.Origin != origin) {
		t.Fatal("wallet request differs from Flow snapshot")
	}
	q := frozen.Query.Credentials[0]
	if q.ID == "" || q.ID == "mdl" || len(q.Claims) != 1 || q.Claims[0].ID != "claim_age_over_18" || q.Claims[0].IntentToRetain == nil || *q.Claims[0].IntentToRetain {
		t.Fatal("unexpected mDL claim selection")
	}
	_, compact := presentLicence(t, key, oid4vci.A256GCM, request, held)
	point, err := key.point.ECDH()
	check(t, err)
	verify := verifier.VerifyResponseRequest{Query: frozen.Query, ExpectedNonce: frozen.Nonce, MdocIssuerKeys: issuer, ResponseEncryptionPublicKey: point}
	if dc {
		verify.Origin = origin
		verify.ExpectedOrigins = []string{origin}
	}
	probe := decisionProbe{Nonce: frozen.Nonce, Client: frozen.Client, Query: frozen.Query, Anchor: fmt.Sprintf("%x", anchor), key: key, verifier: v, request: verify, revoked: revoked, state: state, expected: adult}
	source := *key
	source.open = func(ctx context.Context, m verifier.EncryptedResponse) ([]byte, error) {
		reply(conn, compact)
		attempts := 2
		if !dc {
			attempts++ // the status owner is unavailable on the first trusted response
		}
		return probe.receive(ctx, listener, done, m, attempts)
	}
	_, err = source.Parse(ctx, v, frozen.Query, compact)
	check(t, err)
}
