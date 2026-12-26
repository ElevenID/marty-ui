//go:build openbao_live

package pilot

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	fapi "github.com/idfoundry/fapigo"
	oid4vci "github.com/idfoundry/oid4vcgo"
	"github.com/idfoundry/oid4vcgo/certrevocation"
	"github.com/idfoundry/oid4vcgo/credential/mdoc"
	"github.com/idfoundry/oid4vcgo/dcql"
	"github.com/idfoundry/oid4vcgo/openbao"
	"github.com/idfoundry/oid4vcgo/statuslist"
	"github.com/idfoundry/oid4vcgo/verifier"
	"github.com/idfoundry/oid4vcgo/verifier/verifiertest"
	"github.com/idfoundry/oid4vcgo/wallet"
	api "github.com/openbao/openbao/api/v2"
)

func start(t *testing.T) (*api.Client, func(), string) {
	t.Helper()
	dir := t.TempDir()
	exe, err := os.Executable()
	check(t, err)
	listen, err := net.Listen("tcp4", "127.0.0.1:0")
	check(t, err)
	addr := listen.Addr().String()
	check(t, listen.Close())
	root := rand.Text()
	ctx, cancel := context.WithCancel(t.Context())
	cmd := exec.CommandContext(ctx, "bao", "server", "-dev", "-dev-plugin-init=false", "-dev-tls", "-dev-no-store-token",
		"-dev-listen-address="+addr, "-dev-tls-cert-dir="+dir, "-dev-plugin-dir="+filepath.Join(filepath.Dir(exe), "plugins"))
	cmd.Env = []string{"HOME=" + dir, "BAO_DEV_ROOT_TOKEN_ID=" + root}
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	stop := func() { cancel(); <-done }
	t.Cleanup(stop)
	ca := filepath.Join(dir, "vault-ca.pem")
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); {
		select {
		case <-done:
			t.Fatal("disposable OpenBao exited before startup")
		case <-time.After(100 * time.Millisecond):
		}
		if _, err := os.Stat(ca); err != nil {
			continue
		}
		cfg := api.DefaultConfig()
		cfg.Address, cfg.MaxRetries, cfg.Timeout, cfg.DisableRedirects = "https://"+addr, 0, 3*time.Second, true
		check(t, cfg.ConfigureTLS(&api.TLSConfig{CACert: ca}))
		admin, err := api.NewClient(cfg)
		check(t, err)
		admin.SetToken(root)
		if h, err := admin.Sys().Health(); err == nil && h.Initialized && !h.Sealed {
			binary, err := os.ReadFile(filepath.Join(filepath.Dir(exe), "plugins", "marty"))
			check(t, err)
			_, err = admin.Logical().Write("sys/plugins/catalog/secret/marty", map[string]any{"command": "marty", "sha256": fmt.Sprintf("%x", sha256.Sum256(binary))})
			check(t, err)
			check(t, admin.Sys().Mount("oid4vci", &api.MountInput{Type: "marty"}))
			check(t, admin.Sys().Mount("didcomm", &api.MountInput{Type: "marty"}))
			return admin, stop, ca
		}
	}
	t.Fatal("disposable OpenBao failed to become ready")
	return nil, nil, ""
}

func provision(t *testing.T, admin *api.Client, mount, slot string) (Recipient, *api.Client) {
	t.Helper()
	tenant := "org_a"
	if mount == verifierMount {
		tenant = pilotTenant
	}
	keyPath := mount + "keys/" + tenant + "/" + slot
	key, err := admin.Logical().Write(keyPath, map[string]any{})
	check(t, err)
	version, ok := key.Data["version"].(string)
	if !ok || !keyVersion.MatchString(version) || key.Data["private_key"] != nil {
		t.Fatal("invalid public key reference")
	}
	acl := `path "` + keyPath + "/versions/" + version + `" { capabilities=["read"] }
path "` + mount + "decrypt/" + tenant + "/" + slot + "/" + version + `" { capabilities=["update"] }`
	return Recipient{Tenant: tenant, Slot: slot, Version: version}, scopedClient(t, admin, slot, acl)
}

func scopedClient(t *testing.T, admin *api.Client, slot, acl string) *api.Client {
	t.Helper()
	check(t, admin.Sys().PutPolicy(slot, acl))
	auth, err := admin.Auth().Token().Create(&api.TokenCreateRequest{Policies: []string{slot}, NoDefaultPolicy: true, TTL: "2m"})
	check(t, err)
	client, err := admin.Clone()
	check(t, err)
	client.SetToken(auth.Auth.ClientToken)
	return client
}

func TestLiveRecipient(t *testing.T) {
	admin, stop, _ := start(t)
	ref, client := provision(t, admin, issuerMount, "first")
	cfg, err := ref.Encryption(t.Context(), client.Logical())
	check(t, err)
	iss, compact := exercise(t, cfg)
	latencies := make([]time.Duration, 40)
	for i := range latencies {
		start := time.Now()
		_, err := iss.ParseCredentialRequestContext(t.Context(), compact, "application/jwt")
		check(t, err)
		latencies[i] = time.Since(start)
	}
	slices.Sort(latencies)
	t.Logf("40 sequential loopback credential parses including remote decryption: p50=%s p95=%s", latencies[19], latencies[37])
	denied := func(path string, body map[string]any) {
		t.Helper()
		_, err := client.Logical().Write(path, body)
		var response *api.ResponseError
		if !errors.As(err, &response) || response.StatusCode != 403 {
			t.Fatal("expected OpenBao policy denial")
		}
	}
	denied(issuerMount+"keys/org_a/first", map[string]any{})
	for _, path := range []string{issuerMount + "decrypt/org_b/first/", issuerMount + "decrypt/org_a/other/", "didcomm/haip/decrypt/org_a/first/"} {
		denied(path+ref.Version, map[string]any{"jwe": string(compact)})
	}
	// Rotation is a new slot and token. The old configuration remains
	// independently usable until its grant is retired.
	next, nextClient := provision(t, admin, issuerMount, "second")
	nextCfg, err := next.Encryption(t.Context(), nextClient.Logical())
	check(t, err)
	rotated, fresh := exercise(t, nextCfg)
	if next.Version == ref.Version {
		t.Fatal("rotation reused a key")
	}
	rejected(t, t.Context(), rotated, compact)
	rejected(t, t.Context(), iss, fresh)
	other := ref
	other.Tenant = "org_b"
	for _, wrong := range []Recipient{other, next} {
		if _, err := wrong.Encryption(t.Context(), client.Logical()); err == nil {
			t.Fatal("cross-scope key read")
		}
	}
	if _, err := iss.ParseCredentialRequestContext(t.Context(), compact, "application/jwt"); err != nil {
		t.Fatal("original version retired too early")
	}
	check(t, admin.Sys().PutPolicy(ref.Slot, `path "oid4vci/*" { capabilities=["deny"] }`))
	rejected(t, t.Context(), iss, compact)
	if _, err := rotated.ParseCredentialRequestContext(t.Context(), fresh, "application/jwt"); err != nil {
		t.Fatal("rotated recipient unavailable")
	}
	stop()
	rejected(t, t.Context(), rotated, fresh)
}

const (
	pilotTenant = "00000000-0000-4000-8000-000000000001"
	// Marty validates the purpose prefix and UUIDv5 tenant namespace.
	tenantNamespace = "c0496365873c56a7a1fdcd5cd6ba6464"
	documentRef     = "cred-dsc-" + tenantNamespace + "-pilot"
	requestRef      = "oid4vp-verifier-" + tenantNamespace + "-pilot"
)

type pilotSigners struct {
	version           string
	document, request crypto.Signer
	status            crypto.Signer
}

func bindSigner(t *testing.T, admin *api.Client, name string, version int, spki []byte) crypto.Signer {
	t.Helper()
	const mount = "transit"
	acl := `path "` + mount + "/sign/" + name + `" { capabilities=["update"] }`
	return transitSigner(t, scopedClient(t, admin, name, acl), name, version, spki)
}

func transitSigner(t *testing.T, client *api.Client, name string, version int, spki []byte) crypto.Signer {
	t.Helper()
	write := func(ctx context.Context, path string, data map[string]any) (map[string]any, error) {
		result, err := client.Logical().WriteWithContext(ctx, path, data)
		if err != nil {
			return nil, err
		}
		if result == nil {
			return nil, errors.New("missing Transit response")
		}
		return result.Data, nil
	}
	signer, err := openbao.NewES256Signer(write, "transit", name, version, spki)
	check(t, err)
	return signer
}

// The fixture administrator configures a short-lived workload role. Its
// login and signing token each permit one use. No fallback to the admin client.
func provisionDocumentRole(t *testing.T, admin *api.Client, version int) {
	t.Helper()
	if version == 1 {
		_, err := admin.Logical().Write("sys/auth/approle", map[string]any{"type": "approle"})
		check(t, err)
	}
	role := fmt.Sprintf("mdl-v%d", version)
	acl := fmt.Sprintf(`path "transit/sign/%s" {
		capabilities = ["update"]
		required_parameters = ["key_version"]
		allowed_parameters = { "key_version" = [%d], "*" = [] }
	}`, documentRef, version)
	check(t, admin.Sys().PutPolicy(role, acl))
	_, err := admin.Logical().Write("auth/approle/role/"+role, map[string]any{
		"token_policies": []string{role}, "token_no_default_policy": true,
		"token_num_uses": 1, "token_ttl": "30s", "token_max_ttl": "30s",
		"secret_id_num_uses": 1, "secret_id_ttl": "30s",
	})
	check(t, err)
}

func documentWorkload(t *testing.T, admin *api.Client, ca string, version int) *api.Client {
	t.Helper()
	path := fmt.Sprintf("auth/approle/role/mdl-v%d/", version)
	role, err := admin.Logical().Read(path + "role-id")
	check(t, err)
	secret, err := admin.Logical().Write(path+"secret-id", map[string]any{})
	check(t, err)
	return loginDocumentWorkload(t, admin.Address(), ca, role.Data["role_id"].(string), secret.Data["secret_id"].(string))
}

func loginDocumentWorkload(t *testing.T, address, ca, role, secret string) *api.Client {
	t.Helper()
	cfg := api.DefaultConfig()
	cfg.Address, cfg.MaxRetries, cfg.Timeout, cfg.DisableRedirects = address, 0, 3*time.Second, true
	check(t, cfg.ConfigureTLS(&api.TLSConfig{CACert: ca}))
	client, err := api.NewClient(cfg)
	check(t, err)
	client.ClearToken()
	session, err := client.Logical().Write("auth/approle/login", map[string]any{"role_id": role, "secret_id": secret})
	check(t, err)
	if session == nil || session.Auth == nil || session.Auth.ClientToken == "" {
		t.Fatal("missing workload grant")
	}
	client.SetToken(session.Auth.ClientToken)
	return client
}

func checkSpent(t *testing.T, signer crypto.Signer) {
	t.Helper()
	digest := sha256.Sum256([]byte("disposable single-use grant check"))
	if _, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256); err == nil {
		t.Fatal("document grant signed twice")
	}
}

// Provision only on the disposable server. Each adapter receives a sign-only
// client for one tenant and purpose and the trusted public key for the approved version.
func provisionSigners(t *testing.T, admin *api.Client, version int) pilotSigners {
	t.Helper()
	const mount = "transit"
	if version == 1 {
		check(t, admin.Sys().Mount(mount, &api.MountInput{Type: "transit"}))
	}
	newSigner := func(name string, selected int) crypto.Signer {
		t.Helper()
		path := mount + "/keys/" + name
		if version == 1 {
			_, err := admin.Logical().Write(path, map[string]any{"type": "ecdsa-p256"})
			check(t, err)
		}
		metadata, err := admin.Logical().Read(path)
		check(t, err)
		if metadata.Data["exportable"] != false || metadata.Data["allow_plaintext_backup"] != false {
			t.Fatal("expected a non-exportable Transit key")
		}
		key := metadata.Data["keys"].(map[string]any)[fmt.Sprint(selected)].(map[string]any)
		block, _ := pem.Decode([]byte(key["public_key"].(string)))
		if block == nil {
			t.Fatal("missing Transit public key")
		}
		return bindSigner(t, admin, name, selected, block.Bytes)
	}
	keys := pilotSigners{
		version: fmt.Sprint(version), document: newSigner(documentRef, version), request: newSigner(requestRef, version),
		status: newSigner("status-"+tenantNamespace+"-pilot", 1),
	}
	if keys.document.Public().(*ecdsa.PublicKey).Equal(keys.request.Public()) {
		t.Fatal("issuer and verifier must have separate signing keys")
	}
	return keys
}

// The test CA certifies the Transit public key. Only the CA and wallet
// device retain local private keys.
func leaf(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, name string, signer crypto.Signer) *x509.Certificate {
	t.Helper()
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: name, Country: ca.Subject.Country},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	if name == "issuer" {
		// ISO 18013-5 Annex B document signer.
		cert.UnknownExtKeyUsage = []asn1.ObjectIdentifier{{1, 0, 18013, 5, 1, 2}}
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, ca, signer.Public(), caKey)
	check(t, err)
	issued, err := x509.ParseCertificate(der)
	check(t, err)
	return issued
}

func verifierIdentity(t *testing.T, signer crypto.Signer) (*x509.Certificate, wallet.X5CVerifierRoots) {
	t.Helper()
	ca, caKey := verifiertest.ContractCA(t, "verifier root")
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	return leaf(t, ca, caKey, "verifier.example", signer), wallet.X5CVerifierRoots{Roots: roots}
}

// Test credentials and request signers use disposable certificates. The
// response private key is generated and used only by the OpenBao plugin.
func TestLiveResponse(t *testing.T) {
	for _, flow := range []string{"redirect", "dcapi"} {
		for index, enc := range []oid4vci.JWEEnc{oid4vci.A128GCM, oid4vci.A256GCM} {
			t.Run(flow+"_"+strings.ToLower(string(enc)), func(t *testing.T) {
				// Match the UUID route generated by Flow for a wallet transaction.
				slot := fmt.Sprintf("00000000-0000-4000-8000-%06d%06d", len(flow), index)
				admin, stop, ca := start(t)
				signers := provisionSigners(t, admin, 1)
				provisionDocumentRole(t, admin, 1)
				spki, err := x509.MarshalPKIXPublicKey(signers.document.Public())
				check(t, err)
				once := transitSigner(t, documentWorkload(t, admin, ca, 1), documentRef, 1, spki)
				digest := sha256.Sum256([]byte("document workload"))
				_, err = once.Sign(rand.Reader, digest[:], crypto.SHA256)
				check(t, err)
				checkSpent(t, once)
				list, err := statuslist.New(8, []uint8{0, 2}, "")
				check(t, err)
				entry := statuslist.StatusListRef{URI: "https://status.example/list", Idx: 1}
				if consumeStatus(t, t.Context(), signers, entry, list) != "2" {
					t.Fatal("expected suspended entry")
				}
				ref, client := provision(t, admin, verifierMount, slot)
				key, err := ref.ResponseKey(t.Context(), client.Logical())
				check(t, err)
				if _, err := ref.Encryption(t.Context(), client.Logical()); err == nil {
					t.Fatal("verifier grant opened an issuer recipient")
				}
				// Isolate revocation from outage so one cannot mask the other.
				parse := signedExchange(t, signers, key, flow == "dcapi", enc, ref, ca, client, nil)
				if os.Getenv("MARTY_TEST_GATEWAY") != "" {
					for i, adult := range []bool{true, false} {
						t.Run(fmt.Sprintf("age_over_18=%t", adult), func(t *testing.T) {
							freshSlot := fmt.Sprintf("00000000-0000-4000-8000-%06d%06d", len(flow), 10+2*index+i)
							fresh, scoped := provision(t, admin, verifierMount, freshSlot)
							bound, err := fresh.ResponseKey(t.Context(), scoped.Logical())
							check(t, err)
							signedExchange(t, signers, bound, flow == "dcapi", enc, fresh, ca, scoped, &adult)
						})
					}
				}
				if os.Getenv("MARTY_TEST_GATEWAY") != "" && enc == oid4vci.A256GCM {
					workload := provisionPolicyTLS(t, admin, ca)
					t.Run("registered/suspended_pending", func(t *testing.T) {
						registeredExchange(t, signers, admin, ca, flow == "dcapi", "", true, true, workload)
					})
					// The pending case rotated both keys after its offer was created.
					signers = provisionSigners(t, admin, 2)
					provisionDocumentRole(t, admin, 2)
					// The old role must fail at the ACL even though both versions exist.
					old := documentWorkload(t, admin, ca, 1)
					_, err = old.Logical().Write("transit/sign/"+documentRef, map[string]any{
						"key_version": 2, "input": base64.StdEncoding.EncodeToString(digest[:]), "prehashed": true,
					})
					var denial *api.ResponseError
					if !errors.As(err, &denial) || denial.StatusCode != 403 {
						t.Fatal("expected version-scoped Transit policy denial")
					}
					for _, adult := range []bool{true, false} {
						t.Run(fmt.Sprintf("registered/age_over_18=%t", adult), func(t *testing.T) {
							registeredExchange(t, signers, admin, ca, flow == "dcapi", "", adult, false, workload)
						})
						if flow == "redirect" {
							t.Run(fmt.Sprintf("registered_post/age_over_18=%t", adult), func(t *testing.T) {
								registeredExchange(t, signers, admin, ca, false, rand.Text(), adult, false, workload)
							})
						}
					}
				}
				// Retiring the document grant must leave the request grant intact.
				digest = sha256.Sum256([]byte("pilot signing availability"))
				sign := func(s crypto.Signer) error {
					_, err := s.Sign(rand.Reader, digest[:], crypto.SHA256)
					return err
				}
				check(t, admin.Sys().PutPolicy(documentRef, `path "transit/*" { capabilities=["deny"] }`))
				if sign(signers.document) == nil {
					t.Fatal("retired document grant still signed")
				}
				check(t, sign(signers.request))
				if flow == "dcapi" {
					stop()
					if sign(signers.request) == nil {
						t.Fatal("request signed during Transit outage")
					}
					if parse() == nil {
						t.Fatal("response accepted during outage")
					}
				} else {
					check(t, admin.Sys().PutPolicy(slot, `path "didcomm/*" { capabilities=["deny"] }`))
					if parse() == nil {
						t.Fatal("retired grant accepted")
					}
				}
			})
		}
	}
}

const (
	mdlType      = "org.iso.18013.5.1.mDL"
	mdlNamespace = "org.iso.18013.5.1"
)

func prepareLicence(t *testing.T, signer crypto.Signer, device *ecdsa.PrivateKey) (func(crypto.Signer, string, any) wallet.HeldCredential, verifier.X5ChainIssuerKeyResolver, verifier.X5ChainIssuerKeyResolver, *x509.Certificate, *ecdsa.PublicKey) {
	t.Helper()
	ca, caKey := verifiertest.ContractCA(t, "issuer root")
	ca.RawSubject = nil
	ca.Subject.Country = []string{"US"}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, ca.PublicKey, caKey)
	check(t, err)
	ca, err = x509.ParseCertificate(der)
	check(t, err)
	cert := leaf(t, ca, caKey, "issuer", signer)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	now := time.Now().Add(-time.Minute)
	issue := func(signer crypto.Signer, claim string, value any) wallet.HeldCredential {
		signed, err := mdoc.Issue(signer, oid4vci.COSEES256, mdoc.Claims{
			DocType: mdlType, DeviceKey: &device.PublicKey, Signed: now, ValidFrom: now, ValidUntil: now.Add(time.Hour),
			NameSpaces: map[string]map[string]any{mdlNamespace: {claim: value, "family_name": "Undisclosed"}},
		}, mdoc.IssueOptions{X5Chain: [][]byte{cert.Raw}})
		check(t, err)
		encoded, err := signed.Marshal()
		check(t, err)
		return wallet.HeldCredential{Format: mdoc.CredentialFormat, Credential: base64.RawURLEncoding.EncodeToString(encoded), HolderKey: device, MdocDocType: mdlType}
	}
	resolver := func(number int64, entries ...x509.RevocationListEntry) verifier.X5ChainIssuerKeyResolver {
		der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
			Number: big.NewInt(number), ThisUpdate: now, NextUpdate: now.Add(time.Hour), RevokedCertificateEntries: entries,
		}, ca, caKey)
		check(t, err)
		crl, err := x509.ParseRevocationList(der)
		check(t, err)
		return verifier.X5ChainIssuerKeyResolver{RootsByDocType: map[string]*x509.CertPool{mdlType: roots},
			Revocation: certrevocation.CRLs{Lists: func(context.Context) ([]*x509.RevocationList, error) { return []*x509.RevocationList{crl}, nil }}}
	}
	return issue,
		resolver(1), resolver(2, x509.RevocationListEntry{SerialNumber: cert.SerialNumber, RevocationTime: now}), ca, cert.PublicKey.(*ecdsa.PublicKey)
}

func walletVerifier(t *testing.T, slot string, cert *x509.Certificate, signer crypto.Signer, enc oid4vci.JWEEnc) *verifier.Verifier {
	t.Helper()
	uri, err := fapi.ParseEndpointURL("https://verifier.example/v1/flows/instances/" + slot + "/submit")
	check(t, err)
	var contract struct {
		Mdoc map[string]any `json:"mdoc_vp_format"`
	}
	raw, err := os.ReadFile("../../contracts/flow-request-object-behavior.json")
	check(t, err)
	check(t, json.Unmarshal(raw, &contract))
	v, err := verifier.New(verifier.Config{
		MaxRemoteResponseBytes: 2 << 20, Assurance: verifier.AssuranceDevelopment, ClientCertificate: cert, ResponseURI: uri, SigningAlg: oid4vci.ES256,
		EncValuesSupported: []oid4vci.JWEEnc{enc}, VPFormatsSupported: map[string]any{mdoc.CredentialFormat: contract.Mdoc},
	}, verifier.Dependencies{Signer: signer, Random: rand.Reader})
	check(t, err)
	return v
}

func presentLicence(t *testing.T, key *ResponseKey, enc oid4vci.JWEEnc, request wallet.AuthorizationRequest, held wallet.HeldCredential) (wallet.BuildDirectPostResponseParams, string) {
	t.Helper()
	ctx := t.Context()
	if request.ResponseEncryptionKey == nil || request.ResponseEncryptionKeyID != key.Public().Kid || !key.point.Equal(request.ResponseEncryptionKey) || request.ResponseEncryptionEnc != string(enc) {
		t.Fatal("wallet selected a different response key or algorithm")
	}
	format := request.VPFormats[mdoc.CredentialFormat]
	if !slices.Equal(format.IssuerAuthAlgValues, []int64{-7}) || !slices.Equal(format.DeviceAuthAlgValues, []int64{-7}) || !request.VPFormats.Accepts(held) {
		t.Fatal("wallet did not recognize Flow's ES256 issuer and device requirements")
	}
	vp, err := wallet.PresentCredentials(ctx, wallet.PresentationRequest{Query: request.Query, Credentials: []wallet.HeldCredential{held},
		Nonce: request.Nonce, Audience: request.ClientID, Origin: request.Origin, ResponseURI: request.ResponseURI, ResponseEncryptionKey: request.ResponseEncryptionKey})
	check(t, err)
	response := wallet.BuildDirectPostResponseParams{VPToken: vp, State: request.State,
		EncryptionKey: request.ResponseEncryptionKey, EncryptionKeyID: request.ResponseEncryptionKeyID, EncryptionEnc: request.ResponseEncryptionEnc}
	compact, err := wallet.BuildDirectPostResponse(response)
	check(t, err)
	return response, compact
}

// Exercise the public APIs on both sides. Use only the verified request
// for wallet presentation, and only frozen verifier state for acceptance.
func signedExchange(t *testing.T, signers pilotSigners, key *ResponseKey, dc bool, enc oid4vci.JWEEnc, ref Recipient, caFile string, scoped *api.Client, adult *bool) func() error {
	t.Helper()
	ctx := t.Context()
	cert, trust := verifierIdentity(t, signers.request)
	v := walletVerifier(t, ref.Slot, cert, signers.request, enc)
	meta, err := dcql.NewMdocMeta(dcql.MdocMeta{DoctypeValue: mdlType})
	check(t, err)
	// A large synthetic binary data element exercises compact and
	// base64 JSON framing separately from the one MiB plaintext budget.
	claim, value := "given_name", any("Alice")
	if adult != nil {
		claim, value = "age_over_18", *adult
	}
	large := adult == nil && dc && enc == oid4vci.A256GCM
	if large {
		claim, value = "portrait", make([]byte, 610<<10)
	}
	query := dcql.Query{Credentials: []dcql.CredentialQuery{{ID: "mdl", Format: mdoc.CredentialFormat, Meta: meta,
		Claims: []dcql.ClaimsQuery{{Path: dcql.Path{dcql.PathKey(mdlNamespace), dcql.PathKey(claim)}}}}}}
	point, err := key.point.ECDH()
	check(t, err)
	recipient := &verifier.ResponseEncryptionRecipient{PublicKey: point, KeyID: key.Public().Kid}
	device, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, err)
	issue, issuer, revoked, root, _ := prepareLicence(t, signers.document, device)
	held := issue(signers.document, claim, value)
	anchor := sha256.Sum256(root.Raw)
	verify := verifier.VerifyResponseRequest{Query: query, MdocIssuerKeys: issuer, ResponseEncryptionPublicKey: point}
	var request wallet.AuthorizationRequest
	state := ""
	if dc {
		verify.Origin = "https://verifier.example"
		verify.ExpectedOrigins = []string{verify.Origin}
		built, err := v.BuildDCAPIAuthorizationRequest(verifier.BuildDCAPIAuthorizationRequestRequest{
			Query: query, ExpectedOrigins: verify.ExpectedOrigins, ResponseRecipient: recipient})
		check(t, err)
		if built.ResponseDecryptionKey != nil {
			t.Fatal("unexpected local DC API response private key")
		}
		verify.ExpectedNonce = built.Nonce
		request, err = wallet.ParseDCAPIRequestContext(ctx, wallet.ParseDCAPIRequestParams{Request: built.RequestObject, Origin: verify.Origin, VerifierTrust: trust})
		check(t, err)
	} else {
		state = rand.Text()
		if adult != nil {
			state = ref.Slot
		}
		built, err := v.BuildAuthorizationRequest(verifier.BuildAuthorizationRequestRequest{Query: query, State: state, ResponseRecipient: recipient})
		check(t, err)
		if built.ResponseDecryptionKey != nil {
			t.Fatal("unexpected local redirect response private key")
		}
		verify.ExpectedNonce = built.Nonce
		request, err = wallet.ParseAuthorizationRequestContext(ctx, wallet.ParseAuthorizationRequestParams{RequestObject: built.RequestObject, ClientID: v.ClientID(), VerifierTrust: trust})
		check(t, err)
	}
	response, compact := presentLicence(t, key, enc, request, held)
	// This pilot advertises an immutable key ID. An absent or different
	// ID must stop at the verifier, before a gateway or plugin call.
	if !large {
		strict := *key
		strict.open = func(context.Context, verifier.EncryptedResponse) ([]byte, error) {
			t.Fatal("unbound response reached the opener")
			return nil, errRecipient
		}
		for _, kid := range []string{"", "other-version"} {
			response.EncryptionKeyID = kid
			unbound, err := wallet.BuildDirectPostResponse(response)
			check(t, err)
			if _, err := strict.Parse(ctx, v, query, unbound); err == nil {
				t.Fatal("accepted a missing or mismatched key ID")
			}
		}
	}
	// In the gateway lane only the response opened through Flow is eligible
	// for credential verification. Negative plugin checks below still use
	// their own scoped client so they cannot fail on fixture setup.
	if large && len(compact) <= 1<<20 {
		t.Fatal("large mDL did not exercise the compact boundary")
	}
	source := *key
	if executable := os.Getenv("MARTY_TEST_GATEWAY"); executable != "" {
		var decision *decisionProbe
		if adult != nil {
			decision = &decisionProbe{Nonce: verify.ExpectedNonce, Client: v.ClientID(), Query: query, Anchor: fmt.Sprintf("%x", anchor),
				key: key, verifier: v, request: verify, revoked: revoked, state: state, expected: *adult}
		}
		source.open = gatewayOpener(t, executable, ref, scoped, caFile, dc, decision)
	}
	verify, err = source.boundRequest(ctx, v, compact, state, verify)
	check(t, err)
	other := query
	other.Credentials = slices.Clone(query.Credentials)
	other.Credentials[0].ID = "other"
	if _, err := key.Parse(ctx, v, other, compact); err == nil {
		t.Fatal("accepted an unrequested presentation")
	}
	if _, err := key.Verify(ctx, v, compact, rand.Text(), verify); err == nil {
		t.Fatal("accepted a different request state")
	}
	// Invalid request bindings must fail before the remote decrypt operation.
	unopened := *key
	unopened.open = func(context.Context, verifier.EncryptedResponse) ([]byte, error) {
		t.Fatal("opened a response before validating the request binding")
		return nil, errRecipient
	}
	missing := verify
	missing.ExpectedNonce = ""
	if _, err := unopened.Verify(ctx, v, compact, state, missing); err == nil {
		t.Fatal("accepted a missing expected nonce")
	}
	mismatched := verify
	mismatched.ResponseEncryptionPublicKey, err = device.PublicKey.ECDH()
	check(t, err)
	if _, err := unopened.Verify(ctx, v, compact, state, mismatched); err == nil {
		t.Fatal("accepted the holder key as the response recipient")
	}
	local := verify
	local.ResponseEncryptionKey = device
	if _, err := unopened.Verify(ctx, v, compact, state, local); err == nil {
		t.Fatal("accepted a local response private key")
	}
	result, err := v.VerifyResponse(ctx, verify)
	check(t, err)
	if len(result.Credentials) != 1 || result.Credentials[0].CredentialQueryID != "mdl" || len(result.Discarded) != 0 {
		t.Fatal("unexpected verification result")
	}
	claims := result.Credentials[0].Claims
	shown, ok := claims[mdlNamespace].(map[string]any)
	if !ok || len(claims) != 1 || len(shown) != 1 || !reflect.DeepEqual(shown[claim], value) {
		t.Fatal("disclosure differs from the request")
	}
	if dc {
		wrongOrigin := verify
		wrongOrigin.Origin = "https://other.example"
		if _, err := v.VerifyResponse(ctx, wrongOrigin); err == nil {
			t.Fatal("accepted an unexpected DC API origin")
		}
	}
	verify.MdocIssuerKeys = revoked
	if _, err := v.VerifyResponse(ctx, verify); err == nil {
		t.Fatal("accepted a revoked document signer")
	}
	verify.MdocIssuerKeys = issuer
	verify.ExpectedNonce = rand.Text()
	if _, err := v.VerifyResponse(ctx, verify); err == nil {
		t.Fatal("accepted another request's nonce")
	}
	return func() error { _, err := key.Parse(ctx, v, query, compact); return err }
}
