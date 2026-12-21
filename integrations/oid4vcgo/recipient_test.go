package pilot

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	fapi "github.com/idfoundry/fapigo"
	oid4vci "github.com/idfoundry/oid4vcgo"
	"github.com/idfoundry/oid4vcgo/issuer"
	api "github.com/openbao/openbao/api/v2"
)

// Parsing requires a configured issuer. The ephemeral signer is never
// called. All request decryption happens in the OpenBao extension.
func parser(t *testing.T, encryption *issuer.RequestEncryptionSupport) *issuer.Issuer {
	t.Helper()
	base, err := fapi.ParseIssuerURL("https://issuer.example")
	check(t, err)
	endpoint, err := fapi.ParseEndpointURL("https://issuer.example/credential")
	check(t, err)
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, err)
	iss, err := issuer.New(issuer.Config{
		Assurance: issuer.AssuranceDevelopment, Issuer: base,
		Endpoints:         issuer.Endpoints{Credential: endpoint},
		Limits:            issuer.Limits{MaxProofAge: time.Minute},
		RequestEncryption: encryption,
		CredentialConfigurationsSupported: map[string]issuer.CredentialConfiguration{
			"account": {Format: "dc+sd-jwt", Scope: "account", VCT: "https://issuer.example/account",
				CryptographicBindingMethodsSupported: []string{"jwk"}, CredentialSigningAlgValuesSupported: []string{"ES256"},
				ProofTypesSupported: map[string]oid4vci.ProofTypeConfiguration{oid4vci.ProofTypeJWT: {ProofSigningAlgValuesSupported: []string{"ES256"}}}},
		},
	}, issuer.Dependencies{Random: rand.Reader, SDJWTSigner: &issuer.SDJWTSigner{Signer: signer, Alg: oid4vci.ES256}})
	check(t, err)
	return iss
}

func encrypted(t *testing.T, key oid4vci.JWK, enc jose.ContentEncryption, body string) []byte {
	t.Helper()
	pub, err := key.PublicOnly()
	check(t, err)
	e, err := jose.NewEncrypter(enc, jose.Recipient{Algorithm: jose.ECDH_ES, Key: pub, KeyID: key.Kid}, nil)
	check(t, err)
	message, err := e.Encrypt([]byte(body))
	check(t, err)
	compact, err := message.CompactSerialize()
	check(t, err)
	return []byte(compact)
}

func rejected(t *testing.T, ctx context.Context, iss *issuer.Issuer, compact []byte) {
	t.Helper()
	got, ok, err := iss.DecryptRequestBodyContext(ctx, compact, "application/jwt")
	if err == nil || ok || got != nil {
		t.Fatal("request did not fail closed")
	}
}

func exercise(t *testing.T, cfg *issuer.RequestEncryptionSupport) (*issuer.Issuer, []byte) {
	t.Helper()
	if len(cfg.Keys) != 1 || cfg.Keys[0].PrivateKey != nil {
		t.Fatal("expected a single provider-held key")
	}
	iss := parser(t, cfg)
	md := iss.Metadata().CredentialRequestEncryption
	if !md.EncryptionRequired || len(md.ZipValuesSupported) != 0 || len(md.JWKS.Keys) != 1 || len(md.EncValuesSupported) != 2 {
		t.Fatal("unexpected encryption metadata")
	}
	key := md.JWKS.Keys[0]
	const request = `{"credential_configuration_id":"account","proofs":{"jwt":["fixture"]}}`
	var compact []byte
	for _, alg := range []jose.ContentEncryption{jose.A128GCM, jose.A256GCM} {
		compact = encrypted(t, key, alg, request)
		req, err := iss.ParseCredentialRequestContext(t.Context(), compact, "application/jwt")
		check(t, err)
		if !req.RequestWasEncrypted || req.CredentialConfigurationID != "account" || len(req.Proofs["jwt"]) != 1 {
			t.Fatal("credential request mismatch")
		}
		deferred := encrypted(t, key, alg, `{"transaction_id":"txn"}`)
		poll, err := iss.ParseDeferredCredentialRequestContext(t.Context(), deferred, "application/jwt")
		check(t, err)
		if !poll.RequestWasEncrypted || poll.TransactionID != "txn" {
			t.Fatal("deferred request mismatch")
		}
	}
	if _, err := iss.ParseCredentialRequest([]byte(request), "application/json"); err == nil {
		t.Fatal("plaintext fallback")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	rejected(t, ctx, iss, compact)
	rejected(t, t.Context(), iss, encrypted(t, key, jose.A192GCM, request))
	parts := strings.Split(string(compact), ".")
	parts[3] = strings.Repeat("A", len(parts[3]))
	rejected(t, t.Context(), iss, []byte(strings.Join(parts, ".")))
	return iss, compact
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestRecipientScope(t *testing.T) {
	r := Recipient{"org_a", "first", "0123456789abcdef0123456789abcdef"}
	for _, other := range []Recipient{
		{"org_b", r.Slot, r.Version}, {r.Tenant, "other", r.Version}, {r.Tenant, r.Slot, "0123456789abcdef0123456789abcdee"},
	} {
		response := &api.Secret{Data: map[string]any{"tenant": other.Tenant, "flow": other.Slot, "version": other.Version}}
		if r.matches(response) {
			t.Error("accepted a response for another recipient")
		}
	}
	if r.matches(nil) || r.matches(&api.Secret{}) {
		t.Error("accepted an empty provider result")
	}
	for _, bad := range []Recipient{{"a/b", r.Slot, r.Version}, {r.Tenant, "..", r.Version}, {r.Tenant, r.Slot, "current"}} {
		if _, err := bad.Encryption(t.Context(), &api.Logical{}); err == nil {
			t.Error("accepted an invalid key scope")
		}
	}
}
