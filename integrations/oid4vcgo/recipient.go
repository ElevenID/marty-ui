// Package pilot connects the OID4VCgo issuer and verifier parsers to Marty's OpenBao
// extension. The caller supplies trusted configuration for one tenant.
package pilot

import (
	"context"
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"time"

	oid4vci "github.com/idfoundry/oid4vcgo"
	"github.com/idfoundry/oid4vcgo/dcql"
	"github.com/idfoundry/oid4vcgo/issuer"
	"github.com/idfoundry/oid4vcgo/verifier"
	api "github.com/openbao/openbao/api/v2"
)

// A distinct mount separates issuer keys, storage and ACLs from the
// existing didcomm/haip verifier response keys.
const issuerMount = "oid4vci/haip/"
const verifierMount = "didcomm/haip/"

var (
	component    = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	keyVersion   = regexp.MustCompile(`^[0-9a-f]{32}$`)
	errRecipient = errors.New("recipient unavailable")
)

// Recipient identifies one immutable key. A new slot provisions a
// fresh key on rotation. Never derive these fields from a wallet request.
type Recipient struct {
	Tenant, Slot, Version string
}

func (r Recipient) matches(s *api.Secret) bool {
	return s != nil && s.Data["tenant"] == r.Tenant && s.Data["flow"] == r.Slot && s.Data["version"] == r.Version
}

// Encryption reads only a pinned public key. Configure the client for the
// trusted OpenBao origin with TLS, no redirects, a finite timeout and a
// token permitting only this version's public read and decrypt operation.
func (r Recipient) Encryption(ctx context.Context, client *api.Logical) (*issuer.RequestEncryptionSupport, error) {
	key, err := r.bind(ctx, client, issuerMount)
	if err != nil {
		return nil, err
	}
	point, err := key.point.ECDH()
	if err != nil {
		return nil, errRecipient
	}

	recipient, err := issuer.NewRemoteRequestDecryptionKey(key.public.Kid, point, key.open)
	if err != nil {
		return nil, errRecipient
	}
	// go-jose decompresses zip before returning. This provider must
	// return authenticated bytes before decompression, so disable zip.
	return &issuer.RequestEncryptionSupport{
		Keys: []issuer.RequestDecryptionKey{recipient}, Required: true,
		EncValuesSupported: []oid4vci.JWEEnc{oid4vci.A128GCM, oid4vci.A256GCM},
	}, nil
}

// ResponseKey binds the public recipient and the authenticated opener to
// one verifier request. Keep this binding in trusted request state.
type ResponseKey struct {
	public oid4vci.JWK
	point  *ecdsa.PublicKey
	open   func(context.Context, verifier.EncryptedResponse) ([]byte, error)
}

// ResponseKey reads the verifier key through its own mount and scoped grant.
func (r Recipient) ResponseKey(ctx context.Context, client *api.Logical) (*ResponseKey, error) {
	return r.bind(ctx, client, verifierMount)
}

// Public returns the public recipient for the wallet.
func (k *ResponseKey) Public() oid4vci.JWK { return k.public }

// Verify checks one encrypted presentation against trusted request state.
// Redirects require state. DC API uses the browser origin instead. The
// caller owns replay protection and the decision to accept verified claims.
func (k *ResponseKey) Verify(ctx context.Context, v *verifier.Verifier, compact, state string, req verifier.VerifyResponseRequest) (verifier.VerifyResponseResult, error) {
	bound, err := k.boundRequest(ctx, v, compact, state, req)
	if err != nil {
		return verifier.VerifyResponseResult{}, err
	}
	return v.VerifyResponse(ctx, bound)
}

func (k *ResponseKey) boundRequest(ctx context.Context, v *verifier.Verifier, compact, state string, req verifier.VerifyResponseRequest) (verifier.VerifyResponseRequest, error) {
	var zero verifier.VerifyResponseRequest
	if k == nil || k.point == nil || k.open == nil || v == nil || req.ExpectedNonce == "" || req.ResponseEncryptionKey != nil {
		return zero, errRecipient
	}
	if req.Origin == "" {
		if state == "" || len(req.ExpectedOrigins) != 0 {
			return zero, errRecipient
		}
	} else if state != "" || !slices.Contains(req.ExpectedOrigins, req.Origin) {
		return zero, errRecipient
	}
	point, err := k.point.ECDH()
	if err != nil || (req.ResponseEncryptionPublicKey != nil && !point.Equal(req.ResponseEncryptionPublicKey)) {
		return zero, errRecipient
	}
	req.ResponseEncryptionPublicKey = point
	req.Response, err = k.Parse(ctx, v, req.Query, compact)
	if err != nil || req.Response.State != state {
		return zero, errRecipient
	}
	return req, nil
}

// Parse opens the response for the frozen query. The caller must still
// verify state, nonce, trust, disclosure and holder binding before use.
func (k *ResponseKey) Parse(ctx context.Context, v *verifier.Verifier, query dcql.Query, compact string) (verifier.ParsedResponse, error) {
	if k == nil || v == nil {
		return verifier.ParsedResponse{}, errRecipient
	}
	return v.ParseDirectPostJWTResponseWith(ctx, compact, k.public.Kid, query, k.open)
}

func (r Recipient) bind(ctx context.Context, client *api.Logical, mount string) (*ResponseKey, error) {
	if client == nil || !component.MatchString(r.Tenant) || !component.MatchString(r.Slot) || !keyVersion.MatchString(r.Version) {
		return nil, errRecipient
	}
	scope := r.Tenant + "/" + r.Slot
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ref, err := client.ReadWithContext(ctx, mount+"keys/"+scope+"/versions/"+r.Version)
	if err != nil || !r.matches(ref) {
		return nil, errRecipient
	}
	fields, ok := ref.Data["public_jwk"].(map[string]any)
	if !ok || len(fields) != 7 || fields["alg"] != "ECDH-ES" || fields["use"] != "enc" ||
		fields["crv"] != "P-256" || fields["kty"] != "EC" || fields["kid"] != "oid4vp-haip-"+r.Version {
		return nil, errRecipient
	}
	raw, err := json.Marshal(fields)
	if err != nil {
		return nil, errRecipient
	}
	var jwk oid4vci.JWK
	if json.Unmarshal(raw, &jwk) != nil {
		return nil, errRecipient
	}
	pub, err := jwk.PublicOnly()
	ec, ok := pub.(*ecdsa.PublicKey)
	if err != nil || !ok {
		return nil, errRecipient
	}
	path := mount + "decrypt/" + scope + "/" + r.Version
	open := func(ctx context.Context, m verifier.EncryptedResponse) ([]byte, error) {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		reply, err := client.WriteWithContext(ctx, path, map[string]any{"jwe": m.Compact()})
		if err != nil || !r.matches(reply) {
			return nil, errRecipient
		}
		encoded, ok := reply.Data["plaintext_base64"].(string)
		if !ok || len(encoded) != base64.StdEncoding.EncodedLen(len(m.Ciphertext)) {
			return nil, errRecipient
		}
		plain, err := base64.StdEncoding.Strict().DecodeString(encoded)
		if err != nil || len(plain) != len(m.Ciphertext) {
			clear(plain)
			return nil, errRecipient
		}
		return plain, nil
	}
	return &ResponseKey{public: jwk, point: ec, open: open}, nil
}
