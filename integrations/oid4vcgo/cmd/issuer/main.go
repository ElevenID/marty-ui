// Command issuer is a single-operation credential worker. It possesses no
// signing key, token, listener, tenant selector or authority to sign.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/fxamacker/cbor/v2"
	jose "github.com/go-jose/go-jose/v4"
	fapi "github.com/idfoundry/fapigo"

	oid4vci "github.com/idfoundry/oid4vcgo"
	"github.com/idfoundry/oid4vcgo/certrevocation"
	"github.com/idfoundry/oid4vcgo/credential/mdoc"
	"github.com/idfoundry/oid4vcgo/credential/sdjwtvc"
	"github.com/idfoundry/oid4vcgo/dcql"
	"github.com/idfoundry/oid4vcgo/oid4vpmdoc"
	"github.com/idfoundry/oid4vcgo/verifier"
)

const maxFrame = 4 << 20

var denied = errors.New("credential worker rejected request")

type operation struct {
	Algorithm            string         `json:"algorithm,omitempty"`
	Format               string         `json:"format,omitempty"`
	Namespace            string         `json:"namespace,omitempty"`
	IssuerID             string         `json:"issuer_id"`
	VerificationMethodID string         `json:"verification_method_id"`
	CredentialID         string         `json:"credential_id"`
	VCT                  string         `json:"vct"`
	Subject              *string        `json:"subject"`
	IssuerJWK            map[string]any `json:"issuer_jwk"`
	HolderJWK            map[string]any `json:"holder_jwk"`
	Claims               map[string]any `json:"claims"`
	SelectiveDisclosure  []string       `json:"selective_disclosure"`
	IssuedAt             int64          `json:"issued_at"`
	ExpiresAt            int64          `json:"expires_at"`
	CertificateChain     []string       `json:"certificate_chain"`
}

type exchange struct {
	Kind       string `json:"kind"`
	Payload    string `json:"payload,omitempty"`
	Signature  string `json:"signature,omitempty"`
	Credential string `json:"credential,omitempty"`
}

func readFrame(r io.Reader, out any) error {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return denied
	}
	l := binary.BigEndian.Uint32(header[:])
	if l == 0 || l > maxFrame {
		return denied
	}
	frame := make([]byte, l)
	if _, err := io.ReadFull(r, frame); err != nil {
		return denied
	}
	d := json.NewDecoder(bytes.NewReader(frame))
	d.UseNumber()
	d.DisallowUnknownFields()
	var extra any
	if d.Decode(out) != nil || d.Decode(&extra) != io.EOF {
		return denied
	}
	return nil
}

func writeFrame(w *bufio.Writer, value any) error {
	frame, err := json.Marshal(value)
	if err != nil || len(frame) == 0 || len(frame) > maxFrame {
		return denied
	}
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(len(frame)))
	if _, err = w.Write(header[:]); err != nil {
		return denied
	}
	if _, err = w.Write(frame); err != nil {
		return denied
	}
	return w.Flush()
}

type messageSigner struct {
	key  crypto.PublicKey
	in   io.Reader
	out  *bufio.Writer
	used bool
}

var _ crypto.MessageSigner = (*messageSigner)(nil)

func (s *messageSigner) Public() crypto.PublicKey { return s.key }

// Ed25519 signs the original message without prehashing.
func (s *messageSigner) Sign(_ io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	key, ok := s.key.(ed25519.PublicKey)
	if !ok || len(key) != ed25519.PublicKeySize || opts != crypto.Hash(0) {
		return nil, denied
	}
	sig, err := s.requestSignature(message)
	if err != nil || !ed25519.Verify(key, message, sig) {
		return nil, denied
	}
	return sig, nil
}

func (s *messageSigner) requestSignature(message []byte) ([]byte, error) {
	if s.used || len(message) == 0 {
		return nil, denied
	}
	s.used = true
	if err := writeFrame(s.out, exchange{Kind: "sign", Payload: base64.RawURLEncoding.EncodeToString(message)}); err != nil {
		return nil, denied
	}
	var response exchange
	if readFrame(s.in, &response) != nil || response.Kind != "signature" || response.Payload != "" || response.Credential != "" {
		return nil, denied
	}
	return base64.RawURLEncoding.Strict().DecodeString(response.Signature)
}

func (s *messageSigner) SignMessage(_ io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	// The fork verifies the returned RSA signature against the exact
	// message and requested padding before releasing the issuer JWT.
	if _, ok := s.key.(*rsa.PublicKey); ok {
		return s.requestSignature(message)
	}
	key, ok := s.key.(*ecdsa.PublicKey)
	if !ok || opts == nil {
		return nil, denied
	}
	hash := crypto.SHA256
	if key.Curve.Params().Name == "P-384" {
		hash = crypto.SHA384
	}
	if opts.HashFunc() != hash {
		return nil, denied
	}
	sig, err := s.requestSignature(message)
	size := key.Curve.Params().BitSize / 8
	if err != nil || len(sig) != 2*size {
		return nil, denied
	}
	r := new(big.Int).SetBytes(sig[:size])
	v := new(big.Int).SetBytes(sig[size:])
	var digest []byte
	if hash == crypto.SHA384 {
		sum := sha512.Sum384(message)
		digest = sum[:]
	} else {
		sum := sha256.Sum256(message)
		digest = sum[:]
	}
	if !ecdsa.Verify(key, digest, r, v) {
		return nil, denied
	}
	return asn1.Marshal(struct{ R, S *big.Int }{r, v})
}

func publicOnly(fields map[string]any) (crypto.PublicKey, error) {
	for _, k := range []string{"d", "rsa_d", "p", "q", "dp", "dq", "qi", "oth", "k"} {
		if _, ok := fields[k]; ok {
			return nil, denied
		}
	}
	raw, err := json.Marshal(fields)
	if err != nil {
		return nil, denied
	}
	var key oid4vci.JWK
	if json.Unmarshal(raw, &key) != nil {
		return nil, denied
	}
	return key.PublicOnly()
}

// Keep Marty's existing flat IETF claims and timestamps. This worker is not an
// authorization server, a status allocator, or a holder proof verifier.
func (op operation) prepare() (sdjwtvc.Claims, sdjwtvc.IssueOptions, error) {
	var claims sdjwtvc.Claims
	var opts sdjwtvc.IssueOptions
	if op.IssuerID == "" || op.VerificationMethodID == "" || op.CredentialID == "" ||
		op.VCT == "" || op.IssuedAt <= 0 || op.ExpiresAt <= op.IssuedAt ||
		(op.Subject != nil && *op.Subject == "") || (op.HolderJWK != nil && op.Subject == nil) {
		return claims, opts, denied
	}
	claims = sdjwtvc.Claims{
		VCT: op.VCT, Iss: op.IssuerID, Nbf: &op.IssuedAt, Exp: &op.ExpiresAt,
		Additional: map[string]any{"jti": op.CredentialID, "iat": op.IssuedAt},
	}
	if op.Subject != nil {
		claims.Additional["sub"] = *op.Subject
		claims.CNF = map[string]any{"kid": *op.Subject}
	}
	if op.HolderJWK != nil {
		if _, err := publicOnly(op.HolderJWK); err != nil {
			return claims, opts, denied
		}
		claims.CNF = map[string]any{"jwk": op.HolderJWK}
	}
	opts.EmitLegacyTyp = op.Format == "vc+sd-jwt"
	for name, value := range op.Claims {
		switch name {
		case "iss", "iat", "jti", "vct", "sub", "exp", "nbf", "cnf":
			return claims, opts, denied
		case "status":
			var ok bool
			claims.Status, ok = value.(map[string]any)
			if !ok {
				return claims, opts, denied
			}
		case "vct#integrity":
			var ok bool
			claims.VCTIntegrity, ok = value.(string)
			if !ok || claims.VCTIntegrity == "" {
				return claims, opts, denied
			}
		case "aka_vcts":
			values, ok := value.([]any)
			if !ok || len(values) == 0 {
				return claims, opts, denied
			}
			for _, item := range values {
				name, ok := item.(string)
				if !ok {
					return claims, opts, denied
				}
				claims.AkaVCTs = append(claims.AkaVCTs, name)
			}
		default:
			claims.Additional[name] = value
		}
	}
	selected := make(map[string]bool)
	for _, name := range op.SelectiveDisclosure {
		switch name {
		case "iss", "nbf", "exp", "cnf", "vct", "vct#integrity", "aka_vcts", "status", "_sd", "_sd_alg", "...":
			return claims, opts, denied
		}
		if value, ok := claims.Additional[name]; ok && !selected[name] {
			claims.Additional[name] = sdjwtvc.SD(value)
			selected[name] = true
		}
	}
	opts.KeyID = op.VerificationMethodID
	for _, item := range op.CertificateChain {
		der, err := base64.StdEncoding.Strict().DecodeString(item)
		if err != nil {
			return claims, opts, denied
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return claims, opts, denied
		}
		if opts.IssuerCertificate == nil {
			opts.IssuerCertificate = cert
		} else {
			opts.IssuerIntermediates = append(opts.IssuerIntermediates, cert)
		}
	}
	return claims, opts, nil
}

// Convert Marty's JSON data elements to ISO mdoc CBOR without treating
// arbitrary text as bytes. Match the existing full-date/date-time distinction.
func mdocValue(value any, depth int) (any, error) {
	switch v := value.(type) {
	case nil, bool:
		return value, nil
	case string:
		if len(v) == 10 {
			if _, err := time.Parse("2006-01-02", v); err == nil {
				return cbor.Tag{Number: 1004, Content: v}, nil
			}
		}
		if _, err := time.Parse(time.RFC3339Nano, v); err == nil {
			return cbor.Tag{Number: 0, Content: v}, nil
		}
		return v, nil
	case json.Number:
		if n, err := v.Int64(); err == nil {
			return n, nil
		}
		if !strings.ContainsAny(string(v), ".eE") {
			n, ok := new(big.Int).SetString(string(v), 10)
			if !ok {
				return nil, denied
			}
			if n.Sign() >= 0 && n.IsUint64() {
				return n.Uint64(), nil
			}
			// Negative CBOR major type 1 also covers -2^64.
			if n.Sign() < 0 && new(big.Int).Sub(new(big.Int).Neg(n), big.NewInt(1)).BitLen() <= 64 {
				return n, nil
			}
			return nil, denied
		}
		return v.Float64()
	case []any:
		if depth >= mdoc.MaxCBORNestedLevels-6 {
			return nil, denied
		}
		out := make([]any, len(v))
		for i, item := range v {
			var err error
			out[i], err = mdocValue(item, depth+1)
			if err != nil {
				return nil, err
			}
		}
		return out, nil
	case map[string]any:
		if depth >= mdoc.MaxCBORNestedLevels-6 {
			return nil, denied
		}
		out := make(map[string]any, len(v))
		for k, item := range v {
			var err error
			out[k], err = mdocValue(item, depth+1)
			if err != nil {
				return nil, err
			}
		}
		return out, nil
	default:
		return nil, denied
	}
}

func (op operation) issueMdoc(signer *messageSigner) (string, error) {
	if op.IssuerID == "" || op.VerificationMethodID == "" || op.CredentialID == "" ||
		op.VCT == "" || op.Namespace == "" || op.IssuedAt <= 0 || op.ExpiresAt <= op.IssuedAt ||
		len(op.Claims) == 0 || len(op.CertificateChain) == 0 {
		return "", denied
	}
	holder, err := publicOnly(op.HolderJWK)
	if err != nil {
		return "", denied
	}
	values := make(map[string]any, len(op.Claims))
	for name, value := range op.Claims {
		if name == "_mdoc_x5c" || name == "" {
			return "", denied
		}
		values[name], err = mdocValue(value, 0)
		if err != nil {
			return "", denied
		}
	}
	chain := make([][]byte, 0, len(op.CertificateChain))
	for _, item := range op.CertificateChain {
		der, err := base64.StdEncoding.Strict().DecodeString(item)
		if err != nil {
			der, err = base64.RawURLEncoding.Strict().DecodeString(item)
		}
		if err != nil {
			return "", denied
		}
		chain = append(chain, der)
	}
	now := time.Unix(op.IssuedAt, 0).UTC()
	alg := oid4vci.COSEES256
	issuer, ok := signer.key.(*ecdsa.PublicKey)
	if !ok {
		return "", denied
	}
	if issuer.Curve.Params().Name == "P-384" {
		alg = oid4vci.COSEES384
	}
	signed, err := mdoc.Issue(signer, alg, mdoc.Claims{
		DocType: op.VCT, NameSpaces: map[string]map[string]any{op.Namespace: values},
		DeviceKey: holder, Signed: now, ValidFrom: now, ValidUntil: time.Unix(op.ExpiresAt, 0).UTC(),
	}, mdoc.IssueOptions{X5Chain: chain, KeyID: []byte(op.VerificationMethodID)})
	if err != nil {
		return "", denied
	}
	raw, err := signed.Marshal()
	if err != nil {
		return "", denied
	}
	// Qualify the actual bytes handed back to Issuance, including the
	// salted element digests and issuer-auth signature.
	decoded, err := mdoc.UnmarshalIssuerSigned(raw)
	if err != nil {
		return "", denied
	}
	if _, err := mdoc.Verify(decoded, op.VCT, issuer, alg,
		mdoc.VerifyOptions{Now: func() time.Time { return now }}); err != nil {
		return "", denied
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func (op operation) issuerKey() (crypto.PublicKey, error) {
	if op.IssuerJWK["kty"] != "RSA" {
		return publicOnly(op.IssuerJWK)
	}
	return rsaIssuerPublicKey(op.IssuerJWK)
}

// Reuse the JOSE library's RSA JWK decoder for issuance and verification.
func rsaIssuerPublicKey(fields map[string]any) (crypto.PublicKey, error) {
	if len(fields) != 3 || fields["kty"] != "RSA" || fields["n"] == nil || fields["e"] == nil {
		return nil, denied
	}
	raw, err := json.Marshal(fields)
	var jwk jose.JSONWebKey
	if err != nil || json.Unmarshal(raw, &jwk) != nil || !jwk.IsPublic() || !jwk.Valid() {
		return nil, denied
	}
	return jwk.Key, nil
}

func run(in io.Reader, writer io.Writer) error {
	var op operation
	if readFrame(in, &op) != nil {
		return denied
	}
	key, err := op.issuerKey()
	if err != nil {
		return denied
	}
	var alg oid4vci.JOSEAlg
	switch pub := key.(type) {
	case *rsa.PublicKey:
		if op.Format != "dc+sd-jwt" && op.Format != "vc+sd-jwt" {
			return denied
		}
		alg = oid4vci.JOSEAlg(op.Algorithm)
	case *ecdsa.PublicKey:
		switch pub.Curve.Params().Name {
		case "P-256":
			alg = oid4vci.ES256
		case "P-384":
			alg = "ES384"
		default:
			return denied
		}
	case ed25519.PublicKey:
		if op.Format == "mso_mdoc" {
			return denied
		}
		alg = oid4vci.EdDSA
	default:
		return denied
	}
	if op.Algorithm != "" && string(alg) != op.Algorithm {
		return denied
	}
	out := bufio.NewWriter(writer)
	signer := &messageSigner{key: key, in: in, out: out}
	var credential string
	switch op.Format {
	case "", "dc+sd-jwt", "vc+sd-jwt":
		claims, opts, prepareErr := op.prepare()
		if prepareErr != nil {
			return denied
		}
		credential, _, err = sdjwtvc.Issue(signer, alg, claims, opts)
	case "mso_mdoc":
		credential, err = op.issueMdoc(signer)
	default:
		return denied
	}
	if err != nil || !signer.used {
		return denied
	}
	return writeFrame(out, exchange{Kind: "credential", Credential: credential})
}

// runHAIP has no key or network access. Only the caller may open the
// original envelope through the scoped Signing Keys service.
func runHAIP(in io.Reader, writer io.Writer) error {
	var op struct {
		Compact string `json:"compact"`
		KeyID   string `json:"key_id"`
	}
	if readFrame(in, &op) != nil {
		return denied
	}
	out := bufio.NewWriter(writer)
	plain, err := verifier.OpenHAIPResponseWith(context.Background(), op.Compact, op.KeyID,
		func(_ context.Context, message verifier.EncryptedResponse) ([]byte, error) {
			if message.Compact() != op.Compact || writeFrame(out, exchange{Kind: "open"}) != nil {
				return nil, denied
			}
			var reply exchange
			if readFrame(in, &reply) != nil || reply.Kind != "plaintext" || reply.Signature != "" || reply.Credential != "" {
				return nil, denied
			}
			return base64.RawURLEncoding.Strict().DecodeString(reply.Payload)
		})
	if err != nil {
		return denied
	}
	clear(plain)
	return writeFrame(out, exchange{Kind: "accepted"})
}

// The policy owner resolves the governed issuer key and selects the permitted
// algorithms. The worker cannot resolve a key, query, tenant or status source.
type sdJWTProofOperation struct {
	Token            string         `json:"token"`
	IssuerID         string         `json:"issuer_id"`
	IssuerJWK        map[string]any `json:"issuer_jwk"`
	IssuerAlgorithm  string         `json:"issuer_algorithm"`
	HolderAlgorithms []string       `json:"holder_algorithms"`
	Audience         string         `json:"audience"`
	Nonce            string         `json:"nonce"`
	FrozenHAIP       *frozenSDJWTProof `json:"frozen_haip,omitempty"`
}

func proofKeyAlgorithm(fields map[string]any) (crypto.PublicKey, oid4vci.JOSEAlg, error) {
	key, err := publicOnly(fields)
	if err != nil {
		return nil, "", denied
	}
	var alg oid4vci.JOSEAlg
	switch pub := key.(type) {
	case *ecdsa.PublicKey:
		if pub.Curve.Params().Name != "P-256" {
			return nil, "", denied
		}
		alg = oid4vci.ES256
	case ed25519.PublicKey:
		alg = oid4vci.EdDSA
	default:
		return nil, "", denied
	}
	if declared, present := fields["alg"]; present && declared != string(alg) {
		return nil, "", denied
	}
	return key, alg, nil
}

// RSA is admitted only as an issuer key for the governed RS256 profile.
// Holder key selection stays in proofKeyAlgorithm, which never accepts RSA.
func proofIssuerKey(fields map[string]any) (crypto.PublicKey, oid4vci.JOSEAlg, error) {
	if fields["kty"] != "RSA" {
		return proofKeyAlgorithm(fields)
	}
	if declared, present := fields["alg"]; present && declared != "RS256" {
		return nil, "", denied
	}
	for _, member := range []string{"d", "rsa_d", "p", "q", "dp", "dq", "qi", "oth", "k", "crv"} {
		if _, present := fields[member]; present {
			return nil, "", denied
		}
	}
	if use, present := fields["use"]; present && use != "sig" {
		return nil, "", denied
	}
	if operations, present := fields["key_ops"]; present {
		ops, ok := operations.([]any)
		if _, use := fields["use"]; use || !ok || len(ops) != 1 || ops[0] != "verify" {
			return nil, "", denied
		}
	}
	for _, member := range []string{"n", "e"} {
		encoded, ok := fields[member].(string)
		if !ok || len(encoded) == 0 || len(encoded) > 1400 {
			return nil, "", denied
		}
		raw, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
		if err != nil || len(raw) == 0 || raw[0] == 0 || base64.RawURLEncoding.EncodeToString(raw) != encoded ||
			(member == "n" && (len(raw) < 256 || len(raw) > 1024)) ||
			(member == "e" && len(raw) > 4) {
			return nil, "", denied
		}
	}
	// The general OID4VC possession-key decoder accepts EC/OKP only.
	// Strip permitted metadata after rejecting secret and conflicting roles.
	key, err := rsaIssuerPublicKey(map[string]any{"kty": "RSA", "n": fields["n"], "e": fields["e"]})
	pub, ok := key.(*rsa.PublicKey)
	if err != nil || !ok || pub == nil || pub.N == nil || pub.N.BitLen() < 2048 || pub.N.BitLen() > 8192 ||
		pub.N.Bit(0) == 0 || pub.E < 3 || pub.E%2 == 0 || pub.E > 2147483647 {
		return nil, "", denied
	}
	return pub, oid4vci.JOSEAlg("RS256"), nil
}

func (op sdJWTProofOperation) verify() (map[string]any, error) {
	if op.IssuerID == "" || op.Audience == "" || op.Nonce == "" || len(op.Token) > sdjwtvc.MaxBytes {
		return nil, denied
	}
	issuer, issuerAlg, err := proofIssuerKey(op.IssuerJWK)
	if err != nil || string(issuerAlg) != op.IssuerAlgorithm {
		return nil, denied
	}
	holder, holderAlg, err := proofHolderKey(op.Token, op.HolderAlgorithms)
	if err != nil {
		return nil, denied
	}
	if op.FrozenHAIP != nil {
		return op.verifyFrozenHAIP(issuer, issuerAlg)
	}
	verified, err := sdjwtvc.VerifyPresentation(op.Token, issuer, issuerAlg, sdjwtvc.VerifyOptions{
		RequireKeyBinding: sdjwtvc.KeyBindingRequired,
		HolderPublicKey:   holder,
		KeyBindingAlg:     holderAlg,
		ExpectedAudience:  op.Audience,
		ExpectedNonce:     op.Nonce,
		MaxKeyBindingAge:  300 * time.Second,
		MaxClockSkew:      60 * time.Second,
	})
	if err != nil || verified.Payload["iss"] != op.IssuerID || verified.Header["typ"] != "dc+sd-jwt" {
		return nil, denied
	}
	return verified.Payload, nil
}

func proofHolderKey(token string, allowed []string) (crypto.PublicKey, oid4vci.JOSEAlg, error) {
	// As in OID4VCgo's verifier, the holder key is selected from the
	// unverified issuer JWT only as an input to proof verification. No
	// claim or authority leaves the worker until both signatures, all
	// disclosures, and the exact audience and nonce have been verified.
	issuerJWT, _, ok := strings.Cut(token, "~")
	parts := strings.Split(issuerJWT, ".")
	if !ok || len(parts) != 3 || len(issuerJWT) > 64*1024 {
		return nil, "", denied
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	var signed map[string]any
	if err != nil || json.Unmarshal(raw, &signed) != nil {
		return nil, "", denied
	}
	cnf, ok := signed["cnf"].(map[string]any)
	if !ok || len(cnf) != 1 {
		return nil, "", denied
	}
	holderJWK, ok := cnf["jwk"].(map[string]any)
	if !ok {
		return nil, "", denied
	}
	holder, holderAlg, err := proofKeyAlgorithm(holderJWK)
	if err != nil || !slices.Contains(allowed, string(holderAlg)) {
		return nil, "", denied
	}
	return holder, holderAlg, nil
}

// All of these fields come from the workload-authenticated frozen Flow
// context and exact DCQL query. The operation still returns proof evidence,
// never an authorization or credential status decision.
type frozenSDJWTProof struct {
	Binding frozenHAIPBinding `json:"binding"`
	Query   dcql.Query        `json:"query"`
	QueryID string            `json:"query_id"`
	VCT     string            `json:"vct"`
}

type frozenHAIPBinding struct {
	ClientCertificate string         `json:"client_certificate_b64"`
	ClientID          string         `json:"client_id"`
	ResponseMode      string         `json:"response_mode"`
	ResponseURI       string         `json:"response_uri"`
	State             string         `json:"state"`
	ResponseState     string         `json:"response_state"`
	ResponsePublicJWK map[string]any `json:"response_encryption_public_jwk"`
	Origin            string         `json:"origin,omitempty"`
	ExpectedOrigins   []string       `json:"expected_origins,omitempty"`
}

// A single already-resolved public key, not a network resolver. The Rust
// owner resolves this issuer under the selected TrustProfile; the resolver
// binds that exact key to the signed issuer name. It never confers trust on
// a certificate or key supplied by the wallet.
type governedSDJWTIssuer struct {
	id  string
	key crypto.PublicKey
	alg oid4vci.JOSEAlg
}

func (g governedSDJWTIssuer) ResolveIssuerKey(_ context.Context, header, payload map[string]any) (crypto.PublicKey, oid4vci.JOSEAlg, error) {
	if payload["iss"] != g.id || header["alg"] != string(g.alg) || header["typ"] != "dc+sd-jwt" {
		return nil, "", denied
	}
	return g.key, g.alg, nil
}

func (g governedSDJWTIssuer) BindsIssuerName() bool { return true }
func (g governedSDJWTIssuer) Capabilities() verifier.KeySourceCapabilities {
	return verifier.KeySourceCapabilities{LiveFetchHardened: true}
}

// One already-governed key per signed issuer name in an aggregate. If the
// same issuer has incompatible approved keys, the operation fails closed.
type governedSDJWTIssuers map[string]governedSDJWTIssuer

func (g governedSDJWTIssuers) ResolveIssuerKey(ctx context.Context, header, payload map[string]any) (crypto.PublicKey, oid4vci.JOSEAlg, error) {
	id, ok := payload["iss"].(string)
	issuer, found := g[id]
	if !ok || !found {
		return nil, "", denied
	}
	return issuer.ResolveIssuerKey(ctx, header, payload)
}

func (g governedSDJWTIssuers) BindsIssuerName() bool { return true }
func (g governedSDJWTIssuers) Capabilities() verifier.KeySourceCapabilities {
	return verifier.KeySourceCapabilities{LiveFetchHardened: true}
}

// Parse the strictly public HAIP response key shared by both proof formats.
func (b frozenHAIPBinding) publicResponseKey() (*ecdh.PublicKey, error) {
	// The response key is strictly public and has the admitted HAIP key
	// metadata. Pass only the public point to the library.
	jwk := b.ResponsePublicJWK
	if len(jwk) != 7 || jwk["kty"] != "EC" || jwk["crv"] != "P-256" ||
		jwk["alg"] != "ECDH-ES" || jwk["use"] != "enc" {
		return nil, denied
	}
	if kid, ok := jwk["kid"].(string); !ok || kid == "" {
		return nil, denied
	}
	key, err := publicOnly(map[string]any{"kty": jwk["kty"], "crv": jwk["crv"], "x": jwk["x"], "y": jwk["y"]})
	if err != nil {
		return nil, denied
	}
	ec, ok := key.(*ecdsa.PublicKey)
	if !ok {
		return nil, denied
	}
	public, err := ec.ECDH()
	if err != nil {
		return nil, denied
	}
	return public, nil
}

// The two credential formats consume exactly the same frozen public request
// inputs. DC API has no redirect state or URI, and uses an observed origin.
func (b frozenHAIPBinding) productionInputs() (verifier.FrozenHAIPRequest, *ecdh.PublicKey, error) {
	var binding verifier.FrozenHAIPRequest
	der, err := base64.StdEncoding.Strict().DecodeString(b.ClientCertificate)
	if err != nil || len(der) == 0 || len(der) > 64*1024 ||
		base64.StdEncoding.EncodeToString(der) != b.ClientCertificate {
		return binding, nil, denied
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		return binding, nil, denied
	}
	public, err := b.publicResponseKey()
	if err != nil {
		return binding, nil, denied
	}
	binding = verifier.FrozenHAIPRequest{ClientCertificate: certificate, ClientID: b.ClientID, State: b.State}
	switch b.ResponseMode {
	case "direct_post.jwt":
		if b.Origin != "" || len(b.ExpectedOrigins) != 0 {
			return binding, nil, denied
		}
		uri, err := fapi.ParseEndpointURL(b.ResponseURI)
		if err != nil || uri.String() != b.ResponseURI {
			return binding, nil, denied
		}
		binding.ResponseURI = uri
	case "dc_api.jwt":
		if b.Origin == "" || len(b.ExpectedOrigins) == 0 || b.ResponseURI != "" ||
			b.State != "" || b.ResponseState != "" {
			return binding, nil, denied
		}
	default:
		return binding, nil, denied
	}
	return binding, public, nil
}

func (op sdJWTProofOperation) verifyFrozenHAIP(issuer crypto.PublicKey, alg oid4vci.JOSEAlg) (map[string]any, error) {
	frozen := op.FrozenHAIP
	b := frozen.Binding
	if frozen.QueryID == "" || frozen.VCT == "" ||
		len(frozen.Query.Credentials) != 1 || frozen.Query.Credentials[0].ID != frozen.QueryID {
		return nil, denied
	}
	binding, public, err := b.productionInputs()
	if err != nil {
		return nil, denied
	}
	expectedAudience := b.ClientID
	if b.ResponseMode == "dc_api.jwt" {
		expectedAudience = "origin:" + b.Origin
	}
	if op.Audience != expectedAudience {
		return nil, denied
	}
	result, err := verifier.VerifyFrozenHAIPResponse(context.Background(), binding, verifier.VerifyResponseRequest{
		Query: frozen.Query,
		Response: verifier.ParsedResponse{State: b.ResponseState, VPToken: map[string][]string{frozen.QueryID: {op.Token}}},
		ExpectedNonce: op.Nonce,
		Origin: b.Origin, ExpectedOrigins: b.ExpectedOrigins,
		IssuerKeys: governedSDJWTIssuer{id: op.IssuerID, key: issuer, alg: alg},
		// The trust owner resolves DID/pinned keys, not wallet x5c chains.
		AllowUnanchoredSDJWTVCIssuers: true,
		IssuerAuthorized: func(_ context.Context, a verifier.IssuerAuthorization) error {
			// Evidence of the exact authenticated issuer and required type
			// only. Policy subsequently makes the live authorization decision.
			if a.Issuer != op.IssuerID || a.Format != "dc+sd-jwt" || a.Type != frozen.VCT ||
				a.CredentialQueryID != frozen.QueryID || !slices.Equal(a.MatchedTypes, []string{frozen.VCT}) {
				return denied
			}
			return nil
		},
		MaxKeyBindingAge: 300 * time.Second, MaxClockSkew: 60 * time.Second,
		ResponseEncryptionPublicKey: public,
		// Network/status authority stays in Marty Policy. This operation
		// returns authenticated proof claims, not a verification decision.
		// The calling kernel MUST resolve and revalidate the existing native
		// status and owner evidence before the final policy decision.
		NoStatusCheck: true,
	})
	if err != nil || len(result.Credentials) != 1 || len(result.Discarded) != 0 {
		return nil, denied
	}
	credential := result.Credentials[0]
	if credential.CredentialQueryID != frozen.QueryID || credential.Format != "dc+sd-jwt" ||
		credential.Claims["iss"] != op.IssuerID || credential.Claims["vct"] != frozen.VCT {
		return nil, denied
	}
	return credential.Claims, nil
}

func runSDJWTProof(in io.Reader, writer io.Writer) error {
	var op sdJWTProofOperation
	if readFrame(in, &op) != nil {
		return denied
	}
	claims, err := op.verify()
	out := bufio.NewWriter(writer)
	if err != nil {
		// Invalid proofs are an ordinary policy denial, not a worker crash.
		return writeFrame(out, map[string]string{"kind": "rejected"})
	}
	kind := "verified"
	if op.FrozenHAIP != nil {
		kind = "frozen_verified"
	}
	return writeFrame(out, map[string]any{"kind": kind, "claims": claims})
}

// Only cryptographic proof verification happens here. The caller has to
// establish certificate trust and status independently, and supplies the exact
// issuer leaf and session transcript from its governed verification context.
type mdocProofOperation struct {
	DeviceResponse      string `json:"device_response"`
	SessionTranscript   string `json:"session_transcript"`
	IssuerCertificate   string `json:"issuer_certificate"`
	VerificationSeconds int64  `json:"verification_seconds"`
	VerificationNanos   uint32 `json:"verification_nanos"`
	MaxClockSkewSeconds uint32 `json:"max_clock_skew_seconds"`
}

func (op mdocProofOperation) verify() error {
	if op.VerificationNanos >= 1_000_000_000 {
		return denied
	}
	decode := base64.RawURLEncoding.Strict().DecodeString
	response, err := decode(op.DeviceResponse)
	if err != nil || len(response) == 0 || len(response) > 2*1024*1024 {
		return denied
	}
	transcript, err := decode(op.SessionTranscript)
	if err != nil || len(transcript) == 0 || len(transcript) > 64*1024 {
		return denied
	}
	leaf, err := decode(op.IssuerCertificate)
	if err != nil || len(leaf) == 0 || len(leaf) > 64*1024 {
		return denied
	}
	cert, err := x509.ParseCertificate(leaf)
	if err != nil {
		return denied
	}
	// Preserve the currently admitted issuer and device algorithm profile.
	issuer, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || issuer.Curve.Params().Name != "P-256" {
		return denied
	}
	doc, err := oid4vpmdoc.UnmarshalDeviceResponseMax(response, 2*1024*1024)
	if err != nil {
		return denied
	}
	now := time.Unix(op.VerificationSeconds, int64(op.VerificationNanos)).UTC()
	verified, err := mdoc.Verify(doc.IssuerSigned, doc.DocType, issuer, oid4vci.COSEES256,
		mdoc.VerifyOptions{
			Now:          func() time.Time { return now },
			MaxClockSkew: time.Duration(op.MaxClockSkewSeconds) * time.Second,
		})
	if err != nil || len(verified.X5Chain) == 0 || !bytes.Equal(verified.X5Chain[0], leaf) {
		return denied
	}
	device, ok := verified.DeviceKey.(*ecdsa.PublicKey)
	if !ok || device.Curve.Params().Name != "P-256" || doc.DeviceSigned.AuthType != mdoc.DeviceAuthSignature {
		return denied
	}
	// Flow persists the raw SessionTranscript CBOR array. The library's
	// API expects SessionTranscriptBytes (tag 24 containing those exact
	// bytes); wrap without decoding, rebuilding or changing the handover.
	sessionBytes, err := cbor.Marshal(cbor.Tag{Number: 24, Content: transcript})
	if err != nil {
		return denied
	}
	if err := mdoc.VerifyDeviceSignature(doc.DeviceSigned, device, oid4vci.COSEES256, sessionBytes, doc.DocType); err != nil {
		return denied
	}
	if err := mdoc.CheckKeyAuthorizations(doc.DeviceSigned.NameSpaces, verified.KeyAuthorizations); err != nil {
		return denied
	}
	return nil
}

func runMdocProof(in io.Reader, writer io.Writer) error {
	var op mdocProofOperation
	if readFrame(in, &op) != nil {
		return denied
	}
	out := bufio.NewWriter(writer)
	if err := op.verify(); err != nil {
		return writeFrame(out, map[string]string{"kind": "rejected"})
	}
	// No claims, keys, status verdicts or certificate authority are returned:
	// this only admits the exact issuer/device proof supplied by Policy.
	return writeFrame(out, map[string]string{"kind": "accepted"})
}

// Only the CA-root-only singleton profile is admitted here. Policy already
// verified issuer/device proof and resolved the exact governed TrustProfile.
// The full verifier independently reconstructs the handover and verifies the
// original query, certificate binding and issuer path. No authorization or
// revocation verdict is returned from this credential-free operation.
type frozenMdocOperation struct {
	Binding      frozenHAIPBinding `json:"binding"`
	Query        dcql.Query        `json:"query"`
	QueryID      string            `json:"query_id"`
	Token        string            `json:"token"`
	Nonce        string            `json:"nonce"`
	IssuerID     string            `json:"issuer_id"`
	DocType      string            `json:"doctype"`
	RootsPEM     []string          `json:"roots_pem"`
	PinsPEM      []string          `json:"pins_pem"`
	MaxClockSkew uint32            `json:"max_clock_skew_seconds"`
}

func (op frozenMdocOperation) verify() error {
	b := op.Binding
	if op.QueryID == "" || op.DocType == "" || op.Nonce == "" ||
		len(op.Token) > 3*1024*1024 || len(op.Query.Credentials) != 1 ||
		op.Query.Credentials[0].ID != op.QueryID || op.Query.Credentials[0].Format != "mso_mdoc" ||
		(len(op.RootsPEM) == 0) == (len(op.PinsPEM) == 0) || len(op.RootsPEM) > 64 || len(op.PinsPEM) > 64 {
		return denied
	}
	binding, public, err := b.productionInputs()
	if err != nil {
		return denied
	}
	// Trust material comes only from the governed Core policy. A CA root
	// and an exact signer pin are separate modes and never interchangeable.
	var resolver verifier.MdocIssuerKeyResolver
	var pin []byte
	if len(op.RootsPEM) != 0 {
		roots, err := frozenMdocRoots(op.RootsPEM)
		if err != nil {
			return denied
		}
		resolver = verifier.X5ChainIssuerKeyResolver{
			Roots: roots,
			// Core's governed certificate revocation and owner status
			// checks cannot be replaced by worker-local network calls.
			Revocation: certrevocation.NoCheck{},
		}
	} else {
		certs, err := frozenMdocCertificates(op.PinsPEM)
		if err != nil {
			return denied
		}
		for _, leaf := range certs {
			if leaf.IsCA {
				return denied
			}
			fingerprint := sha256.Sum256(leaf.Raw)
			if "x509-sha256:"+hex.EncodeToString(fingerprint[:]) == op.IssuerID {
				if pin != nil && !bytes.Equal(pin, leaf.Raw) {
					return denied
				}
				pin = leaf.Raw
			}
		}
		if pin == nil {
			return denied
		}
		binding.MdocIssuerPinDER = pin
	}
	result, err := verifier.VerifyFrozenHAIPResponse(context.Background(), binding, verifier.VerifyResponseRequest{
		Query: op.Query,
		Response: verifier.ParsedResponse{State: b.ResponseState, VPToken: map[string][]string{op.QueryID: {op.Token}}},
		ExpectedNonce: op.Nonce,
		Origin: b.Origin, ExpectedOrigins: b.ExpectedOrigins,
		ResponseEncryptionPublicKey: public,
		MdocIssuerKeys:              resolver,
		IssuerAuthorized: func(_ context.Context, a verifier.IssuerAuthorization) error {
			if a.Format != "mso_mdoc" || a.Type != op.DocType || a.CredentialQueryID != op.QueryID ||
				!slices.Equal(a.MatchedTypes, []string{op.DocType}) {
				return denied
			}
			if pin != nil {
				if !bytes.Equal(a.IssuerPin, pin) || len(a.IssuerChain) != 0 || len(a.IssuerAnchor) != 0 {
					return denied
				}
				return nil
			}
			if len(a.IssuerPin) != 0 || len(a.IssuerChain) == 0 ||
				len(a.IssuerAnchor) == 0 || bytes.Equal(a.IssuerChain[0], a.IssuerAnchor) {
				return denied
			}
			fingerprint := sha256.Sum256(a.IssuerChain[0])
			if "x509-sha256:"+hex.EncodeToString(fingerprint[:]) != op.IssuerID {
				return denied
			}
			return nil
		},
		MaxClockSkew: time.Duration(op.MaxClockSkew) * time.Second,
		NoStatusCheck: true,
	})
	if err != nil || len(result.Credentials) != 1 || len(result.Discarded) != 0 ||
		result.Credentials[0].CredentialQueryID != op.QueryID || result.Credentials[0].Format != "mso_mdoc" {
		return denied
	}
	credential := result.Credentials[0]
	if pin != nil && (!bytes.Equal(credential.IssuerPin, pin) || len(credential.IssuerChain) != 0 || len(credential.IssuerAnchor) != 0) {
		return denied
	}
	return nil
}

func frozenMdocRoots(bundles []string) (*x509.CertPool, error) {
	if len(bundles) == 0 || len(bundles) > 64 {
		return nil, denied
	}
	certs, err := frozenMdocCertificates(bundles)
	if err != nil {
		return nil, denied
	}
	roots := x509.NewCertPool()
	for _, root := range certs {
		if !root.BasicConstraintsValid || !root.IsCA ||
			(root.KeyUsage != 0 && root.KeyUsage&x509.KeyUsageCertSign == 0) {
			return nil, denied
		}
		roots.AddCert(root)
	}
	return roots, nil
}

func frozenMdocCertificates(bundles []string) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	for _, bundle := range bundles {
		if len(bundle) == 0 || len(bundle) > 64*1024 {
			return nil, denied
		}
		rest := bytes.TrimSpace([]byte(bundle))
		if len(rest) == 0 {
			return nil, denied
		}
		for len(rest) > 0 {
			if !bytes.HasPrefix(rest, []byte("-----BEGIN CERTIFICATE-----")) {
				return nil, denied
			}
			block, remaining := pem.Decode(rest)
			if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
				return nil, denied
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, denied
			}
			certs = append(certs, cert)
			rest = bytes.TrimSpace(remaining)
		}
	}
	if len(certs) == 0 {
		return nil, denied
	}
	return certs, nil
}

func runFrozenMdocProof(in io.Reader, writer io.Writer) error {
	var op frozenMdocOperation
	if readFrame(in, &op) != nil {
		return denied
	}
	out := bufio.NewWriter(writer)
	if op.verify() != nil {
		return writeFrame(out, map[string]string{"kind": "rejected"})
	}
	return writeFrame(out, map[string]string{"kind": "frozen_mdoc_accepted"})
}

// Authenticate the complete original DCQL response against the per-item
// trust sources frozen by Core after its native owner and status checks.
type frozenCredentialSetItem struct {
	QueryID          string         `json:"query_id"`
	Token            string         `json:"token"`
	IssuerID         string         `json:"issuer_id"`
	DocType          string         `json:"doctype,omitempty"`
	RootsPEM         []string       `json:"roots_pem,omitempty"`
	PinsPEM          []string       `json:"pins_pem,omitempty"`
	VCT              string         `json:"vct,omitempty"`
	IssuerJWK        map[string]any `json:"issuer_jwk,omitempty"`
	IssuerAlgorithm  string         `json:"issuer_algorithm,omitempty"`
	HolderAlgorithms []string       `json:"holder_algorithms,omitempty"`
}

type frozenCredentialSetOperation struct {
	Binding      frozenHAIPBinding   `json:"binding"`
	Query        dcql.Query          `json:"query"`
	Items        []frozenCredentialSetItem `json:"items"`
	Nonce        string              `json:"nonce"`
	MaxClockSkew uint32              `json:"max_clock_skew_seconds"`
}

type frozenCredentialSetAuthority struct {
	item  frozenCredentialSetItem
	roots map[string]bool
	pin   []byte
}

func frozenMdocIssuerID(der []byte) string {
	fingerprint := sha256.Sum256(der)
	return "x509-sha256:" + hex.EncodeToString(fingerprint[:])
}

func (op frozenCredentialSetOperation) verify() error {
	const maxCredentials = 64
	// A credential-set query may select only one presentation. Preserve the
	// aggregate-only operation for queries without credential sets.
	minItems := 2
	if len(op.Query.CredentialSets) != 0 {
		minItems = 1
	}
	if op.Nonce == "" || len(op.Items) < minItems || len(op.Items) > maxCredentials ||
		len(op.Query.Credentials) == 0 || len(op.Query.Credentials) > maxCredentials ||
		op.Query.Validate() != nil {
		return denied
	}
	queries := make(map[string]dcql.CredentialQuery)
	for _, query := range op.Query.Credentials {
		if _, exists := queries[query.ID]; query.ID == "" || (query.Format != "mso_mdoc" && query.Format != "dc+sd-jwt") || exists {
			return denied
		}
		queries[query.ID] = query
	}
	tokens := make(map[string][]string)
	expected := make(map[string][]frozenCredentialSetAuthority)
	roots := x509.NewCertPool()
	allRoots := make(map[string]bool)
	pins := make(map[string][][]byte)
	issuers := make(governedSDJWTIssuers)
	issuerDER := make(map[string][]byte)
	for _, item := range op.Items {
		query, exists := queries[item.QueryID]
		if !exists || item.IssuerID == "" ||
			item.Token == "" || len(item.Token) > 262144 ||
			len(item.RootsPEM) > 64 || len(item.PinsPEM) > 64 {
			return denied
		}
		authority := frozenCredentialSetAuthority{item: item, roots: make(map[string]bool)}
		if query.Format == "dc+sd-jwt" {
			if item.VCT == "" || len(item.Token) > sdjwtvc.MaxBytes || item.DocType != "" || len(item.RootsPEM) != 0 || len(item.PinsPEM) != 0 ||
				len(tokens[item.QueryID]) != 0 || query.Multiple {
				return denied
			}
			key, alg, err := proofIssuerKey(item.IssuerJWK)
			if err != nil || string(alg) != item.IssuerAlgorithm {
				return denied
			}
			if _, _, err := proofHolderKey(item.Token, item.HolderAlgorithms); err != nil {
				return denied
			}
			der, err := x509.MarshalPKIXPublicKey(key)
			if err != nil {
				return denied
			}
			if old, exists := issuers[item.IssuerID]; exists && (old.alg != alg || !bytes.Equal(issuerDER[item.IssuerID], der)) {
				return denied
			}
			issuers[item.IssuerID] = governedSDJWTIssuer{id: item.IssuerID, key: key, alg: alg}
			issuerDER[item.IssuerID] = der
			tokens[item.QueryID] = append(tokens[item.QueryID], item.Token)
			expected[item.QueryID] = append(expected[item.QueryID], authority)
			continue
		}
		if item.DocType == "" || item.VCT != "" || len(item.IssuerJWK) != 0 ||
			item.IssuerAlgorithm != "" || len(item.HolderAlgorithms) != 0 {
			return denied
		}
		if len(item.RootsPEM) != 0 {
			certs, err := frozenMdocCertificates(item.RootsPEM)
			if err != nil {
				return denied
			}
			for _, root := range certs {
				if !root.BasicConstraintsValid || !root.IsCA ||
					(root.KeyUsage != 0 && root.KeyUsage&x509.KeyUsageCertSign == 0) {
					return denied
				}
				key := string(root.Raw)
				authority.roots[key] = true
				if !allRoots[key] {
					allRoots[key] = true
					roots.AddCert(root)
					if len(allRoots) > 64 {
						return denied
					}
				}
			}
		}
		if len(item.PinsPEM) != 0 {
			certs, err := frozenMdocCertificates(item.PinsPEM)
			if err != nil {
				return denied
			}
			for _, leaf := range certs {
				if leaf.IsCA {
					return denied
				}
				if len(query.TrustedAuthorities) == 0 && frozenMdocIssuerID(leaf.Raw) == item.IssuerID {
					if authority.pin != nil && !bytes.Equal(authority.pin, leaf.Raw) {
						return denied
					}
					authority.pin = leaf.Raw
				}
			}
		}
		if authority.pin != nil {
			if !slices.ContainsFunc(pins[item.QueryID], func(pin []byte) bool { return bytes.Equal(pin, authority.pin) }) {
				pins[item.QueryID] = append(pins[item.QueryID], authority.pin)
			}
		} else if len(authority.roots) == 0 {
			return denied
		}
		tokens[item.QueryID] = append(tokens[item.QueryID], item.Token)
		expected[item.QueryID] = append(expected[item.QueryID], authority)
	}
	// VerifyFrozenHAIPResponse checks exact DCQL coverage (including
	// required and optional sets) using the original query, not a narrowed
	// copy of the answered option. The all-items check below additionally
	// forbids recovery by discarding a presented but invalid credential.
	var resolver verifier.MdocIssuerKeyResolver
	if len(allRoots) != 0 {
		resolver = verifier.X5ChainIssuerKeyResolver{Roots: roots, Revocation: certrevocation.NoCheck{}}
	}
	b := op.Binding
	binding, public, err := b.productionInputs()
	if err != nil {
		return denied
	}
	binding.MdocIssuerPinsByQuery = pins
	// SD-JWT holder proofs use the same maximum age and at most the same
	// clock tolerance as the existing singleton production proof.
	maxClockSkew := op.MaxClockSkew
	if len(issuers) != 0 && maxClockSkew > 60 {
		maxClockSkew = 60
	}
	var issuerResolver verifier.SDJWTVCIssuerKeyResolver
	if len(issuers) != 0 {
		issuerResolver = issuers
	}
	next := make(map[string]int)
	result, err := verifier.VerifyFrozenHAIPResponse(context.Background(), binding, verifier.VerifyResponseRequest{
		Query:                       op.Query,
		Response:                    verifier.ParsedResponse{State: b.ResponseState, VPToken: tokens},
		ExpectedNonce:               op.Nonce,
		Origin:                      b.Origin,
		ExpectedOrigins:             b.ExpectedOrigins,
		ResponseEncryptionPublicKey: public,
		MdocIssuerKeys:              resolver,
		IssuerKeys:                  issuerResolver,
		AllowUnanchoredSDJWTVCIssuers: len(issuers) != 0,
		IssuerAuthorized: func(_ context.Context, a verifier.IssuerAuthorization) error {
			// The pinned verifier calls authorization in presentation order
			// within each query. No discarded or missing item can be accepted.
			i := next[a.CredentialQueryID]
			items := expected[a.CredentialQueryID]
			if i >= len(items) || !slices.Equal(a.MatchedTypes, []string{a.Type}) {
				return denied
			}
			authority := items[i]
			if authority.item.VCT != "" {
				if a.Format != "dc+sd-jwt" || a.Issuer != authority.item.IssuerID ||
					a.Type != authority.item.VCT || len(a.IssuerPin) != 0 || len(a.IssuerChain) != 0 || len(a.IssuerAnchor) != 0 {
					return denied
				}
				next[a.CredentialQueryID]++
				return nil
			}
			if a.Format != "mso_mdoc" || a.Type != authority.item.DocType {
				return denied
			}
			switch {
			case len(a.IssuerPin) != 0:
				if !bytes.Equal(a.IssuerPin, authority.pin) || len(a.IssuerChain) != 0 || len(a.IssuerAnchor) != 0 {
					return denied
				}
			default:
				// The pool is shared for cryptographic path construction only.
				// An anchor from another item never confers issuer authority.
				if len(a.IssuerChain) == 0 || !authority.roots[string(a.IssuerAnchor)] ||
					bytes.Equal(a.IssuerChain[0], a.IssuerAnchor) ||
					frozenMdocIssuerID(a.IssuerChain[0]) != authority.item.IssuerID {
					return denied
				}
			}
			next[a.CredentialQueryID]++
			return nil
		},
		MaxKeyBindingAge: 300 * time.Second,
		MaxClockSkew: time.Duration(maxClockSkew) * time.Second,
		// Core revalidates every retained owner and status observation
		// at the final common clock; the worker only authenticates proofs.
		NoStatusCheck: true,
	})
	if err != nil || len(result.Discarded) != 0 || len(result.Credentials) != len(op.Items) {
		return denied
	}
	for id, items := range expected {
		if next[id] != len(items) {
			return denied
		}
	}
	return nil
}

func runFrozenCredentialSetProof(in io.Reader, writer io.Writer) error {
	var op frozenCredentialSetOperation
	if readFrame(in, &op) != nil {
		return denied
	}
	out := bufio.NewWriter(writer)
	if op.verify() != nil {
		return writeFrame(out, map[string]string{"kind": "rejected"})
	}
	return writeFrame(out, map[string]string{"kind": "frozen_credential_set_accepted"})
}

func main() {
	var err error
	switch {
	case len(os.Args) == 1:
		err = run(os.Stdin, os.Stdout)
	case len(os.Args) == 2 && os.Args[1] == "--open-haip-response":
		err = runHAIP(os.Stdin, os.Stdout)
	case len(os.Args) == 2 && os.Args[1] == "--verify-sd-jwt-dcql":
		err = runSDJWTProof(os.Stdin, os.Stdout)
	case len(os.Args) == 2 && os.Args[1] == "--verify-frozen-mdoc":
		err = runFrozenMdocProof(os.Stdin, os.Stdout)
	case len(os.Args) == 2 && os.Args[1] == "--verify-frozen-credential-set":
		err = runFrozenCredentialSetProof(os.Stdin, os.Stdout)
	case len(os.Args) == 2 && os.Args[1] == "--verify-mdoc-proof":
		err = runMdocProof(os.Stdin, os.Stdout)
	default:
		err = denied
	}
	if err != nil {
		os.Exit(1)
	}
}
