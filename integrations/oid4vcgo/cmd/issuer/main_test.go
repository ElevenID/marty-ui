package main

import (
	"bufio"
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	jose "github.com/go-jose/go-jose/v4"
	oid4vci "github.com/idfoundry/oid4vcgo"
	"github.com/idfoundry/oid4vcgo/credential/mdoc"
	"github.com/idfoundry/oid4vcgo/credential/sdjwtvc"
	"github.com/idfoundry/oid4vcgo/dcql"
	"github.com/idfoundry/oid4vcgo/verifier"
	"github.com/idfoundry/oid4vcgo/oid4vpmdoc"
)

func publicJWK(key *ecdsa.PublicKey) map[string]any {
	return map[string]any{
		"kty": "EC", "crv": key.Curve.Params().Name,
		"x": base64.RawURLEncoding.EncodeToString(key.X.FillBytes(make([]byte, key.Curve.Params().BitSize/8))),
		"y": base64.RawURLEncoding.EncodeToString(key.Y.FillBytes(make([]byte, key.Curve.Params().BitSize/8))),
	}
}

// Exercise the worker protocol rather than another independent issuer.
// It observes exactly one message and returns the credential built with
// the authorized signature; an incorrect signature never releases one.
func TestWorkerBoundSignature(t *testing.T) {
	for _, curve := range []elliptic.Curve{elliptic.P256(), elliptic.P384()} {
		t.Run(curve.Params().Name, func(t *testing.T) { checkWorker(t, curve) })
	}
}

func checkWorker(t *testing.T, curve elliptic.Curve) {
	t.Helper()
	issuer, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	holder, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &issuer.PublicKey, issuer)
	if err != nil {
		t.Fatal(err)
	}
	edPublic, edPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, profile := range []struct {
		format string
		holder string
		ed     bool
	}{
		{"dc+sd-jwt", "jwk", false},
		{"vc+sd-jwt", "jwk", false},
		{"dc+sd-jwt", "kid", false},
		{"vc+sd-jwt", "kid", false},
		{"dc+sd-jwt", "none", false},
		{"vc+sd-jwt", "none", false},
		{"dc+sd-jwt", "jwk", true},
		{"vc+sd-jwt", "kid", true},
		{"mso_mdoc", "jwk", false},
	} {
		format := profile.format
		alg := oid4vci.COSEES256
		if curve == elliptic.P384() {
			if profile.ed {
				continue
			}
			alg = oid4vci.COSEES384
		}
		for _, wrong := range []bool{false, true} {
			in, clientIn := io.Pipe()
			clientOut, out := io.Pipe()
			done := make(chan error, 1)
			go func() {
				done <- run(in, out)
				out.Close()
				in.Close()
			}()
			w := bufio.NewWriter(clientIn)
			subject := "did:example:holder"
			issuedAt := now.Unix()
			op := operation{
				IssuerID: "did:example:issuer", VerificationMethodID: "did:example:issuer#key",
				CredentialID: "urn:uuid:3a04ff88-e209-4d16-b13f-c15725f2669d", VCT: "urn:example:employee",
				Format: format, Subject: &subject, IssuerJWK: publicJWK(&issuer.PublicKey), HolderJWK: publicJWK(&holder.PublicKey),
				Claims:              map[string]any{"family_name": "Synthetic", "active": true},
				SelectiveDisclosure: []string{"family_name"}, IssuedAt: issuedAt, ExpiresAt: issuedAt + 600,
			}
			var public crypto.PublicKey = &issuer.PublicKey
			joseAlg := oid4vci.JOSEAlg(oid4vci.ES256)
			if curve == elliptic.P384() {
				joseAlg = "ES384"
			}
			if profile.ed {
				public = edPublic
				joseAlg = oid4vci.EdDSA
				op.IssuerJWK = map[string]any{"kty": "OKP", "crv": "Ed25519", "x": base64.RawURLEncoding.EncodeToString(edPublic)}
			}
			if profile.holder != "jwk" {
				op.HolderJWK = nil
			}
			if profile.holder == "none" {
				op.Subject = nil
			}
			if format == "mso_mdoc" {
				op.VCT = "org.iso.18013.5.1.mDL"
				op.Namespace = "org.iso.18013.5.1"
				op.CertificateChain = []string{base64.StdEncoding.EncodeToString(der)}
				op.Claims["birth_date"] = "2001-02-03"
			}
			if err = writeFrame(w, op); err != nil {
				t.Fatal(err)
			}
			var sign exchange
			if err = readFrame(clientOut, &sign); err != nil || sign.Kind != "sign" {
				t.Fatal("expected one signing request", err)
			}
			payload, err := base64.RawURLEncoding.DecodeString(sign.Payload)
			if err != nil {
				t.Fatal(err)
			}
			var signature []byte
			if profile.ed {
				signature = ed25519.Sign(edPrivate, payload)
				if wrong {
					signature[0] ^= 1
				}
			} else {
				sum := sha256.Sum256(payload)
				digest := sum[:]
				if curve == elliptic.P384() {
					wide := sha512.Sum384(payload)
					digest = wide[:]
				}
				key := issuer
				if wrong {
					key = other
				}
				r, s, err := ecdsa.Sign(rand.Reader, key, digest)
				if err != nil {
					t.Fatal(err)
				}
				width := curve.Params().BitSize / 8
				signature = append(r.FillBytes(make([]byte, width)), s.FillBytes(make([]byte, width))...)
			}
			encoded := base64.RawURLEncoding.EncodeToString(signature)
			if err = writeFrame(w, exchange{Kind: "signature", Signature: encoded}); err != nil {
				t.Fatal(err)
			}
			clientIn.Close()
			var result exchange
			err = readFrame(clientOut, &result)
			runErr := <-done
			clientOut.Close()
			if wrong {
				if err == nil || runErr == nil {
					t.Fatal("released credential for wrong key")
				}
				continue
			}
			if err != nil || runErr != nil || result.Kind != "credential" {
				t.Fatal("worker failed", err, runErr)
			}
			if format == "mso_mdoc" {
				raw, err := base64.RawURLEncoding.DecodeString(result.Credential)
				if err != nil {
					t.Fatal(err)
				}
				signed, err := mdoc.UnmarshalIssuerSigned(raw)
				if err != nil {
					t.Fatal(err)
				}
				verified, err := mdoc.Verify(signed, op.VCT, &issuer.PublicKey, alg,
					mdoc.VerifyOptions{Now: func() time.Time { return now }})
				if err != nil || verified.NameSpaces[op.Namespace]["family_name"] != "Synthetic" ||
					!holder.PublicKey.Equal(verified.DeviceKey) || verified.ValidityInfo.ValidUntil.Unix() != op.ExpiresAt {
					t.Fatal("mdoc authority, claims or validity changed", err)
				}
				continue
			}
			compact := strings.Split(result.Credential, "~")[0]
			if compact != string(payload)+"."+encoded {
				t.Fatal("credential not bound to signed message")
			}
			parts := strings.Split(compact, ".")
			raw, err := base64.RawURLEncoding.DecodeString(parts[1])
			if err != nil {
				t.Fatal(err)
			}
			var plaintext map[string]any
			if json.Unmarshal(raw, &plaintext) != nil || plaintext["family_name"] != nil {
				t.Fatal("selective claim in plaintext")
			}
			claims, header, err := sdjwtvc.Verify(result.Credential, public, joseAlg,
				sdjwtvc.VerifyOptions{RequireKeyBinding: sdjwtvc.KeyBindingNotRequired, AcceptLegacyTyp: format == "vc+sd-jwt"})
			var expectedSubject any
			if op.Subject != nil {
				expectedSubject = subject
			}
			if err != nil || claims["family_name"] != "Synthetic" || claims["jti"] != op.CredentialID ||
				claims["sub"] != expectedSubject || header["kid"] != op.VerificationMethodID || header["typ"] != format {
				t.Fatal("credential claims or header changed", err)
			}
			switch profile.holder {
			case "jwk":
				cnf, ok := claims["cnf"].(map[string]any)
				if !ok {
					t.Fatal("missing confirmation JWK")
				}
				jwk, ok := cnf["jwk"].(map[string]any)
				key, err := publicOnly(jwk)
				if !ok || err != nil || !holder.PublicKey.Equal(key) {
					t.Fatal("incorrect confirmation JWK", err)
				}
			case "kid":
				cnf, ok := claims["cnf"].(map[string]any)
				if !ok || cnf["kid"] != subject {
					t.Fatal("incorrect confirmation key identifier")
				}
			case "none":
				if _, ok := claims["cnf"]; ok {
					t.Fatal("unexpected confirmation claim")
				}
			}
		}
	}
}

func TestRSAIssuer(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := json.Marshal(jose.JSONWebKey{Key: &key.PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	var jwk map[string]any
	if err := json.Unmarshal(pub, &jwk); err != nil {
		t.Fatal(err)
	}
	for alg, hash := range map[string]crypto.Hash{
		"RS256": crypto.SHA256, "RS384": crypto.SHA384, "RS512": crypto.SHA512,
		"PS256": crypto.SHA256, "PS384": crypto.SHA384, "PS512": crypto.SHA512,
	} {
		for _, format := range []string{"dc+sd-jwt", "vc+sd-jwt"} {
			t.Run(alg+"/"+format, func(t *testing.T) {
				in, client := io.Pipe()
				reader, out := io.Pipe()
				defer client.Close()
				defer reader.Close()
				go func() {
					defer in.Close()
					out.CloseWithError(run(in, out))
				}()
				now := time.Now().Unix()
				op := operation{
					Algorithm: alg, Format: format, IssuerJWK: jwk, IssuerID: "did:example:issuer",
					VerificationMethodID: "did:example:issuer#key", CredentialID: "urn:example:credential",
					VCT: "urn:example:employee", IssuedAt: now, ExpiresAt: now + 600,
					Claims: map[string]any{"name": "Synthetic"}, SelectiveDisclosure: []string{"name"},
				}
				w := bufio.NewWriter(client)
				if err := writeFrame(w, op); err != nil {
					t.Fatal(err)
				}
				var request exchange
				if err := readFrame(reader, &request); err != nil || request.Kind != "sign" {
					t.Fatal("missing signing request", err)
				}
				input, err := base64.RawURLEncoding.DecodeString(request.Payload)
				if err != nil {
					t.Fatal(err)
				}
				var opts crypto.SignerOpts = hash
				if alg[0] == 'P' {
					opts = &rsa.PSSOptions{Hash: hash, SaltLength: rsa.PSSSaltLengthEqualsHash}
				}
				sig, err := crypto.SignMessage(key, rand.Reader, input, opts)
				if err != nil {
					t.Fatal(err)
				}
				encoded := base64.RawURLEncoding.EncodeToString(sig)
				if err := writeFrame(w, exchange{Kind: "signature", Signature: encoded}); err != nil {
					t.Fatal(err)
				}
				var result exchange
				if err := readFrame(reader, &result); err != nil || result.Kind != "credential" {
					t.Fatal("missing credential", err)
				}
				compact, _, _ := strings.Cut(result.Credential, "~")
				if compact != string(input)+"."+encoded {
					t.Fatal("credential differs from signed input")
				}
				token, err := jose.ParseSigned(compact, []jose.SignatureAlgorithm{jose.SignatureAlgorithm(alg)})
				if err != nil {
					t.Fatal(err)
				}
				if _, err := token.Verify(&key.PublicKey); err != nil {
					t.Fatal(err)
				}
			})
		}
	}
}

func TestHAIPWorker(t *testing.T) {
	// Public interoperability vector. The response worker has no private key;
	// this test supplies the already-authenticated plaintext as the custodian.
	const compact = "eyJhbGciOiJFQ0RILUVTIiwiZW5jIjoiQTI1NkdDTSIsImVwayI6eyJjcnYiOiJQLTI1NiIsImt0eSI6IkVDIiwieCI6ImtoMnZkbndhY21PZU1UdnNrUGxFM28wcFJtdHNqZ0hqUGZSYkp5TTU5UWMiLCJ5IjoiVTRCejExb1hmXzRuRU4xSXN2d29RVTNBc1hqeWd6Q1RUbmdSeXM5TTlaNCJ9fQ..xxlWxWnqIjyCcEk8.Kedj8YQZCAmf4i539LlzVBE33C0fsw.0m7aoF-0RHfBYzXk8P38Sw"
	for _, tc := range []struct {
		compact, plain string
		opens, accepts bool
	}{
		{compact, `{"vp_token":"fixture"}`, true, true},
		{compact, `{"x":1,"x":2}` + strings.Repeat(" ", len(`{"vp_token":"fixture"}`)-len(`{"x":1,"x":2}`)), true, false},
		{compact, `{}`, true, false},
		{"not-a-jwe", `{"vp_token":"fixture"}`, false, false},
	} {
		var input, output bytes.Buffer
		w := bufio.NewWriter(&input)
		if err := writeFrame(w, map[string]string{"compact": tc.compact, "key_id": "oid4vp-haip-fixture"}); err != nil {
			t.Fatal(err)
		}
		if err := writeFrame(w, exchange{Kind: "plaintext", Payload: base64.RawURLEncoding.EncodeToString([]byte(tc.plain))}); err != nil {
			t.Fatal(err)
		}
		err := runHAIP(&input, &output)
		if (err == nil) != tc.accepts {
			t.Fatalf("unexpected response result: %v", err)
		}
		if tc.opens {
			var reply exchange
			if readFrame(&output, &reply) != nil || reply.Kind != "open" || reply.Payload != "" {
				t.Fatal("missing scope-free open request")
			}
		}
		if tc.accepts {
			var reply exchange
			if readFrame(&output, &reply) != nil || reply.Kind != "accepted" {
				t.Fatal("missing acceptance")
			}
		}
		if output.Len() != 0 {
			t.Fatal("unexpected output")
		}
	}
}

func TestSDJWTProofWorker(t *testing.T) {
	issuer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	holder, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, unrelated, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	exp := now + 600
	for _, tc := range []struct {
		name string
		key crypto.Signer
		alg oid4vci.JOSEAlg
		jwk map[string]any
	}{
		{"ES256", holder, oid4vci.ES256, publicJWK(&holder.PublicKey)},
		{"EdDSA", unrelated, oid4vci.EdDSA, map[string]any{"kty": "OKP", "crv": "Ed25519", "x": base64.RawURLEncoding.EncodeToString(unrelated.Public().(ed25519.PublicKey))}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			credential, _, err := sdjwtvc.Issue(issuer, oid4vci.ES256, sdjwtvc.Claims{
				VCT: "urn:example:employee", Iss: "did:example:issuer", Nbf: &now, Exp: &exp,
				CNF: map[string]any{"jwk": tc.jwk},
				Additional: map[string]any{"iat": now, "family_name": sdjwtvc.SD("Synthetic")},
			}, sdjwtvc.IssueOptions{})
			if err != nil {
				t.Fatal(err)
			}
			pres, err := sdjwtvc.Parse(credential)
			if err != nil {
				t.Fatal(err)
			}
			bind := func(signingKey crypto.Signer, alg oid4vci.JOSEAlg) string {
				t.Helper()
				kb, err := sdjwtvc.NewKeyBindingJWT(signingKey, alg, pres, sdjwtvc.DefaultHashAlg, sdjwtvc.KeyBindingClaims{Audience: "verifier", Nonce: "nonce"})
				if err != nil {
					t.Fatal(err)
				}
				bare, err := pres.SDJWT()
				if err != nil {
					t.Fatal(err)
				}
				return bare + kb
			}
			valid := sdJWTProofOperation{Token: bind(tc.key, tc.alg), IssuerID: "did:example:issuer",
				IssuerJWK: publicJWK(&issuer.PublicKey), IssuerAlgorithm: "ES256",
				HolderAlgorithms: []string{tc.name}, Audience: "verifier", Nonce: "nonce"}
			for _, variant := range []struct {
				name string
				mutate func(*sdJWTProofOperation)
			}{
				{"valid", nil},
				{"issuer", func(op *sdJWTProofOperation) { op.IssuerID = "did:example:other" }},
				{"issuer-key", func(op *sdJWTProofOperation) { op.IssuerJWK = publicJWK(&holder.PublicKey) }},
				{"algorithm", func(op *sdJWTProofOperation) { op.IssuerAlgorithm = "EdDSA" }},
				{"holder-policy", func(op *sdJWTProofOperation) { op.HolderAlgorithms = nil }},
				{"audience", func(op *sdJWTProofOperation) { op.Audience = "other" }},
				{"nonce", func(op *sdJWTProofOperation) { op.Nonce = "other" }},
				{"missing-binding", func(op *sdJWTProofOperation) { op.Token = credential }},
				{"wrong-holder", func(op *sdJWTProofOperation) { op.Token = bind(issuer, oid4vci.ES256) }},
				{"disclosure", func(op *sdJWTProofOperation) {
					parts := strings.Split(op.Token, "~")
					parts[1] = base64.RawURLEncoding.EncodeToString([]byte(`["salt","family_name","Altered"]`))
					op.Token = strings.Join(parts, "~")
				}},
			} {
				t.Run(variant.name, func(t *testing.T) {
					op := valid
					if variant.mutate != nil {
						variant.mutate(&op)
					}
					var input, output bytes.Buffer
					if err := writeFrame(bufio.NewWriter(&input), op); err != nil {
						t.Fatal(err)
					}
					if err := runSDJWTProof(&input, &output); err != nil {
						t.Fatal(err)
					}
					var reply struct {
						Kind string `json:"kind"`
						Claims map[string]any `json:"claims"`
					}
					if err := readFrame(&output, &reply); err != nil {
						t.Fatal(err)
					}
					if variant.mutate == nil {
						if reply.Kind != "verified" || reply.Claims["family_name"] != "Synthetic" {
							t.Fatal("authenticated disclosure missing")
						}
					} else if reply.Kind != "rejected" || reply.Claims != nil {
						t.Fatal("invalid proof released claims")
					}
				})
			}
		})
	}
}

// Exercise a real frozen production verifier request without a request signer
// or network resolver in the worker. The holder signs the exact client ID
// and nonce and the issuer selectively discloses the requested claim.
func TestFrozenHAIPSDJWTProofWorker(t *testing.T) {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaJWK := map[string]any{
		"kty": "RSA", "alg": "RS256",
		"n": base64.RawURLEncoding.EncodeToString(rsaKey.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(rsaKey.E)).Bytes()),
	}
	if _, _, err := proofKeyAlgorithm(rsaJWK); err == nil {
		t.Fatal("RSA was admitted as a holder key")
	}
	if key, alg, err := proofIssuerKey(rsaJWK); err != nil || alg != oid4vci.JOSEAlg("RS256") {
		t.Fatalf("RSA issuer JWK rejected: %v", err)
	} else if pub, ok := key.(*rsa.PublicKey); !ok || pub.N.Cmp(rsaKey.N) != 0 || pub.E != rsaKey.E {
		t.Fatal("incorrect RSA issuer public key")
	}
	for _, dcapi := range []bool{false, true} {
		mode := "redirect"
		if dcapi {
			mode = "dcapi"
		}
		t.Run("ES256/"+mode, func(t *testing.T) {
			testFrozenHAIPSDJWTProof(t, ec, oid4vci.ES256, publicJWK(&ec.PublicKey), dcapi)
		})
		t.Run("RS256/"+mode, func(t *testing.T) {
			testFrozenHAIPSDJWTProof(t, rsaKey, oid4vci.JOSEAlg("RS256"), rsaJWK, dcapi)
		})
	}
}

func testFrozenHAIPSDJWTProof(t *testing.T, issuer crypto.Signer, issuerAlg oid4vci.JOSEAlg, issuerJWK map[string]any, dcapi bool) {
	t.Helper()
	newKey := func() *ecdsa.PrivateKey {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	holder, ca, signer, responseKey := newKey(), newKey(), newKey(), newKey()
	now := time.Now().UTC().Truncate(time.Second)
	rootTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, &ca.PublicKey, ca)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Test Verifier"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, root, &signer.PublicKey, ca)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	clientID := verifier.ClientIDForCertificate(leaf)
	proofAudience := clientID
	const origin = "https://verifier.example"
	if dcapi {
		proofAudience = "origin:" + origin
	}
	const nonce, issuerID, vct, queryID = "frozen-nonce", "did:example:issuer", "urn:example:employee", "employee"
	issuedAt, expiresAt := now.Unix(), now.Add(time.Minute*10).Unix()
	credential, _, err := sdjwtvc.Issue(issuer, issuerAlg, sdjwtvc.Claims{
		VCT: vct, Iss: issuerID, Nbf: &issuedAt, Exp: &expiresAt,
		CNF: map[string]any{"jwk": publicJWK(&holder.PublicKey)},
		Additional: map[string]any{"iat": issuedAt, "family_name": sdjwtvc.SD("Synthetic")},
	}, sdjwtvc.IssueOptions{})
	if err != nil {
		t.Fatal(err)
	}
	presentation, err := sdjwtvc.Parse(credential)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := sdjwtvc.NewKeyBindingJWT(holder, oid4vci.ES256, presentation, sdjwtvc.DefaultHashAlg, sdjwtvc.KeyBindingClaims{Audience: proofAudience, Nonce: nonce})
	if err != nil {
		t.Fatal(err)
	}
	bare, err := presentation.SDJWT()
	if err != nil {
		t.Fatal(err)
	}
	meta, err := dcql.NewSDJWTVCMeta(dcql.SDJWTVCMeta{VCTValues: []string{vct}})
	if err != nil {
		t.Fatal(err)
	}
	query := dcql.Query{Credentials: []dcql.CredentialQuery{{
		ID: queryID, Format: "dc+sd-jwt", Meta: meta,
		Claims: []dcql.ClaimsQuery{{Path: dcql.Path{dcql.PathKey("family_name")}}},
	}}}
	public := publicJWK(&responseKey.PublicKey)
	public["alg"], public["use"], public["kid"] = "ECDH-ES", "enc", "oid4vp-haip-0123456789abcdef0123456789abcdef"
	frozen := frozenSDJWTProof{
		Binding: frozenHAIPBinding{
			ClientCertificate: base64.StdEncoding.EncodeToString(leafDER), ClientID: clientID,
			ResponseMode: "direct_post.jwt", ResponseURI: "https://verifier.example/submit",
			State: "frozen-state", ResponseState: "frozen-state", ResponsePublicJWK: public,
		},
		Query: query, QueryID: queryID, VCT: vct,
	}
	if dcapi {
		frozen.Binding.ResponseMode = "dc_api.jwt"
		frozen.Binding.ResponseURI, frozen.Binding.State, frozen.Binding.ResponseState = "", "", ""
		frozen.Binding.Origin, frozen.Binding.ExpectedOrigins = origin, []string{origin}
	}
	valid := sdJWTProofOperation{
		Token: bare + kb, IssuerID: issuerID, IssuerJWK: issuerJWK,
		IssuerAlgorithm: string(issuerAlg), HolderAlgorithms: []string{"ES256"}, Audience: proofAudience, Nonce: nonce,
		FrozenHAIP: &frozen,
	}
	// Both the legacy governed proof path and the full frozen verifier
	// must verify an RSA issuer without admitting RSA for the holder.
	primitive := valid
	primitive.FrozenHAIP = nil
	claims, err := primitive.verify()
	if err != nil || claims["family_name"] != "Synthetic" {
		t.Fatalf("primitive issuer proof rejected: %v", err)
	}
	for _, variant := range []struct {
		name   string
		mutate func(*sdJWTProofOperation)
	}{
		{"valid", nil},
		{"state", func(op *sdJWTProofOperation) { op.FrozenHAIP.Binding.ResponseState = "wrong" }},
		{"cert", func(op *sdJWTProofOperation) { op.FrozenHAIP.Binding.ClientCertificate = base64.StdEncoding.EncodeToString(rootDER) }},
		{"client", func(op *sdJWTProofOperation) { op.FrozenHAIP.Binding.ClientID = "x509_hash:wrong" }},
		{"nonce", func(op *sdJWTProofOperation) { op.Nonce = "wrong" }},
		{"issuer", func(op *sdJWTProofOperation) { op.IssuerID = "did:example:other" }},
		{"issuer-key", func(op *sdJWTProofOperation) { op.IssuerJWK = publicJWK(&holder.PublicKey) }},
		{"issuer-alg", func(op *sdJWTProofOperation) { op.IssuerAlgorithm = "RS512" }},
		{"issuer-key-alg", func(op *sdJWTProofOperation) { op.IssuerJWK["alg"] = "PS256" }},
		{"private-issuer-key", func(op *sdJWTProofOperation) { op.IssuerJWK["d"] = "private" }},
		{"holder-policy", func(op *sdJWTProofOperation) { op.HolderAlgorithms = nil }},
		{"type", func(op *sdJWTProofOperation) { op.FrozenHAIP.VCT = "urn:example:other" }},
		{"unrequested-disclosure", func(op *sdJWTProofOperation) {
			op.FrozenHAIP.Query.Credentials[0].Claims = nil
		}},
		{"missing-required-claim", func(op *sdJWTProofOperation) {
			op.FrozenHAIP.Query.Credentials[0].Claims = []dcql.ClaimsQuery{{Path: dcql.Path{dcql.PathKey("missing")}}}
		}},
		{"non-https", func(op *sdJWTProofOperation) { op.FrozenHAIP.Binding.ResponseURI = "http://verifier.example/submit" }},
		{"wrong-mode", func(op *sdJWTProofOperation) {
			if dcapi {
				op.FrozenHAIP.Binding.ResponseMode = "direct_post.jwt"
			} else {
				op.FrozenHAIP.Binding.ResponseMode = "dc_api.jwt"
			}
		}},
		{"unexpected-origin", func(op *sdJWTProofOperation) {
			op.FrozenHAIP.Binding.Origin = "https://other.example"
		}},
		{"unexpected-origin-list", func(op *sdJWTProofOperation) {
			op.FrozenHAIP.Binding.ExpectedOrigins = []string{"https://other.example"}
		}},
		{"wrong-audience", func(op *sdJWTProofOperation) {
			if dcapi {
				op.Audience = clientID
			} else {
				op.Audience = "origin:" + origin
			}
		}},
		{"private-key", func(op *sdJWTProofOperation) { op.FrozenHAIP.Binding.ResponsePublicJWK["d"] = "private" }},
	} {
		t.Run(variant.name, func(t *testing.T) {
			// Clone the entire operation through the real framed protocol so
			// mutations of nested maps/slices cannot leak to later cases.
			var input, output, clone bytes.Buffer
			if err := writeFrame(bufio.NewWriter(&clone), valid); err != nil {
				t.Fatal(err)
			}
			var op sdJWTProofOperation
			if err := readFrame(&clone, &op); err != nil {
				t.Fatal(err)
			}
			if variant.mutate != nil {
				variant.mutate(&op)
			}
			if err := writeFrame(bufio.NewWriter(&input), op); err != nil {
				t.Fatal(err)
			}
			if err := runSDJWTProof(&input, &output); err != nil {
				t.Fatal(err)
			}
			var reply struct {
				Kind   string         `json:"kind"`
				Claims map[string]any `json:"claims"`
			}
			if err := readFrame(&output, &reply); err != nil {
				t.Fatal(err)
			}
			if variant.mutate == nil {
				if reply.Kind != "frozen_verified" || reply.Claims["family_name"] != "Synthetic" {
					t.Fatalf("frozen proof rejected: %s", reply.Kind)
				}
			} else if reply.Kind != "rejected" || reply.Claims != nil {
				t.Fatal("invalid frozen proof released claims")
			}
		})
	}
}

func TestMdocProofWorker(t *testing.T) {
	issuer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	holder, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
	}
	leaf, err := x509.CreateCertificate(rand.Reader, template, template, &issuer.PublicKey, issuer)
	if err != nil {
		t.Fatal(err)
	}
	// A different certificate for the very same issuer key must still fail.
	template.SerialNumber = big.NewInt(2)
	otherLeaf, err := x509.CreateCertificate(rand.Reader, template, template, &issuer.PublicKey, issuer)
	if err != nil {
		t.Fatal(err)
	}
	const docType = "org.iso.18013.5.1.mDL"
	const namespace = "org.iso.18013.5.1"
	signed, err := mdoc.Issue(issuer, oid4vci.COSEES256, mdoc.Claims{
		DocType: docType,
		NameSpaces: map[string]map[string]any{namespace: {"family_name": "Synthetic"}},
		DeviceKey: &holder.PublicKey, Signed: now, ValidFrom: now, ValidUntil: now.Add(10 * time.Minute),
	}, mdoc.IssueOptions{X5Chain: [][]byte{leaf}})
	if err != nil {
		t.Fatal(err)
	}
	redirect, err := oid4vpmdoc.BuildSessionTranscriptBytes(oid4vpmdoc.HandoverParams{
		ClientID: "x509_hash:fixture", Nonce: "fixture-nonce",
		ResponseURI: "https://verifier.example/submit", ResponseEncryptionJWKThumbprint: make([]byte, 32),
	})
	if err != nil {
		t.Fatal(err)
	}
	dcapi, err := oid4vpmdoc.BuildDCAPISessionTranscriptBytes(oid4vpmdoc.DCAPIHandoverParams{
		Origin: "https://verifier.example", Nonce: "fixture-nonce",
		ResponseEncryptionJWKThumbprint: make([]byte, 32),
	})
	if err != nil {
		t.Fatal(err)
	}
	encode := base64.RawURLEncoding.EncodeToString
	rawTranscript := func(tagged []byte) []byte {
		t.Helper()
		var tag cbor.RawTag
		if err := cbor.Unmarshal(tagged, &tag); err != nil || tag.Number != 24 {
			t.Fatal("fixture missing SessionTranscriptBytes tag")
		}
		var raw []byte
		if err := cbor.Unmarshal(tag.Content, &raw); err != nil {
			t.Fatal(err)
		}
		return raw
	}
	for _, transcript := range [][]byte{redirect, dcapi} {
		build := func(key *ecdsa.PrivateKey, kind string, names map[string]map[string]any) []byte {
			t.Helper()
			device, err := mdoc.SignDeviceSignature(key, oid4vci.COSEES256, transcript, kind, names)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := oid4vpmdoc.MarshalDeviceResponse(oid4vpmdoc.Document{
				DocType: kind, IssuerSigned: signed, DeviceSigned: device,
			})
			if err != nil {
				t.Fatal(err)
			}
			return raw
		}
		raw := build(holder, docType, map[string]map[string]any{})
		valid := mdocProofOperation{
			DeviceResponse: encode(raw), SessionTranscript: encode(rawTranscript(transcript)),
			IssuerCertificate: encode(leaf), VerificationSeconds: now.Unix(),
		}
		for _, variant := range []struct {
			name string
			mutate func(*mdocProofOperation)
		}{
			{"valid", nil},
			{"wrong-leaf-same-key", func(op *mdocProofOperation) { op.IssuerCertificate = encode(otherLeaf) }},
			{"wrong-transcript", func(op *mdocProofOperation) {
				if bytes.Equal(transcript, redirect) {
					op.SessionTranscript = encode(rawTranscript(dcapi))
				} else {
					op.SessionTranscript = encode(rawTranscript(redirect))
				}
			}},
			{"wrong-holder", func(op *mdocProofOperation) { op.DeviceResponse = encode(build(other, docType, map[string]map[string]any{})) }},
			{"wrong-document-type", func(op *mdocProofOperation) { op.DeviceResponse = encode(build(holder, "other", map[string]map[string]any{})) }},
			{"unauthorized-device-element", func(op *mdocProofOperation) { op.DeviceResponse = encode(build(holder, docType, map[string]map[string]any{"unapproved": {"name": "value"}})) }},
			{"altered-disclosure", func(op *mdocProofOperation) {
				changed := bytes.Replace(raw, []byte("Synthetic"), []byte("Tampered!"), 1)
				if bytes.Equal(raw, changed) {
					t.Fatal("fixture did not contain disclosed element")
				}
				op.DeviceResponse = encode(changed)
			}},
			{"expired", func(op *mdocProofOperation) { op.VerificationSeconds = now.Add(time.Hour).Unix() }},
			{"invalid-clock", func(op *mdocProofOperation) { op.VerificationNanos = 1_000_000_000 }},
		} {
			t.Run(variant.name, func(t *testing.T) {
				op := valid
				if variant.mutate != nil {
					variant.mutate(&op)
				}
				var input, output bytes.Buffer
				if err := writeFrame(bufio.NewWriter(&input), op); err != nil {
					t.Fatal(err)
				}
				if err := runMdocProof(&input, &output); err != nil {
					t.Fatal(err)
				}
				var reply struct {
					Kind string `json:"kind"`
				}
				if err := readFrame(&output, &reply); err != nil {
					t.Fatal(err)
				}
				want := "rejected"
				if variant.mutate == nil {
					want = "accepted"
				}
				if reply.Kind != want {
					t.Fatalf("proof response = %q, want %q", reply.Kind, want)
				}
			})
		}
	}
}
