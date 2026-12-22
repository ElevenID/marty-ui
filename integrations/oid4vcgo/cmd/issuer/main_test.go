package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"strings"
	"testing"
	"time"

	oid4vci "github.com/idfoundry/oid4vcgo"
	"github.com/idfoundry/oid4vcgo/credential/mdoc"
	"github.com/idfoundry/oid4vcgo/credential/sdjwtvc"
)

func publicJWK(key *ecdsa.PublicKey) map[string]any {
	return map[string]any{
		"kty": "EC", "crv": "P-256",
		"x": base64.RawURLEncoding.EncodeToString(key.X.FillBytes(make([]byte, 32))),
		"y": base64.RawURLEncoding.EncodeToString(key.Y.FillBytes(make([]byte, 32))),
	}
}

// Exercise the worker protocol rather than another independent issuer.
// It observes exactly one message and returns the credential built with
// the authorized signature; an incorrect signature never releases one.
func TestWorkerBoundSignature(t *testing.T) {
	issuer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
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
	for _, profile := range []struct {
		format string
		holder string
	}{
		{"dc+sd-jwt", "jwk"},
		{"vc+sd-jwt", "jwk"},
		{"dc+sd-jwt", "kid"},
		{"vc+sd-jwt", "kid"},
		{"dc+sd-jwt", "none"},
		{"vc+sd-jwt", "none"},
		{"mso_mdoc", "jwk"},
	} {
		format := profile.format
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
			digest := sha256.Sum256(payload)
			key := issuer
			if wrong {
				key = holder
			}
			r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
			if err != nil {
				t.Fatal(err)
			}
			signature := append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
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
				verified, err := mdoc.Verify(signed, op.VCT, &issuer.PublicKey, oid4vci.COSEES256,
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
			claims, header, err := sdjwtvc.Verify(result.Credential, &issuer.PublicKey, oid4vci.ES256,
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
