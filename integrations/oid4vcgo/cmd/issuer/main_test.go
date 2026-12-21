package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"

	oid4vci "github.com/idfoundry/oid4vcgo"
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
		now := time.Now().Unix()
		op := operation{
			IssuerID: "did:example:issuer", VerificationMethodID: "did:example:issuer#key",
			CredentialID: "urn:uuid:3a04ff88-e209-4d16-b13f-c15725f2669d", VCT: "urn:example:employee",
			Subject: &subject, IssuerJWK: publicJWK(&issuer.PublicKey), HolderJWK: publicJWK(&holder.PublicKey),
			Claims:              map[string]any{"family_name": "Synthetic", "active": true},
			SelectiveDisclosure: []string{"family_name"}, IssuedAt: now, ExpiresAt: now + 600,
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
			sdjwtvc.VerifyOptions{RequireKeyBinding: sdjwtvc.KeyBindingNotRequired})
		if err != nil || claims["family_name"] != "Synthetic" || claims["jti"] != op.CredentialID ||
			claims["sub"] != subject || header["kid"] != op.VerificationMethodID {
			t.Fatal("credential claims or header changed", err)
		}
	}
}
