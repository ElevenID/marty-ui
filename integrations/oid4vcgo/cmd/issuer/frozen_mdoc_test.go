package main

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	oid4vci "github.com/idfoundry/oid4vcgo"
	"github.com/idfoundry/oid4vcgo/credential/mdoc"
	"github.com/idfoundry/oid4vcgo/credential/sdjwtvc"
	"github.com/idfoundry/oid4vcgo/dcql"
	"github.com/idfoundry/oid4vcgo/oid4vpmdoc"
	"github.com/idfoundry/oid4vcgo/verifier"
)

func TestFrozenMdocProofWorker(t *testing.T) {
	newKey := func() *ecdsa.PrivateKey {
		t.Helper()
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	ca, issuer, holder, signer, responseKey := newKey(), newKey(), newKey(), newKey(), newKey()
	now := time.Now().UTC().Truncate(time.Second)
	rootTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Synthetic IACA", Country: []string{"US"}},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}
	create := func(template, parent *x509.Certificate, key, signing *ecdsa.PrivateKey) *x509.Certificate {
		t.Helper()
		der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, signing)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}
	root := create(rootTemplate, rootTemplate, ca, ca)
	otherCA := newKey()
	otherRoot := create(rootTemplate, rootTemplate, otherCA, otherCA)
	issuerTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Synthetic issuer", Country: []string{"US"}},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature,
		UnknownExtKeyUsage: []asn1.ObjectIdentifier{mdoc.MDLDocumentSignerEKU},
	}
	leaf := create(issuerTemplate, root, issuer, ca)
	issuerTemplate.SerialNumber = big.NewInt(4)
	otherLeafWithSameKey := create(issuerTemplate, root, issuer, ca)
	verifierTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "Synthetic verifier"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	verifierCert := create(verifierTemplate, root, signer, ca)
	const docType, namespace, queryID, nonce = "org.iso.18013.5.1.mDL", "org.iso.18013.5.1", "mdl", "frozen-nonce"
	signed, err := mdoc.Issue(issuer, oid4vci.COSEES256, mdoc.Claims{
		DocType: docType,
		NameSpaces: map[string]map[string]any{namespace: {"family_name": "Synthetic"}},
		DeviceKey: &holder.PublicKey, Signed: now, ValidFrom: now, ValidUntil: now.Add(10 * time.Minute),
	}, mdoc.IssueOptions{X5Chain: [][]byte{leaf.Raw}})
	if err != nil {
		t.Fatal(err)
	}
	signedSecond, err := mdoc.Issue(issuer, oid4vci.COSEES256, mdoc.Claims{
		DocType: docType,
		NameSpaces: map[string]map[string]any{namespace: {"given_name": "Second"}},
		DeviceKey: &holder.PublicKey, Signed: now, ValidFrom: now, ValidUntil: now.Add(10 * time.Minute),
	}, mdoc.IssueOptions{X5Chain: [][]byte{leaf.Raw}})
	if err != nil {
		t.Fatal(err)
	}
	meta, err := dcql.NewMdocMeta(dcql.MdocMeta{DoctypeValue: docType})
	if err != nil {
		t.Fatal(err)
	}
	query := dcql.Query{Credentials: []dcql.CredentialQuery{{
		ID: queryID, Format: "mso_mdoc", Meta: meta,
		Claims: []dcql.ClaimsQuery{{Path: dcql.Path{dcql.PathKey(namespace), dcql.PathKey("family_name")}}},
	}}}
	public := publicJWK(&responseKey.PublicKey)
	canonical, err := json.Marshal(public)
	if err != nil {
		t.Fatal(err)
	}
	thumbprint := sha256.Sum256(canonical)
	public["alg"], public["use"], public["kid"] = "ECDH-ES", "enc", "oid4vp-haip-0123456789abcdef0123456789abcdef"
	fingerprint := sha256.Sum256(leaf.Raw)
	for _, dcapi := range []bool{false, true} {
		binding := frozenHAIPBinding{
			ClientCertificate: base64.StdEncoding.EncodeToString(verifierCert.Raw),
			ClientID: verifier.ClientIDForCertificate(verifierCert), ResponsePublicJWK: public,
		}
		var transcript []byte
		if dcapi {
			binding.ResponseMode, binding.Origin = "dc_api.jwt", "https://verifier.example"
			binding.ExpectedOrigins = []string{binding.Origin}
			transcript, err = oid4vpmdoc.BuildDCAPISessionTranscriptBytes(oid4vpmdoc.DCAPIHandoverParams{
				Origin: binding.Origin, Nonce: nonce, ResponseEncryptionJWKThumbprint: thumbprint[:],
			})
		} else {
			binding.ResponseMode, binding.ResponseURI = "direct_post.jwt", "https://verifier.example/submit"
			binding.State, binding.ResponseState = "frozen-state", "frozen-state"
			transcript, err = oid4vpmdoc.BuildSessionTranscriptBytes(oid4vpmdoc.HandoverParams{
				ClientID: binding.ClientID, Nonce: nonce, ResponseURI: binding.ResponseURI, ResponseEncryptionJWKThumbprint: thumbprint[:],
			})
		}
		if err != nil {
			t.Fatal(err)
		}
		device, err := mdoc.SignDeviceSignature(holder, oid4vci.COSEES256, transcript, docType, map[string]map[string]any{})
		if err != nil {
			t.Fatal(err)
		}
		raw, err := oid4vpmdoc.MarshalDeviceResponse(oid4vpmdoc.Document{DocType: docType, IssuerSigned: signed, DeviceSigned: device})
		if err != nil {
			t.Fatal(err)
		}
		valid := frozenMdocOperation{
			Binding: binding, Query: query, QueryID: queryID, Token: base64.RawURLEncoding.EncodeToString(raw),
			Nonce: nonce, DocType: docType, IssuerID: "x509-sha256:" + hex.EncodeToString(fingerprint[:]),
			RootsPEM: []string{string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw}))},
		}
		const secondQueryID = "mdl_second"
		secondRaw, err := oid4vpmdoc.MarshalDeviceResponse(oid4vpmdoc.Document{
			DocType: docType, IssuerSigned: signedSecond, DeviceSigned: device,
		})
		if err != nil {
			t.Fatal(err)
		}
		setQuery := dcql.Query{Credentials: append([]dcql.CredentialQuery{}, query.Credentials...)}
		setQuery.Credentials = append(setQuery.Credentials, dcql.CredentialQuery{
			ID: secondQueryID, Format: "mso_mdoc", Meta: meta,
			Claims: []dcql.ClaimsQuery{{Path: dcql.Path{dcql.PathKey(namespace), dcql.PathKey("given_name")}}},
		})
		set := frozenCredentialSetOperation{
			Binding: binding, Query: setQuery, Nonce: nonce,
			Items: []frozenCredentialSetItem{
				{QueryID: queryID, Token: valid.Token, IssuerID: valid.IssuerID, DocType: docType, RootsPEM: valid.RootsPEM},
				{QueryID: secondQueryID, Token: base64.RawURLEncoding.EncodeToString(secondRaw), IssuerID: valid.IssuerID, DocType: docType, RootsPEM: valid.RootsPEM},
			},
		}
		pinPEM := func(cert *x509.Certificate) string {
			return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
		}
		for _, tc := range []struct {
			name   string
			accept bool
			mutate func(*frozenCredentialSetOperation)
		}{
			{"valid", true, nil},
			{"singleton-on-aggregate-wire", false, func(op *frozenCredentialSetOperation) {
				op.Items = op.Items[:1]
				op.Query.Credentials = op.Query.Credentials[:1]
			}},
			{"pin-and-ca", true, func(op *frozenCredentialSetOperation) {
				op.Items[0].RootsPEM = nil
				op.Items[0].PinsPEM = []string{pinPEM(leaf)}
			}},
			{"pins-only", true, func(op *frozenCredentialSetOperation) {
				for i := range op.Items {
					op.Items[i].RootsPEM = nil
					op.Items[i].PinsPEM = []string{pinPEM(leaf)}
				}
			}},
			{"same-key-wrong-pin", false, func(op *frozenCredentialSetOperation) {
				op.Items[0].RootsPEM = nil
				op.Items[0].PinsPEM = []string{pinPEM(otherLeafWithSameKey)}
			}},
			{"CA-as-pin", false, func(op *frozenCredentialSetOperation) {
				op.Items[0].RootsPEM = nil
				op.Items[0].PinsPEM = []string{pinPEM(root)}
			}},
			{"root-only-authorized-for-other-item", false, func(op *frozenCredentialSetOperation) {
				op.Items[0].RootsPEM = []string{pinPEM(otherRoot)}
			}},
			{"missing-document", false, func(op *frozenCredentialSetOperation) { op.Items = op.Items[:1] }},
			{"extra-document", false, func(op *frozenCredentialSetOperation) { op.Items = append(op.Items, op.Items[0]) }},
			{"unrequested-query", false, func(op *frozenCredentialSetOperation) { op.Items[1].QueryID = "other" }},
			{"swapped-documents", false, func(op *frozenCredentialSetOperation) {
				op.Items[0].Token, op.Items[1].Token = op.Items[1].Token, op.Items[0].Token
			}},
			{"wrong-second-issuer", false, func(op *frozenCredentialSetOperation) { op.Items[1].IssuerID = "x509-sha256:wrong" }},
			{"wrong-second-doctype", false, func(op *frozenCredentialSetOperation) { op.Items[1].DocType = "other" }},
			{"wrong-nonce", false, func(op *frozenCredentialSetOperation) { op.Nonce = "other" }},
			{"leaf-as-root", false, func(op *frozenCredentialSetOperation) {
				op.Items[0].RootsPEM = []string{pinPEM(leaf)}
			}},
		} {
			t.Run(binding.ResponseMode+"/set/"+tc.name, func(t *testing.T) {
				var clone, input, output bytes.Buffer
				if err := writeFrame(bufio.NewWriter(&clone), set); err != nil {
					t.Fatal(err)
				}
				var op frozenCredentialSetOperation
				if err := readFrame(&clone, &op); err != nil {
					t.Fatal(err)
				}
				if tc.mutate != nil {
					tc.mutate(&op)
				}
				if err := writeFrame(bufio.NewWriter(&input), op); err != nil {
					t.Fatal(err)
				}
				if err := runFrozenCredentialSetProof(&input, &output); err != nil {
					t.Fatal(err)
				}
				var reply struct {
					Kind string `json:"kind"`
				}
				if err := readFrame(&output, &reply); err != nil {
					t.Fatal(err)
				}
				want := "rejected"
				if tc.accept {
					want = "frozen_credential_set_accepted"
				}
				if reply.Kind != want {
					t.Fatalf("aggregate proof response = %q, want %q", reply.Kind, want)
				}
			})
		}
		// The original frozen request may contain both formats. A separate
		// holder key and issuer authority must authenticate the SD-JWT item.
		const sdID, vct, sdQueryID = "did:example:employee-issuer", "urn:example:employee", "employment"
		sdIssuer, sdHolder := newKey(), newKey()
		issuedAt, expiresAt := now.Unix(), now.Add(10*time.Minute).Unix()
		credential, _, err := sdjwtvc.Issue(sdIssuer, oid4vci.ES256, sdjwtvc.Claims{
			VCT: vct, Iss: sdID, Nbf: &issuedAt, Exp: &expiresAt,
			CNF: map[string]any{"jwk": publicJWK(&sdHolder.PublicKey)},
			Additional: map[string]any{"iat": issuedAt, "employee_id": sdjwtvc.SD("synthetic")},
		}, sdjwtvc.IssueOptions{})
		if err != nil {
			t.Fatal(err)
		}
		presentation, err := sdjwtvc.Parse(credential)
		if err != nil {
			t.Fatal(err)
		}
		audience := binding.ClientID
		if dcapi {
			audience = "origin:" + binding.Origin
		}
		kb, err := sdjwtvc.NewKeyBindingJWT(sdHolder, oid4vci.ES256, presentation, sdjwtvc.DefaultHashAlg,
			sdjwtvc.KeyBindingClaims{Audience: audience, Nonce: nonce})
		if err != nil {
			t.Fatal(err)
		}
		bare, err := presentation.SDJWT()
		if err != nil {
			t.Fatal(err)
		}
		sdMeta, err := dcql.NewSDJWTVCMeta(dcql.SDJWTVCMeta{VCTValues: []string{vct}})
		if err != nil {
			t.Fatal(err)
		}
		mixedQuery := dcql.Query{Credentials: append([]dcql.CredentialQuery{}, query.Credentials...)}
		mixedQuery.Credentials = append(mixedQuery.Credentials, dcql.CredentialQuery{
			ID: sdQueryID, Format: "dc+sd-jwt", Meta: sdMeta,
			Claims: []dcql.ClaimsQuery{{Path: dcql.Path{dcql.PathKey("employee_id")}}},
		})
		mixed := frozenCredentialSetOperation{
			Binding: binding, Query: mixedQuery, Nonce: nonce, MaxClockSkew: 60,
			Items: []frozenCredentialSetItem{
				set.Items[0],
				{QueryID: sdQueryID, Token: bare + kb, IssuerID: sdID, VCT: vct,
					IssuerJWK: publicJWK(&sdIssuer.PublicKey), IssuerAlgorithm: "ES256", HolderAlgorithms: []string{"ES256"}},
			},
		}
		twoOfThree := func(op *frozenCredentialSetOperation) {
			third := op.Query.Credentials[1]
			third.ID = "backup"
			op.Query.Credentials = append(op.Query.Credentials, third)
			op.Query.CredentialSets = []dcql.CredentialSetQuery{
				{Options: [][]string{{queryID, sdQueryID}, {queryID, third.ID}, {sdQueryID, third.ID}}},
			}
		}
		optional := false
		for _, tc := range []struct {
			name   string
			accept bool
			mutate func(*frozenCredentialSetOperation)
		}{
			{"ca-and-sd-jwt", true, nil},
			{"mixed-two-of-three", true, twoOfThree},
			{"missing-second-of-three", false, func(op *frozenCredentialSetOperation) {
				twoOfThree(op)
				op.Items = op.Items[:1]
			}},
			{"omit-optional-sd-jwt", true, func(op *frozenCredentialSetOperation) {
				op.Query.CredentialSets = []dcql.CredentialSetQuery{
					{Options: [][]string{{queryID}}},
					{Options: [][]string{{sdQueryID}}, Required: &optional},
				}
				op.Items = op.Items[:1]
			}},
			{"include-optional-sd-jwt", true, func(op *frozenCredentialSetOperation) {
				op.Query.CredentialSets = []dcql.CredentialSetQuery{
					{Options: [][]string{{queryID}}},
					{Options: [][]string{{sdQueryID}}, Required: &optional},
				}
			}},
			{"missing-required-mdoc", false, func(op *frozenCredentialSetOperation) {
				op.Query.CredentialSets = []dcql.CredentialSetQuery{
					{Options: [][]string{{queryID}}},
					{Options: [][]string{{sdQueryID}}, Required: &optional},
				}
				op.Items = op.Items[1:]
			}},
			{"invalid-optional-not-discarded", false, func(op *frozenCredentialSetOperation) {
				op.Query.CredentialSets = []dcql.CredentialSetQuery{
					{Options: [][]string{{queryID}}},
					{Options: [][]string{{sdQueryID}}, Required: &optional},
				}
				op.Items[1].IssuerID = "did:example:wrong"
			}},
			{"select-mdoc-alternative", true, func(op *frozenCredentialSetOperation) {
				op.Query.CredentialSets = []dcql.CredentialSetQuery{
					{Options: [][]string{{queryID}, {sdQueryID}}},
				}
				op.Items = op.Items[:1]
			}},
			{"select-sd-jwt-alternative", true, func(op *frozenCredentialSetOperation) {
				op.Query.CredentialSets = []dcql.CredentialSetQuery{
					{Options: [][]string{{queryID}, {sdQueryID}}},
				}
				op.Items = op.Items[1:]
			}},
			{"extra-alternative-not-requested", false, func(op *frozenCredentialSetOperation) {
				op.Query.CredentialSets = []dcql.CredentialSetQuery{
					{Options: [][]string{{queryID}, {sdQueryID}}},
				}
			}},
			{"partial-required-option", false, func(op *frozenCredentialSetOperation) {
				op.Query.CredentialSets = []dcql.CredentialSetQuery{
					{Options: [][]string{{queryID, sdQueryID}}},
				}
				op.Items = op.Items[:1]
			}},
			{"unknown-set-query", false, func(op *frozenCredentialSetOperation) {
				op.Query.CredentialSets = []dcql.CredentialSetQuery{
					{Options: [][]string{{queryID, "unknown"}}},
				}
			}},
			{"pin-and-sd-jwt", true, func(op *frozenCredentialSetOperation) {
				op.Items[0].RootsPEM = nil
				op.Items[0].PinsPEM = []string{pinPEM(leaf)}
			}},
			{"wrong-sd-issuer", false, func(op *frozenCredentialSetOperation) { op.Items[1].IssuerID = "did:example:wrong" }},
			{"wrong-sd-key", false, func(op *frozenCredentialSetOperation) { op.Items[1].IssuerJWK = publicJWK(&sdHolder.PublicKey) }},
			{"wrong-sd-vct", false, func(op *frozenCredentialSetOperation) { op.Items[1].VCT = "urn:example:wrong" }},
			{"wrong-sd-holder-policy", false, func(op *frozenCredentialSetOperation) { op.Items[1].HolderAlgorithms = []string{"EdDSA"} }},
			{"sd-trust-source-confusion", false, func(op *frozenCredentialSetOperation) { op.Items[1].RootsPEM = valid.RootsPEM }},
			{"mdoc-trust-source-confusion", false, func(op *frozenCredentialSetOperation) { op.Items[0].IssuerJWK = publicJWK(&sdIssuer.PublicKey) }},
			{"missing-claim", false, func(op *frozenCredentialSetOperation) {
				op.Query.Credentials[1].Claims = []dcql.ClaimsQuery{{Path: dcql.Path{dcql.PathKey("missing")}}}
			}},
			{"swapped-token", false, func(op *frozenCredentialSetOperation) {
				op.Items[0].Token, op.Items[1].Token = op.Items[1].Token, op.Items[0].Token
			}},
			{"wrong-nonce", false, func(op *frozenCredentialSetOperation) { op.Nonce = "wrong" }},
		} {
			t.Run(binding.ResponseMode+"/mixed/"+tc.name, func(t *testing.T) {
				var clone, input, output bytes.Buffer
				if err := writeFrame(bufio.NewWriter(&clone), mixed); err != nil {
					t.Fatal(err)
				}
				var op frozenCredentialSetOperation
				if err := readFrame(&clone, &op); err != nil {
					t.Fatal(err)
				}
				if tc.mutate != nil {
					tc.mutate(&op)
				}
				if err := writeFrame(bufio.NewWriter(&input), op); err != nil {
					t.Fatal(err)
				}
				if err := runFrozenCredentialSetProof(&input, &output); err != nil {
					t.Fatal(err)
				}
				var reply struct {
					Kind string `json:"kind"`
				}
				if err := readFrame(&output, &reply); err != nil {
					t.Fatal(err)
				}
				want := "rejected"
				if tc.accept {
					want = "frozen_credential_set_accepted"
				}
				if reply.Kind != want {
					t.Fatalf("mixed proof response = %q, want %q", reply.Kind, want)
				}
			})
		}
		for _, tc := range []struct {
			name string
			root *x509.Certificate
			pin  *x509.Certificate
		}{
			{"both-match", root, leaf},
			{"only-pin-matches", otherRoot, leaf},
			{"only-root-matches", root, otherLeafWithSameKey},
		} {
			t.Run(binding.ResponseMode+"/mixed-trust/"+tc.name, func(t *testing.T) {
				op := valid
				op.RootsPEM = []string{pinPEM(tc.root)}
				op.PinsPEM = []string{pinPEM(tc.pin)}
				if err := op.verify(); err != nil {
					t.Fatal(err)
				}
			})
		}
		pinned := valid
		pinned.RootsPEM, pinned.PinsPEM = nil, []string{pinPEM(leaf)}
		for _, tc := range []struct {
			name string
			mutate func(*frozenMdocOperation)
		}{
			{"valid", nil},
			{"same-key-different-certificate", func(op *frozenMdocOperation) { op.PinsPEM = []string{pinPEM(otherLeafWithSameKey)} }},
			{"CA-as-pin", func(op *frozenMdocOperation) { op.PinsPEM = []string{pinPEM(root)} }},
			{"invalid-root-with-valid-pin", func(op *frozenMdocOperation) { op.RootsPEM = []string{pinPEM(leaf)} }},
			{"wrong-pin-and-wrong-root", func(op *frozenMdocOperation) {
				op.RootsPEM = []string{pinPEM(otherRoot)}
				op.PinsPEM = []string{pinPEM(otherLeafWithSameKey)}
			}},
			{"malformed-pin", func(op *frozenMdocOperation) { op.PinsPEM = []string{"not a certificate"} }},
			{"wrong-issuer", func(op *frozenMdocOperation) { op.IssuerID = "x509-sha256:wrong" }},
			{"wrong-nonce", func(op *frozenMdocOperation) { op.Nonce = "wrong" }},
		} {
			t.Run(binding.ResponseMode+"/pin/"+tc.name, func(t *testing.T) {
				var clone, input, output bytes.Buffer
				if err := writeFrame(bufio.NewWriter(&clone), pinned); err != nil {
					t.Fatal(err)
				}
				var op frozenMdocOperation
				if err := readFrame(&clone, &op); err != nil {
					t.Fatal(err)
				}
				if tc.mutate != nil {
					tc.mutate(&op)
				}
				if err := writeFrame(bufio.NewWriter(&input), op); err != nil {
					t.Fatal(err)
				}
				if err := runFrozenMdocProof(&input, &output); err != nil {
					t.Fatal(err)
				}
				var reply struct { Kind string `json:"kind"` }
				if err := readFrame(&output, &reply); err != nil {
					t.Fatal(err)
				}
				want := "rejected"
				if tc.mutate == nil {
					want = "frozen_mdoc_accepted"
				}
				if reply.Kind != want {
					t.Fatalf("pin proof response = %q, want %q", reply.Kind, want)
				}
			})
		}
		for _, tc := range []struct {
			name string
			mutate func(*frozenMdocOperation)
		}{
			{"valid", nil},
			{"nonce", func(op *frozenMdocOperation) { op.Nonce = "wrong" }},
			{"client-certificate", func(op *frozenMdocOperation) { op.Binding.ClientCertificate = base64.StdEncoding.EncodeToString(leaf.Raw) }},
			{"issuer", func(op *frozenMdocOperation) { op.IssuerID = "x509-sha256:wrong" }},
			{"root", func(op *frozenMdocOperation) { op.RootsPEM = []string{string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw}))} }},
			{"leaf-in-root-bundle", func(op *frozenMdocOperation) {
				op.RootsPEM[0] += string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw}))
			}},
			{"invalid-pin-with-valid-root", func(op *frozenMdocOperation) { op.PinsPEM = []string{pinPEM(root)} }},
			{"no-trust-source", func(op *frozenMdocOperation) { op.RootsPEM = nil }},
			{"wrong-query", func(op *frozenMdocOperation) { op.QueryID = secondQueryID }},
			{"malformed-root", func(op *frozenMdocOperation) { op.RootsPEM = []string{"not a certificate"} }},
			{"doctype", func(op *frozenMdocOperation) { op.DocType = "other" }},
			{"missing-claim", func(op *frozenMdocOperation) { op.Query.Credentials[0].Claims[0].Path = dcql.Path{dcql.PathKey(namespace), dcql.PathKey("missing")} }},
			{"response-key", func(op *frozenMdocOperation) {
				key := publicJWK(&signer.PublicKey)
				op.Binding.ResponsePublicJWK["x"], op.Binding.ResponsePublicJWK["y"] = key["x"], key["y"]
			}},
			{"handover", func(op *frozenMdocOperation) {
				if dcapi {
					op.Binding.Origin = "https://other.example"
					op.Binding.ExpectedOrigins = []string{op.Binding.Origin}
				} else {
					op.Binding.ResponseURI = "https://verifier.example/other"
				}
			}},
			{"state", func(op *frozenMdocOperation) { op.Binding.ResponseState = "wrong" }},
		} {
			t.Run(binding.ResponseMode+"/"+tc.name, func(t *testing.T) {
				var clone, input, output bytes.Buffer
				if err := writeFrame(bufio.NewWriter(&clone), valid); err != nil {
					t.Fatal(err)
				}
				var op frozenMdocOperation
				if err := readFrame(&clone, &op); err != nil {
					t.Fatal(err)
				}
				if tc.mutate != nil {
					tc.mutate(&op)
				}
				if err := writeFrame(bufio.NewWriter(&input), op); err != nil {
					t.Fatal(err)
				}
				if err := runFrozenMdocProof(&input, &output); err != nil {
					t.Fatal(err)
				}
				var reply struct { Kind string `json:"kind"` }
				if err := readFrame(&output, &reply); err != nil {
					t.Fatal(err)
				}
				want := "rejected"
				if tc.mutate == nil {
					want = "frozen_mdoc_accepted"
				}
				if reply.Kind != want {
					t.Fatalf("proof response = %q, want %q", reply.Kind, want)
				}
			})
		}
	}
}
