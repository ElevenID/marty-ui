//go:build openbao_live

package pilot

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/cryptosigner"
	oid4vci "github.com/idfoundry/oid4vcgo"
	"github.com/idfoundry/oid4vcgo/dcql"
	"github.com/idfoundry/oid4vcgo/oid4vpmdoc"
	"github.com/idfoundry/oid4vcgo/statuslist"
	"github.com/idfoundry/oid4vcgo/verifier"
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

// Sign the published bytes under a dedicated status key. The HTTPS mirror
// is disposable. The signed subject remains the canonical Marty list URI.
func consumeStatus(t *testing.T, ctx context.Context, keys pilotSigners, ref statuslist.StatusListRef, list statuslist.StatusList) string {
	t.Helper()
	now := time.Now().Unix()
	exp := now + 60
	token, err := statuslist.IssueTokenCWT(keys.status, oid4vci.COSEES256, statuslist.TokenClaims{
		Sub: ref.URI, Iat: now, Exp: &exp, StatusList: list,
	}, nil)
	check(t, err)
	mirror := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", statuslist.CWTTokenMediaType)
		_, _ = w.Write(token)
	}))
	defer mirror.Close()
	fetcher := statuslist.Fetcher{HTTP: mirror.Client(), AllowLoopback: true}
	body, err := fetcher.Fetch(ctx, mirror.URL+"/list", statuslist.CWTTokenMediaType)
	check(t, err)
	opts := statuslist.VerifyOptions{RequireExp: true, MaxAge: time.Minute}
	verify := func(key crypto.PublicKey, reference statuslist.StatusListRef) (statuslist.StatusType, error) {
		state, _, err := statuslist.CheckCWT(body, key, oid4vci.COSEES256, reference, opts)
		return state, err
	}
	if _, err := verify(keys.document.Public(), ref); err == nil {
		t.Fatal("document key accepted for status list")
	}
	other := ref
	other.URI += "/other"
	if _, err := verify(keys.status.Public(), other); err == nil {
		t.Fatal("wrong status list subject accepted")
	}
	state, err := verify(keys.status.Public(), ref)
	check(t, err)
	opts.Now = func() time.Time { return time.Unix(exp+120, 0) }
	if _, err := verify(keys.status.Public(), ref); err == nil {
		t.Fatal("stale status list accepted")
	}
	return strconv.Itoa(int(state))
}

// The test controller owns provisioning and a disposable request signer. Flow
// owns start, query construction, the request bytes and the stored transaction.
func registeredExchange(t *testing.T, signers pilotSigners, admin *api.Client, caFile string, dc bool, walletNonce string, adult, suspendPending bool, workload map[string]string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	const org = pilotTenant
	const origin = "https://verifier.example"
	cert, trust := verifierIdentity(t, signers.request)
	device, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, err)
	issue, issuer, revoked, root, documentKey := prepareLicence(t, signers.document, device)
	anchor := sha256.Sum256(root.Raw)
	data, err := json.Marshal(map[string]any{
		"tenant": org, "dc": dc, "registration": map[string]any{
			"certificate": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})),
			"verifier":    jose.JSONWebKey{Key: cert.PublicKey}, "issuer": jose.JSONWebKey{Key: documentKey},
			"document_ref": documentRef, "request_ref": requestRef,
			"anchor": fmt.Sprintf("%x", anchor), "wallet_nonce": walletNonce,
			"issuer_ca": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw})),
			"adult":     adult, "suspend_pending": suspendPending, "workload": workload,
		}})
	check(t, err)
	dir := t.TempDir()
	grant := filepath.Join(dir, "grant")
	check(t, os.WriteFile(grant, nil, 0600))
	cmd := flowCommand(ctx, os.Getenv("MARTY_TEST_GATEWAY"), dir, admin.Address(), caFile, data)
	// The Signing Keys resolver can inspect only these public records. It
	// receives neither of the controller's signing grants.
	metadata := scopedClient(t, admin, "pilot-metadata", `path "transit/keys/`+documentRef+`" { capabilities=["read"] }
path "transit/keys/`+requestRef+`" { capabilities=["read"] }`)
	tokenFile := filepath.Join(dir, "metadata")
	check(t, os.WriteFile(tokenFile, []byte(metadata.Token()), 0600))
	cmd.Env = append(cmd.Env, "BAO_TOKEN_FILE="+tokenFile, "HAIP_PROFILE_REDIS_URL="+os.Getenv("HAIP_PROFILE_REDIS_URL"))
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
	// Bind the issuance proof and the mDL to the same wallet device key.
	var invitation struct {
		Port uint16
		URI  string
	}
	control := receive(&invitation)
	defer control.Close()
	if invitation.Port == 0 || !strings.HasPrefix(invitation.URI, "openid-credential-offer://?credential_offer=") {
		t.Fatal("expected an inline issuance offer")
	}
	offer, err := new(wallet.Wallet).ResolveCredentialOffer(ctx, invitation.URI)
	check(t, err)
	if offer.CredentialIssuer != "https://issuer.example/org/"+org ||
		len(offer.CredentialConfigurationIDs) != 1 || offer.CredentialConfigurationIDs[0] != mdlType+"#mdoc" ||
		offer.Grants == nil || offer.Grants.PreAuthorizedCode == nil || offer.Grants.AuthorizationCode != nil {
		t.Fatal("unexpected issuer, configuration or grant")
	}
	client := &http.Client{
		Transport: &http.Transport{DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	post := func(path, contentType, body, bearer string) *http.Request {
		endpoint := fmt.Sprintf("http://127.0.0.1:%d/v1/issuance/%s", invitation.Port, path)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(body))
		check(t, err)
		req.Header.Set("Content-Type", contentType)
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		return req
	}
	read := func(resp *http.Response, err error, status int, out any) {
		t.Helper()
		check(t, err)
		defer resp.Body.Close()
		if resp.StatusCode != status {
			t.Fatalf("%s returned %d, expected %d", resp.Request.URL.Path, resp.StatusCode, status)
		}
		check(t, json.NewDecoder(io.LimitReader(resp.Body, 128<<10)).Decode(out))
	}
	form := url.Values{
		"grant_type":          {"urn:ietf:params:oauth:grant-type:pre-authorized_code"},
		"pre-authorized_code": {offer.Grants.PreAuthorizedCode.PreAuthorizedCode},
	}.Encode()
	tokenRequest := func() *http.Request { return post("token", "application/x-www-form-urlencoded", form, "") }
	var token struct {
		Access string `json:"access_token"`
		Type   string `json:"token_type"`
	}
	resp, err := client.Do(tokenRequest())
	read(resp, err, http.StatusOK, &token)
	var reused struct{ Error string }
	resp, err = client.Do(tokenRequest())
	read(resp, err, http.StatusBadRequest, &reused)
	if token.Access == "" || !strings.EqualFold(token.Type, "Bearer") || reused.Error != "invalid_grant" {
		t.Fatal("expected a single-use grant and bearer token")
	}
	var challenge struct {
		Nonce string `json:"c_nonce"`
	}
	resp, err = client.Do(post("nonce", "application/json", "", ""))
	read(resp, err, http.StatusOK, &challenge)
	if challenge.Nonce == "" || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("expected a non-cacheable proof nonce")
	}
	public := jose.JSONWebKey{Key: &device.PublicKey}
	proofOptions := (&jose.SignerOptions{}).WithType("openid4vci-proof+jwt").WithHeader("jwk", public)
	walletSigner, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: device}, proofOptions)
	check(t, err)
	claims, err := json.Marshal(map[string]any{"aud": offer.CredentialIssuer, "nonce": challenge.Nonce, "iat": time.Now().Unix()})
	check(t, err)
	proof, err := walletSigner.Sign(claims)
	check(t, err)
	compactProof, err := proof.CompactSerialize()
	check(t, err)
	credentialBody, err := json.Marshal(map[string]any{
		"proofs":                      map[string][]string{"jwt": {compactProof}},
		"credential_configuration_id": offer.CredentialConfigurationIDs[0],
	})
	check(t, err)
	redeem := func() *http.Request { return post("credential", "application/json", string(credentialBody), token.Access) }
	// The profile was revoked after reservation. Restore it only after
	// proving that the wallet cannot redeem the pending offer.
	expectDenied := func(expected string) {
		t.Helper()
		var blocked struct{ Detail string }
		resp, err := client.Do(redeem())
		read(resp, err, http.StatusServiceUnavailable, &blocked)
		if blocked.Detail != expected {
			t.Fatalf("expected issuer profile denial %q, got %q", expected, blocked.Detail)
		}
	}
	expectDenied("inactive signing grant")
	if suspendPending {
		for _, name := range []string{documentRef, requestRef} {
			_, err := admin.Logical().Write("transit/keys/"+name+"/rotate", map[string]any{})
			check(t, err)
		}
	}
	reply(control, "blocked")
	restart := func() *net.UnixConn {
		t.Helper()
		var retry struct{ Port uint16 }
		conn := receive(&retry)
		if retry.Port == 0 {
			t.Fatal("missing restarted issuer")
		}
		invitation.Port = retry.Port
		return conn
	}
	// An active profile with a different verification method is also denied.
	control = restart()
	expectDenied("Approved issuer binding changed")
	reply(control, "blocked")
	control = restart()
	defer control.Close()
	// Retry the exact proof and nonce against the restarted credential handler.
	first := redeem()
	finished := make(chan struct{})
	var firstResponse *http.Response
	var firstErr error
	go func() {
		firstResponse, firstErr = client.Do(first)
		close(finished)
		if firstErr != nil || firstResponse.StatusCode != http.StatusOK {
			_ = listener.SetDeadline(time.Now())
		}
	}()

	var build struct {
		Holder  jose.JSONWebKey
		Claims  map[string]any
		DocType string
		Ref     string
		Version string
	}
	conn := receive(&build)
	holder, ok := build.Holder.Key.(*ecdsa.PublicKey)
	if build.Ref != documentRef || build.Version != signers.version || !ok || !device.PublicKey.Equal(holder) || build.DocType != mdlType ||
		len(build.Claims) != 2 || build.Claims["age_over_18"] != adult || build.Claims["family_name"] != "Undisclosed" {
		t.Fatal("issuance changed the holder, document type or claims")
	}
	// Replace the disposable sign-only grant only after Marty revalidates
	// the reserved version. The certificate still pins its original public key.
	version, err := strconv.Atoi(build.Version)
	check(t, err)
	spki, err := x509.MarshalPKIXPublicKey(documentKey)
	check(t, err)
	renewed := transitSigner(t, documentWorkload(t, admin, caFile, version), documentRef, version, spki)
	held := issue(renewed, "age_over_18", build.Claims["age_over_18"])
	checkSpent(t, renewed)
	reply(conn, held.Credential)

	// Only present the credential delivered by the committed issuer response.
	<-finished
	type delivery struct {
		Credentials  []struct{ Credential string }
		Notification string `json:"notification_id"`
	}
	var delivered, replay delivery
	read(firstResponse, firstErr, http.StatusOK, &delivered)
	resp, err = client.Do(redeem())
	read(resp, err, http.StatusOK, &replay)
	if len(delivered.Credentials) != 1 || len(replay.Credentials) != 1 ||
		delivered.Credentials[0].Credential != held.Credential || replay.Credentials[0] != delivered.Credentials[0] ||
		delivered.Notification == "" || delivered.Notification != replay.Notification {
		t.Fatal("issuer delivery or retry differs from the signed mDL")
	}
	held.Credential = delivered.Credentials[0].Credential
	reply(control, challenge.Nonce)
	var committed struct {
		Credential   string
		Notification string `json:"notification_id"`
	}
	conn = receive(&committed)
	if committed.Credential != held.Credential || committed.Notification != delivered.Notification {
		t.Fatal("wallet delivery differs from the committed credential")
	}
	reply(conn, "received")

	var original *statuslist.StatusListRef
	readStatus := func() {
		var publication struct {
			Reference statuslist.StatusListRef
			List      statuslist.StatusList
		}
		c := receive(&publication)
		defer c.Close()
		ref := publication.Reference
		if ref.URI == "" || (original != nil && (ref.URI != original.URI || ref.Idx != original.Idx)) {
			t.Fatal("status publication changed its reference")
		}
		original = &ref
		reply(c, consumeStatus(t, ctx, signers, ref, publication.List))
	}
	readStatus()
	var slot string
	conn = receive(&slot)
	if !regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`).MatchString(slot) {
		t.Fatal("expected a registered instance ID")
	}
	ref, scoped := provision(t, admin, verifierMount, slot)
	check(t, os.WriteFile(grant, []byte(scoped.Token()), 0600))
	key, err := ref.ResponseKey(ctx, scoped.Logical())
	check(t, err)
	reply(conn, ref.Version)
	v := walletVerifier(t, slot, cert, signers.request, oid4vci.A256GCM)

	// Sign exactly the input Flow supplied. Never accept a different protected
	// header or return a signed replacement request to the wallet.
	var input struct{ Ref, Version, Payload string }
	conn = receive(&input)
	if input.Ref != requestRef || input.Version != signers.version {
		t.Fatal("unexpected verifier grant")
	}
	encoded, err := base64.RawURLEncoding.DecodeString(input.Payload)
	check(t, err)
	_, payload, ok := strings.Cut(string(encoded), ".")
	if !ok {
		t.Fatal("missing request payload")
	}
	body, err := base64.RawURLEncoding.DecodeString(payload)
	check(t, err)
	opts := (&jose.SignerOptions{}).WithType("oauth-authz-req+jwt").WithHeader("x5c", []string{base64.StdEncoding.EncodeToString(cert.Raw)})
	signing, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: cryptosigner.Opaque(signers.request)}, opts)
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

	// Construct the verifier handovers before the wallet sees the request.
	// Only the origin differs in the negative control.
	if dc {
		var binding struct {
			Nonce  string
			Origin string
			Key    jose.JSONWebKey
		}
		conn = receive(&binding)
		thumb, err := binding.Key.Thumbprint(crypto.SHA256)
		check(t, err)
		published := jose.JSONWebKey{Key: key.point}
		want, err := published.Thumbprint(crypto.SHA256)
		check(t, err)
		if !binding.Key.IsPublic() || !bytes.Equal(thumb, want) || binding.Origin != origin {
			t.Fatal("unexpected DC API verifier binding")
		}
		transcript := func(site string) string {
			raw, err := oid4vpmdoc.BuildDCAPISessionTranscriptBytes(oid4vpmdoc.DCAPIHandoverParams{
				Origin: site, Nonce: binding.Nonce, ResponseEncryptionJWKThumbprint: thumb,
			})
			check(t, err)
			// Policy expects SessionTranscript, not the outer SessionTranscriptBytes.
			var tag cbor.Tag
			check(t, cbor.Unmarshal(raw, &tag))
			inner, ok := tag.Content.([]byte)
			if tag.Number != 24 || !ok || len(inner) == 0 {
				t.Fatal("invalid CBOR handover envelope")
			}
			return base64.RawURLEncoding.EncodeToString(inner)
		}
		pair, err := json.Marshal([]string{transcript(origin), transcript("https://other.example")})
		check(t, err)
		reply(conn, string(pair))
	}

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
	if suspendPending {
		reply(conn, compact)
		check(t, <-done)
		return
	}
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
		// Revoked signer, unavailable status owner, then active status.
		plain, err := probe.receive(ctx, listener, m, 3)
		if err != nil {
			return nil, err
		}
		readStatus() // suspended
		readStatus() // revoked
		return plain, <-done
	}
	_, err = source.Parse(ctx, v, frozen.Query, compact)
	check(t, err)
}
