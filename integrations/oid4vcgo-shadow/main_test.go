package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"
)

func TestPublishedDiscovery(t *testing.T) {
	// Keep the complete Marty wire fixture, including non-pilot formats.
	b, err := os.ReadFile("../../contracts/issuance-static-discovery.json")
	if err != nil {
		t.Fatal(err)
	}
	var contract struct {
		Cases []struct {
			Path string          `json:"path"`
			Body json.RawMessage `json:"body"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(b, &contract); err != nil {
		t.Fatal(err)
	}
	for _, c := range contract.Cases {
		if c.Path == "/.well-known/openid-credential-issuer" {
			if got := compare([]byte(`["issuer",` + string(c.Body) + `]`)); got != "issuer_changed_mixed" {
				t.Fatal(got)
			}
			// v0.104.0 drops only the W3C definitions here. A second
			// difference must not hide behind that known mismatch.
			var doc map[string]any
			if err := json.Unmarshal(c.Body, &doc); err != nil {
				t.Fatal(err)
			}
			configs := doc["credential_configurations_supported"].(map[string]any)
			for _, id := range []string{"default", "default#ldp-vc"} {
				delete(configs[id].(map[string]any), "credential_definition")
			}
			line, err := json.Marshal([]any{"issuer", doc})
			if err != nil {
				t.Fatal(err)
			}
			if got := compare(line); got != "issuer_match_mixed" {
				t.Fatal(got)
			}
			return
		}
	}
	t.Fatal("missing root discovery example")
}

func TestObservation(t *testing.T) {
	for _, test := range []struct{ in, want string }{
		{`["issuer",{"credential_issuer":"https://org.example","credential_endpoint":"https://org.example/credential","credential_configurations_supported":{"member":{"format":"dc+sd-jwt","vct":"urn:member"}}}]`, "issuer_match"},
		{`["issuer",{"credential_issuer":"https://org.example","credential_endpoint":"https://org.example/credential","credential_configurations_supported":{"member":{"format":"dc+sd-jwt","vct":"urn:member","custom":true}}}]`, "issuer_changed"},
		{`["issuer",{"credential_issuer":"https://org.example","credential_endpoint":"https://org.example/credential","credential_configurations_supported":{"mdl":{"format":"mso_mdoc","credential_metadata":{"claims":[{"path":["family_name"]}]}}}}]`, "issuer_decode_error"},
		{`["dcql",{"credentials":[{"id":"mdl","format":"mso_mdoc","meta":{"doctype_value":"org.iso.18013.5.1.mDL"},"multiple":false}]}]`, "dcql_changed"},
		{`["issuer",{"credential_issuer":"private"}]`, "issuer_decode_error"},
		{`["dcql",{"credentials":[{"id":"member","format":"dc+sd-jwt","meta":{"vct_values":["https://credentials.example/member"]},"claims":[{"path":["given_name"]}]}]}]`, "dcql_match"},
		{`["dcql",{"credentials":[{"id":"mdl","format":"mso_mdoc","meta":{"doctype_value":"org.iso.18013.5.1.mDL"},"claims":[{"path":["org.iso.18013.5.1","age_over_18"]}]}]}]`, "dcql_match"},
		{`["dcql",{"credentials":[{"id":"private","format":"mso_mdoc","meta":{}}]}]`, "dcql_invalid"},
		{`["dcql",{"credentials":[{"id":"badge","format":"jwt_vc_json"}]}]`, "dcql_out_of_scope"},
		{`["dcql","private"]`, "dcql_decode_error"},
		{`["private",{}]`, "invalid_frame"},
	} {
		var out bytes.Buffer
		if !observe(strings.NewReader(test.in+"\n"), &out) || out.String() != "oid4vcgo_shadow "+test.want+"\n" {
			t.Errorf("expected %s, got %q", test.want, out.String())
		}
	}
}

func TestLimit(t *testing.T) {
	if observe(strings.NewReader(strings.Repeat("x", 32*1024+1)+"\n"), io.Discard) {
		t.Fatal("oversize frame accepted")
	}
}

func TestWireComparison(t *testing.T) {
	if !roundTrips(json.RawMessage(`{ "a":1,"b":true }`), json.RawMessage(`{"b":true,"a":1}`)) {
		t.Fatal("whitespace or object order counted as a difference")
	}
	for _, pair := range [][2]string{
		{"9007199254740993", "9007199254740992"},
		{`{"attestation":{}}`, `{}`},
		{`{"attestation":null}`, `{}`},
		{`["namespace","element"]`, `["element","namespace"]`},
	} {
		if roundTrips(json.RawMessage(pair[0]), json.RawMessage(pair[1])) {
			t.Fatal("lost a wire difference")
		}
	}
}
