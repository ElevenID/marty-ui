// Command issuer is a single-operation credential worker. It possesses no
// signing key, token, listener, tenant selector or authority to sign.
package main

import (
	"bufio"
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"os"

	oid4vci "github.com/idfoundry/oid4vcgo"
	"github.com/idfoundry/oid4vcgo/credential/sdjwtvc"
)

const maxFrame = 4 << 20

var denied = errors.New("credential worker rejected request")

type operation struct {
	IssuerID              string         `json:"issuer_id"`
	VerificationMethodID  string         `json:"verification_method_id"`
	CredentialID          string         `json:"credential_id"`
	VCT                   string         `json:"vct"`
	Subject               *string        `json:"subject"`
	IssuerJWK             map[string]any `json:"issuer_jwk"`
	HolderJWK             map[string]any `json:"holder_jwk"`
	Claims                map[string]any `json:"claims"`
	SelectiveDisclosure   []string       `json:"selective_disclosure"`
	IssuedAt              int64          `json:"issued_at"`
	ExpiresAt             int64          `json:"expires_at"`
	CertificateChain      []string       `json:"certificate_chain"`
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
	key  *ecdsa.PublicKey
	in   io.Reader
	out  *bufio.Writer
	used bool
}

var _ crypto.MessageSigner = (*messageSigner)(nil)

func (s *messageSigner) Public() crypto.PublicKey { return s.key }

// No digest-only signing, and no second signature, even on failure.
func (*messageSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, denied
}

func (s *messageSigner) SignMessage(_ io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	if s.used || opts.HashFunc() != crypto.SHA256 || len(message) == 0 {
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
	sig, err := base64.RawURLEncoding.Strict().DecodeString(response.Signature)
	if err != nil || len(sig) != 64 {
		return nil, denied
	}
	r := new(big.Int).SetBytes(sig[:32])
	v := new(big.Int).SetBytes(sig[32:])
	digest := sha256.Sum256(message)
	if !ecdsa.Verify(s.key, digest[:], r, v) {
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
		op.Subject == nil || *op.Subject == "" || op.HolderJWK == nil {
		return claims, opts, denied
	}
	if _, err := publicOnly(op.HolderJWK); err != nil {
		return claims, opts, denied
	}
	claims = sdjwtvc.Claims{
		VCT: op.VCT, Iss: op.IssuerID, Nbf: &op.IssuedAt, Exp: &op.ExpiresAt,
		CNF: map[string]any{"jwk": op.HolderJWK},
		Additional: map[string]any{"jti": op.CredentialID, "iat": op.IssuedAt, "sub": *op.Subject},
	}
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

func run(in io.Reader, writer io.Writer) error {
	var op operation
	if readFrame(in, &op) != nil {
		return denied
	}
	key, err := publicOnly(op.IssuerJWK)
	pub, ok := key.(*ecdsa.PublicKey)
	if err != nil || !ok || pub.Curve.Params().Name != "P-256" {
		return denied
	}
	claims, opts, err := op.prepare()
	if err != nil {
		return denied
	}
	out := bufio.NewWriter(writer)
	signer := &messageSigner{key: pub, in: in, out: out}
	credential, _, err := sdjwtvc.Issue(signer, oid4vci.ES256, claims, opts)
	if err != nil || !signer.used {
		return denied
	}
	return writeFrame(out, exchange{Kind: "credential", Credential: credential})
}

func main() {
	if run(os.Stdin, os.Stdout) != nil {
		os.Exit(1)
	}
}
