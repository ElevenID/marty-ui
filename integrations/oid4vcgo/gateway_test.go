//go:build openbao_live

package pilot

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/idfoundry/oid4vcgo/certrevocation"
	"github.com/idfoundry/oid4vcgo/dcql"
	"github.com/idfoundry/oid4vcgo/verifier"
	api "github.com/openbao/openbao/api/v2"
)

func flowCommand(ctx context.Context, executable, dir, address, ca string, data []byte) *exec.Cmd {
	cmd := exec.CommandContext(ctx, executable, "--ignored", "--exact", "public_gateway::oid4vcgo::signed_response", "--nocapture")
	cmd.Stdin = bytes.NewReader(data)
	cmd.Stderr = os.Stderr
	cmd.Env = []string{"BAO_ADDR=" + address, "BAO_CACERT=" + ca, "MARTY_TEST_WORK=" + dir,
		"HAIP_FLOW_POSTGRES_TEST_URL=" + os.Getenv("HAIP_FLOW_POSTGRES_TEST_URL")}
	return cmd
}

// Pass only the disposable workload grant to the acceptance binary. The
// private directory and stdin carry synthetic data, never workflow logs.
func gatewayOpener(t *testing.T, executable string, ref Recipient, scoped *api.Client, ca string, dc bool, probe *decisionProbe) func(context.Context, verifier.EncryptedResponse) ([]byte, error) {
	t.Helper()
	dir := t.TempDir()
	check(t, os.WriteFile(filepath.Join(dir, "grant"), []byte(scoped.Token()), 0600))
	return func(ctx context.Context, m verifier.EncryptedResponse) ([]byte, error) {
		ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		data, err := json.Marshal(map[string]any{
			"tenant": ref.Tenant, "flow": ref.Slot, "version": ref.Version,
			"dc": dc, "jwe": m.Compact(), "probe": probe,
		})
		if err != nil {
			return nil, err
		}
		cmd := flowCommand(ctx, executable, dir, scoped.Address(), ca, data)
		if probe != nil {
			return probe.run(ctx, cmd, dir, m)
		}
		if err := cmd.Run(); err != nil {
			return nil, err
		}
		plain, err := os.ReadFile(filepath.Join(dir, "response"))
		if err != nil || len(plain) != len(m.Ciphertext) {
			clear(plain)
			return nil, errRecipient
		}
		return plain, nil
	}
}

// Only the trusted request snapshot crosses into the disposable Flow fixture.
// Its policy evaluates the authenticated boolean. No decision comes from Go.
type decisionProbe struct {
	Nonce  string
	Client string
	Query  dcql.Query
	Anchor string

	key      *ResponseKey
	verifier *verifier.Verifier
	request  verifier.VerifyResponseRequest
	revoked  verifier.X5ChainIssuerKeyResolver
	state    string
	expected bool
}

// Return only a verified disclosure to the waiting policy adapter. Require an
// actual failed verification under a revoked signing certificate first.
func (p *decisionProbe) verify(ctx context.Context, m verifier.EncryptedResponse, plain []byte, reject bool) (*bool, error) {
	source := *p.key
	source.open = func(_ context.Context, input verifier.EncryptedResponse) ([]byte, error) {
		if input.Compact() != m.Compact() || len(plain) != len(input.Ciphertext) {
			return nil, errRecipient
		}
		return bytes.Clone(plain), nil
	}
	req := p.request
	var err error
	req.Response, err = source.Parse(ctx, p.verifier, p.Query, m.Compact())
	if err != nil || req.Response.State != p.state {
		return nil, errRecipient
	}
	if reject {
		req.MdocIssuerKeys = p.revoked
	}
	result, err := p.verifier.VerifyResponse(ctx, req)
	if reject && errors.Is(err, certrevocation.ErrRevoked) {
		return nil, nil
	}
	if err != nil || reject || len(result.Credentials) != 1 || len(result.Discarded) != 0 {
		return nil, errRecipient
	}
	c := result.Credentials[0]
	shown, ok := c.Claims[mdlNamespace].(map[string]any)
	age, valid := shown["age_over_18"].(bool)
	if !ok || !valid || len(c.Claims) != 1 || len(shown) != 1 || c.CredentialQueryID != p.Query.Credentials[0].ID ||
		c.Format != "mso_mdoc" || len(c.IssuerAnchor) == 0 || fmt.Sprintf("%x", sha256.Sum256(c.IssuerAnchor)) != p.Anchor {
		return nil, errRecipient
	}
	return &age, nil
}

func (p *decisionProbe) run(ctx context.Context, cmd *exec.Cmd, dir string, m verifier.EncryptedResponse) ([]byte, error) {
	listener, done, err := startFlow(cmd, dir)
	if err != nil {
		return nil, err
	}
	defer listener.Close()
	plain, err := p.receive(ctx, listener, m, 3)
	if err != nil {
		return nil, err
	}
	return plain, <-done
}

func startFlow(cmd *exec.Cmd, dir string) (*net.UnixListener, <-chan error, error) {
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(dir, "verify.sock"), Net: "unix"})
	if err != nil {
		return nil, nil, err
	}

	if err := cmd.Start(); err != nil {
		listener.Close()
		return nil, nil, err
	}
	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
		listener.Close()
	}()
	return listener, done, nil
}

func (p *decisionProbe) receive(ctx context.Context, listener *net.UnixListener, m verifier.EncryptedResponse, attempts int) ([]byte, error) {
	var plain []byte
	// The callback-enabled fixture also exercises an occupied outbox.
	for i := range attempts {
		reject := i == 0
		conn, err := listener.AcceptUnix()
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		deadline, _ := ctx.Deadline()
		if err := conn.SetDeadline(deadline); err != nil {
			return nil, err
		}
		plain, err = io.ReadAll(io.LimitReader(conn, 1<<20+1))
		if err != nil || len(plain) > 1<<20 {
			return nil, errRecipient
		}
		age, err := p.verify(ctx, m, plain, reject)
		if err != nil {
			return nil, err
		}
		if err := json.NewEncoder(conn).Encode(age); err != nil {
			return nil, err
		}
		conn.Close()
		if !reject && (age == nil || *age != p.expected) {
			return nil, errRecipient
		}
	}
	return plain, nil
}
