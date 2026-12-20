//go:build openbao_live

package pilot

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/idfoundry/oid4vcgo/verifier"
	api "github.com/openbao/openbao/api/v2"
)

// Pass only the disposable workload grant to the acceptance binary. The
// private directory and stdin carry synthetic data, never workflow logs.
func gatewayOpener(t *testing.T, executable string, ref Recipient, scoped *api.Client, ca string, dc bool) func(context.Context, verifier.EncryptedResponse) ([]byte, error) {
	t.Helper()
	dir := t.TempDir()
	check(t, os.WriteFile(filepath.Join(dir, "grant"), []byte(scoped.Token()), 0600))
	return func(ctx context.Context, m verifier.EncryptedResponse) ([]byte, error) {
		ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		data, err := json.Marshal(map[string]any{
			"tenant": ref.Tenant, "flow": ref.Slot, "version": ref.Version,
			"dc": dc, "jwe": m.Compact(),
		})
		if err != nil {
			return nil, err
		}
		cmd := exec.CommandContext(ctx, executable, "--ignored", "--exact", "public_gateway::oid4vcgo::signed_response", "--nocapture")
		cmd.Stdin = bytes.NewReader(data)
		cmd.Stderr = os.Stderr
		cmd.Env = []string{"BAO_ADDR=" + scoped.Address(), "BAO_CACERT=" + ca, "MARTY_TEST_WORK=" + dir,
			"HAIP_FLOW_POSTGRES_TEST_URL=" + os.Getenv("HAIP_FLOW_POSTGRES_TEST_URL")}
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
