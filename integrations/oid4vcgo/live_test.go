//go:build openbao_live

package pilot

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	api "github.com/openbao/openbao/api/v2"
)

func start(t *testing.T) (*api.Client, func()) {
	t.Helper()
	dir := t.TempDir()
	exe, err := os.Executable()
	check(t, err)
	listen, err := net.Listen("tcp4", "127.0.0.1:0")
	check(t, err)
	addr := listen.Addr().String()
	check(t, listen.Close())
	root := rand.Text()
	ctx, cancel := context.WithCancel(t.Context())
	cmd := exec.CommandContext(ctx, "bao", "server", "-dev", "-dev-plugin-init=false", "-dev-tls", "-dev-no-store-token",
		"-dev-listen-address="+addr, "-dev-tls-cert-dir="+dir, "-dev-plugin-dir="+filepath.Join(filepath.Dir(exe), "plugins"))
	cmd.Env = []string{"HOME=" + dir, "BAO_DEV_ROOT_TOKEN_ID=" + root}
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	stop := func() { cancel(); <-done }
	t.Cleanup(stop)
	ca := filepath.Join(dir, "vault-ca.pem")
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); {
		select {
		case <-done:
			t.Fatal("disposable OpenBao exited before startup")
		case <-time.After(100 * time.Millisecond):
		}
		if _, err := os.Stat(ca); err != nil {
			continue
		}
		cfg := api.DefaultConfig()
		cfg.Address, cfg.MaxRetries, cfg.Timeout, cfg.DisableRedirects = "https://"+addr, 0, 3*time.Second, true
		check(t, cfg.ConfigureTLS(&api.TLSConfig{CACert: ca}))
		admin, err := api.NewClient(cfg)
		check(t, err)
		admin.SetToken(root)
		if h, err := admin.Sys().Health(); err == nil && h.Initialized && !h.Sealed {
			binary, err := os.ReadFile(filepath.Join(filepath.Dir(exe), "plugins", "marty"))
			check(t, err)
			_, err = admin.Logical().Write("sys/plugins/catalog/secret/marty", map[string]any{"command": "marty", "sha256": fmt.Sprintf("%x", sha256.Sum256(binary))})
			check(t, err)
			check(t, admin.Sys().Mount("oid4vci", &api.MountInput{Type: "marty"}))
			return admin, stop
		}
	}
	t.Fatal("disposable OpenBao failed to become ready")
	return nil, nil
}

func provision(t *testing.T, admin *api.Client, slot string) (Recipient, *api.Client) {
	t.Helper()
	const tenant = "org_a"
	keyPath := issuerMount + "keys/" + tenant + "/" + slot
	key, err := admin.Logical().Write(keyPath, map[string]any{})
	check(t, err)
	version, ok := key.Data["version"].(string)
	if !ok || !keyVersion.MatchString(version) || key.Data["private_key"] != nil {
		t.Fatal("invalid public key reference")
	}
	acl := `path "` + keyPath + "/versions/" + version + `" { capabilities=["read"] }
path "` + issuerMount + "decrypt/" + tenant + "/" + slot + "/" + version + `" { capabilities=["update"] }`
	check(t, admin.Sys().PutPolicy(slot, acl))
	auth, err := admin.Auth().Token().Create(&api.TokenCreateRequest{Policies: []string{slot}, NoDefaultPolicy: true, TTL: "2m"})
	check(t, err)
	client, err := admin.Clone()
	check(t, err)
	client.SetToken(auth.Auth.ClientToken)
	return Recipient{Tenant: tenant, Slot: slot, Version: version}, client
}

func TestLiveRecipient(t *testing.T) {
	admin, stop := start(t)
	ref, client := provision(t, admin, "first")
	cfg, err := ref.Encryption(t.Context(), client.Logical())
	check(t, err)
	iss, compact := exercise(t, cfg)
	latencies := make([]time.Duration, 40)
	for i := range latencies {
		start := time.Now()
		_, err := iss.ParseCredentialRequestContext(t.Context(), compact, "application/jwt")
		check(t, err)
		latencies[i] = time.Since(start)
	}
	slices.Sort(latencies)
	t.Logf("40 sequential loopback credential parses including remote decryption: p50=%s p95=%s", latencies[19], latencies[37])
	denied := func(path string, body map[string]any) {
		t.Helper()
		_, err := client.Logical().Write(path, body)
		var response *api.ResponseError
		if !errors.As(err, &response) || response.StatusCode != 403 {
			t.Fatal("expected OpenBao policy denial")
		}
	}
	denied(issuerMount+"keys/org_a/first", map[string]any{})
	for _, path := range []string{issuerMount + "decrypt/org_b/first/", issuerMount + "decrypt/org_a/other/", "didcomm/haip/decrypt/org_a/first/"} {
		denied(path+ref.Version, map[string]any{"jwe": string(compact)})
	}
	// Rotation is a new slot and token. The old configuration remains
	// independently usable until its grant is retired.
	next, nextClient := provision(t, admin, "second")
	nextCfg, err := next.Encryption(t.Context(), nextClient.Logical())
	check(t, err)
	rotated, fresh := exercise(t, nextCfg)
	if next.Version == ref.Version {
		t.Fatal("rotation reused a key")
	}
	rejected(t, t.Context(), rotated, compact)
	rejected(t, t.Context(), iss, fresh)
	other := ref
	other.Tenant = "org_b"
	for _, wrong := range []Recipient{other, next} {
		if _, err := wrong.Encryption(t.Context(), client.Logical()); err == nil {
			t.Fatal("cross-scope key read")
		}
	}
	if _, err := iss.ParseCredentialRequestContext(t.Context(), compact, "application/jwt"); err != nil {
		t.Fatal("original version retired too early")
	}
	check(t, admin.Sys().PutPolicy(ref.Slot, `path "oid4vci/*" { capabilities=["deny"] }`))
	rejected(t, t.Context(), iss, compact)
	if _, err := rotated.ParseCredentialRequestContext(t.Context(), fresh, "application/jwt"); err != nil {
		t.Fatal("rotated recipient unavailable")
	}
	stop()
	rejected(t, t.Context(), rotated, fresh)
}
