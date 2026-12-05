//go:build integration

package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/testdb"
)

type listeningOutput chan string

func (output listeningOutput) Write(data []byte) (int, error) {
	output <- string(data)
	return len(data), nil
}

func TestManagementStartsWithoutProvidersOrClients(t *testing.T) {
	databaseURL := testdb.Create(t)
	if err := identity.Initialize(t.Context(), databaseURL); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MEMBERID_DATABASE_URL", databaseURL)
	t.Setenv("MEMBERID_PHONE_ENABLED", "false")
	directory := filepath.Join(t.TempDir(), "installation")
	if err := config.Initialize(directory, "https://login.example.invalid", false, false); err != nil {
		t.Fatal(err)
	}
	// A pre-cutover installation can retain the historical field and file.
	retired := config.RandomSecret()
	loaded, err := config.Load(directory)
	if err != nil {
		t.Fatal(err)
	}
	secrets := map[string]string{"protocolKey": loaded.Secrets.ProtocolKey, "providerKey": loaded.Secrets.ProviderKey, "phoneCodeKey": loaded.Secrets.PhoneCodeKey, "managementSecretSha256": config.SecretHash(retired)}
	data, _ := json.Marshal(secrets)
	if err = os.WriteFile(filepath.Join(directory, loaded.SecretsFile), data, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(directory, "management-secret"), []byte(retired), 0600); err != nil {
		t.Fatal(err)
	}
	base, _ := startManagementProcess(t, directory)
	client := &http.Client{Timeout: 5 * time.Second}
	for _, path := range []string{"/healthz", "/v1/organizations", "/api/organizations"} {
		request, _ := http.NewRequest("GET", base+path, nil)
		request.Header.Set("Authorization", "Bearer "+retired)
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != 401 {
			t.Fatalf("%s accepted a retired credential: %d", path, response.StatusCode)
		}

	}
}

func startManagementProcess(t *testing.T, directory string) (string, func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	output := make(listeningOutput, 1)
	finished := make(chan error, 1)
	go func() {
		finished <- run(ctx, []string{"serve-management", "--directory", directory, "--listen", "127.0.0.1:0"}, output, io.Discard)
	}()
	var once sync.Once
	stop := func() {
		once.Do(func() {
			cancel()
			select {
			case err := <-finished:
				if err != nil {
					t.Error(err)
				}
			case <-time.After(15 * time.Second):
				t.Error("management did not stop")
			}
		})
	}
	t.Cleanup(stop)
	var base string
	select {
	case line := <-output:
		base = "http://" + strings.TrimSpace(strings.TrimPrefix(line, "MemberID listening on "))
	case <-time.After(10 * time.Second):
		t.Fatal("management did not start")
	}
	return base, stop
}
