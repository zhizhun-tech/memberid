package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/console"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

func idHandoff(ctx context.Context, databaseURL, action string, args []string, stdout io.Writer) error {
	var directory, manifest, digest, request, mapping, stage string
	flags := map[string]*string{"--directory": &directory, "--manifest": &manifest, "--manifest-sha256": &digest}
	usage := "usage: memberid database id-migration-plan " + action + " --directory PATH --manifest FILE --manifest-sha256 DIGEST"
	if action == "export" || action == "verify-export" {
		flags["--request"] = &request
		flags["--mapping-file"] = &mapping
		usage += " --request FILE --mapping-file FILE"
	} else {
		flags["--stage-directory"] = &stage
		usage += " --stage-directory PATH"
	}
	for len(args) > 0 {
		ptr := flags[args[0]]
		if ptr == nil || *ptr != "" || len(args) < 2 || args[1] == "" || strings.HasPrefix(args[1], "--") {
			return errors.New(usage)
		}
		*ptr = args[1]
		args = args[2:]
	}
	for _, ptr := range flags {
		if *ptr == "" {
			return errors.New(usage)
		}
	}

	data, err := os.ReadFile(manifest)
	if err != nil || idDigest(data) != digest {
		return errors.New("cannot read the reviewed manifest or SHA-256 mismatch")
	}
	summary := struct {
		Manifest string `json:"manifestSha256"`
		Mapping  string `json:"mappingSha256,omitempty"`
		Accounts int    `json:"accounts"`
	}{Manifest: digest}
	if stage != "" {
		if err := idConfigFiles(ctx, databaseURL, directory, stage, data, action == "verify-config"); err != nil {
			return err
		}
	} else {
		installation, err := idManifestInstallation(directory)
		if err != nil {
			return err
		}
		var req identity.IDExportRequest
		if err := readIDRequest(request, &req); err != nil {
			return errors.New("cannot read the ID export request or invalid request fields")
		}
		export, err := identity.ExportIDMapping(ctx, databaseURL, installation, data, req)
		if err != nil {
			return errors.New("could not verify manifest and requested links, client or API policy")
		}
		encoded, err := idHandoffFile(mapping, export, action == "verify-export")
		if err != nil {
			return err
		}
		summary.Accounts = len(export.Accounts)
		summary.Mapping = idDigest(encoded)
	}
	return json.NewEncoder(stdout).Encode(summary)
}

// A repeated selector could silently redirect a reviewed export or drop
// accounts. Require unique field names even with encoding/json's case folding.
func readIDRequest(path string, req *identity.IDExportRequest) error {
	var raw json.RawMessage
	if err := config.ReadJSON(path, &raw); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if token, err := dec.Token(); err != nil || token != json.Delim('{') {
		return errors.New("expected request object")
	}
	seen := map[string]bool{}
	for dec.More() {
		token, err := dec.Token()
		if err != nil {
			return err
		}
		field := strings.ToLower(token.(string))
		if seen[field] {
			return errors.New("duplicate request field")
		}
		seen[field] = true
		if err := dec.Decode(new(json.RawMessage)); err != nil {
			return err
		}
	}
	strict := json.NewDecoder(bytes.NewReader(raw))
	strict.DisallowUnknownFields()
	return strict.Decode(req)
}

func idDigest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// Rebuild from the verified snapshot on every check. Never trust the
// recipient's copy to select its own accounts, scopes or target IDs.
func idHandoffFile(file string, value any, verify bool) ([]byte, error) {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return nil, err
	}
	data = append(data, '\n')
	if verify {
		found, err := os.ReadFile(file)
		if err != nil || !bytes.Equal(data, found) {
			return nil, errors.New("missing, changed or incomplete handoff file")
		}
	} else if err := config.WriteExclusive(file, data); err != nil {
		return nil, errors.New("cannot create a new protected handoff file")
	}
	return data, nil
}

func idConfigFiles(ctx context.Context, databaseURL, directory, stage string, data []byte, verify bool) error {
	loaded, err := config.Load(directory)
	if err != nil {
		return errors.New("invalid installation settings, signing keys or credentials")
	}
	client, secret, err := consoleConfiguration(directory)
	if err != nil || secret == "" {
		return errors.New("missing or invalid console settings or credential")
	}
	origin, err := identity.ParseExactURL(client.Origin, loaded.IssuerValidation.AllowLoopbackHTTP)
	if err != nil || origin.Path != "" || origin.RawQuery != "" || origin.ForceQuery {
		return errors.New("invalid console callback origin")
	}
	if client.IssuerCAFile != "" {
		pem, err := os.ReadFile(client.IssuerCAFile)
		if err != nil || !x509.NewCertPool().AppendCertsFromPEM(pem) {
			return errors.New("invalid console issuer CA")
		}
	}
	key, err := base64.StdEncoding.DecodeString(loaded.Secrets.ProtocolKey)
	if err != nil {
		return errors.New("invalid protocol key")
	}
	installation := identity.IDManifestInstallation{
		Issuer: loaded.Issuer, ProtocolKey: key,
		Console: &identity.ConsoleReference{ClientID: client.ClientID, Origin: client.Origin},
	}
	target, err := identity.PlannedConsoleID(ctx, databaseURL, installation, data, config.SecretHash(secret))
	if err != nil {
		if errors.Is(err, identity.ErrConsoleCredentialMismatch) || errors.Is(err, identity.ErrConsoleRegistrationMismatch) {
			return err
		}
		return errors.New("cannot verify the reviewed manifest for this installation")
	}
	return stageIDSettings(loaded.Installation, client, stage, target, verify)
}

func stageIDSettings(installation config.Installation, client console.Settings, stage, target string, verify bool) error {
	if client.IssuerCAFile != "" {
		client.IssuerCAFile = filepath.Base(client.IssuerCAFile)
	}
	client.ClientID = target

	// Stage settings only. Keep key material in the operator's protected
	// installation and require a new destination even after a partial write.
	if !verify {
		if err := os.Mkdir(stage, 0700); err != nil {
			return errors.New("stage requires a new directory under a private parent")
		}
	}
	if _, err := idHandoffFile(filepath.Join(stage, "memberid.json"), installation, verify); err != nil {
		return err
	}
	_, err := idHandoffFile(filepath.Join(stage, "console.json"), client, verify)
	return err
}
