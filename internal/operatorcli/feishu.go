package operatorcli

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/feishu"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

func reconcileFeishu(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("feishu reconcile", flag.ContinueOnError)
	flags.SetOutput(stderr)
	directory := flags.String("directory", "", "protected installation directory")
	organizationID := flags.String("organization", "", "MemberID organization identifier")
	providerID := flags.String("provider", "", "Feishu application provider ID")
	if err := flags.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() != 0 || *directory == "" || !identity.ValidID(*organizationID, identity.OrganizationKind) || *providerID == "" {
		return errors.New("feishu reconcile requires --directory, --organization and --provider")
	}
	loaded, err := config.Load(*directory)
	if err != nil {
		return err
	}
	store, err := identity.Open(ctx, os.Getenv("MEMBERID_DATABASE_URL"))
	if err != nil {
		return err
	}
	defer store.Close()
	key, err := base64.StdEncoding.DecodeString(loaded.Secrets.ProviderKey)
	if err != nil {
		return err
	}

	apps, err := identity.NewFeishuApplications(store, key, feishu.New())
	if err != nil {
		return err
	}
	result, err := apps.ReconcileSource(ctx, *organizationID, *providerID)
	if e := json.NewEncoder(stdout).Encode(result); e != nil {
		return e
	}
	return err
}
