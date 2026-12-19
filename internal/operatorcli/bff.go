package operatorcli

import (
	"encoding/json"
	"errors"
	"os"

	"github.com/spf13/cobra"
	"github.com/zhizhun-tech/memberid/internal/portalstore"
	"github.com/zhizhun-tech/memberid/internal/recovery"
)

func bffCommand(version string) *cobra.Command {
	root := group("bff", "Manage the independent Admin Portal BFF database")
	for _, action := range []struct{ name, help string }{
		{"init", "Initialize a new BFF database and generate its key"},
		{"check", "Check schema, runtime grants and settings as the BFF login"},
		{"backup", "Back up the BFF database and protected directory"},
		{"backup-check", "Verify a BFF recovery set offline with the matching version"},
		{"recover", "Restore a verified BFF backup to a new database and directory"},
		{"upgrade", "Apply pending forward migrations after a verified backup"},
	} {
		var directory, backup, role, core, source string
		var separate, quiet bool
		c := &cobra.Command{Use: action.name, Short: action.help, Args: cobra.NoArgs}
		flags := c.Flags()
		if action.name != "backup-check" {
			flags.StringVar(&directory, "directory", "", "protected BFF directory (new for init and recover)")
			_ = c.MarkFlagRequired("directory")
		}
		switch action.name {
		case "init":
			flags.StringVar(&role, "runtime-role", "", "dedicated BFF runtime database login")
			flags.StringVar(&core, "core-database", "", "name of core database on the same PostgreSQL cluster")
			flags.BoolVar(&separate, "separate-cluster", false, "the core database is on another PostgreSQL cluster")
		case "check":
		default:
			flags.StringVar(&backup, "backup-directory", "", "protected BFF backup directory")
			_ = c.MarkFlagRequired("backup-directory")
			if action.name != "backup-check" {
				flags.BoolVar(&quiet, "maintenance-confirmed", false, "all BFF replicas and other writers are stopped")
			}
			if action.name == "upgrade" {
				flags.StringVar(&source, "source-version", "", "exact installed version for recovery before applying a migration")
			}
		}
		c.RunE = func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			dsn := os.Getenv("MEMBERID_BFF_DATABASE_URL")
			result := portalstore.Result{Version: portalstore.SchemaVersion()}
			var err error
			switch action.name {
			case "init":
				if (core != "") == separate {
					return errors.New("provide --core-database or --separate-cluster")
				}
				err = portalstore.Initialize(ctx, dsn, directory, role, core)
			case "check":
				var store *portalstore.Store
				store, err = portalstore.Open(ctx, dsn, directory)
				if err == nil {
					store.Close()
				}
			case "backup-check":
				result, err = recovery.VerifyPortal(backup, version)
			default:
				if !quiet || backup == "" || directory == "" {
					return errors.New("provide --directory, --backup-directory and --maintenance-confirmed")
				}
				if action.name == "recover" {
					result, err = recovery.RestorePortal(ctx, dsn, backup, directory, version)
				} else {
					if action.name == "backup" {
						source = version
					}
					result, err = portalstore.Maintain(ctx, dsn, directory, action.name == "upgrade", func(snapshot string, schema int) (portalstore.Receipt, error) {
						if source == "" {
							return portalstore.Receipt{}, errors.New("provide --source-version for the pre-upgrade backup")
						}
						return recovery.CreatePortal(ctx, dsn, directory, backup, source, snapshot, schema)
					})
				}
			}
			if err != nil {
				return err
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(result)
		}
		root.AddCommand(c)
	}
	return root
}
