package operatorcli

import (
	"encoding/json"
	"errors"
	"os"
	"reflect"

	"github.com/spf13/cobra"
	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

func reviewDirectoryUpgrade(path string) func(identity.DirectoryPreflight) error {
	return func(actual identity.DirectoryPreflight) error {
		if path != "" {
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			var reviewed identity.DirectoryPreflight
			if json.Unmarshal(data, &reviewed) != nil || !reflect.DeepEqual(reviewed, actual) {
				return errors.New("directory inventory differs from the reviewed preflight, rerun database directory-preflight and review the changes")
			}
		}
		// Remove this staging guard with the administrator resolution CLI (#617).
		for _, pair := range actual.Pairs {
			if pair.NeedsReview() {
				return errors.New("upgrade paused until directory migration review is available in the management CLI, keep the current installation and run database directory-preflight")
			}
		}
		return nil
	}
}

func directoryPreflight() *cobra.Command {
	var directory string
	cmd := &cobra.Command{
		Use: "directory-preflight", Short: "Inspect directory grants and SCIM audience reservations without writing", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if directory == "" {
				return errors.New("provide --directory")
			}
			installation, err := config.ReadInstallation(directory)
			if err != nil {
				return err
			}
			if err := installation.Validate(); err != nil {
				return err
			}
			report, err := identity.InspectDirectory(cmd.Context(), os.Getenv("MEMBERID_DATABASE_URL"), installation.Issuer)
			if err != nil {
				return err
			}
			if err := json.NewEncoder(cmd.OutOrStdout()).Encode(report); err != nil {
				return err
			}
			if report.APIReserved || report.EvidenceReserved {
				return errors.New("SCIM audience already reserved, resolve the installation-wide conflict before enabling SCIM")
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&directory, "directory", "", "installation directory containing memberid.json")
	return cmd
}
