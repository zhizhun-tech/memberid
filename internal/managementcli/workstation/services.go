package workstation

import (
	"context"
	"io"

	"github.com/google/uuid"
	"github.com/spf13/cobra"

	api "github.com/zhizhun-tech/memberid/internal/contracts/generated/management"
)

func (run *invocation) services(root *cobra.Command, ctx context.Context, out io.Writer) {
	var org, subject, name, key string
	services := &cobra.Command{Use: "service", Short: "Review service identities and create Service Accounts"}
	services.PersistentFlags().StringVar(&org, "organization", "", "consuming organization ID")
	inspect := &cobra.Command{Use: "inspect", Short: "Show local service routes, permissions and recent issuance", Args: cobra.NoArgs, PreRunE: run.connect, RunE: func(*cobra.Command, []string) error {
		if !validID(org) || !validID(subject) {
			return errService
		}
		r, err := run.sdk.GetServiceActivityWithResponse(ctx, org, subject, nil)
		if err != nil {
			return requestError(err)
		}
		return respond(out, r.HTTPResponse, r.Body)
	}}
	inspect.Flags().StringVar(&subject, "subject", "", "Application Identity or Service Account ID")
	create := &cobra.Command{Use: "create", Short: "Create a Service Account without credentials or grants", Args: cobra.NoArgs, PreRunE: run.connect, RunE: func(*cobra.Command, []string) error {
		id, err := uuid.Parse(key)
		if !validID(org) || !validID(key) || err != nil || name == "" {
			return errService
		}
		r, err := run.sdk.CreateServiceAccountWithResponse(ctx, org, nil, api.CreateServiceAccount{CreationKey: id, DisplayName: name})
		if err != nil {
			return requestError(err)
		}
		return respond(out, r.HTTPResponse, r.Body)
	}}
	create.Flags().StringVar(&name, "name", "", "Service Account display name")
	create.Flags().StringVar(&key, "creation-key", "", "stable UUIDv4 for this creation request")
	services.AddCommand(inspect, create)
	root.AddCommand(services)
}
