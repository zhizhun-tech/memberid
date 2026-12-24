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
	services.AddCommand(inspect, create, run.continuing(ctx, out, &org))
	root.AddCommand(services)
}

func (run *invocation) continuing(ctx context.Context, out io.Writer, org *string) *cobra.Command {
	cmd := &cobra.Command{Use: "continuing", Short: "Manage continuing delegation policies"}
	list := &cobra.Command{Use: "list", Short: "Review policies and outstanding approvals", Args: cobra.NoArgs, PreRunE: run.connect, RunE: func(*cobra.Command, []string) error {
		if !validID(*org) {
			return errService
		}
		r, err := run.sdk.ListContinuingPoliciesWithResponse(ctx, *org, nil)
		if err != nil {
			return requestError(err)
		}
		return respond(out, r.HTTPResponse, r.Body)
	}}
	cmd.AddCommand(list)
	for _, operation := range []string{"propose", "approve", "narrow", "withdraw"} {
		var policy, client, use, binding, resource string
		var permissions, presentations []string
		var days int
		var revision int64
		action := &cobra.Command{Use: operation, Short: operation + " a continuing delegation policy", Args: cobra.NoArgs, PreRunE: run.connect, RunE: func(command *cobra.Command, _ []string) error {
			if !validID(*org) {
				return errService
			}
			if operation == "propose" {
				if !validID(client) || !validID(resource) || use == "" || len(permissions) == 0 || len(presentations) == 0 || (use == "host") != (binding != "") || binding != "" && !validID(binding) {
					return errService
				}
				input := api.ContinuingPolicyInput{ClientID: client, ResourceID: resource, Use: api.ContinuingPolicyInputUse(use), MaxDays: days, Permissions: permissions}
				if binding != "" {
					input.BindingID = &binding
				}
				for _, v := range presentations {
					input.Presentations = append(input.Presentations, api.ContinuingPolicyInputPresentations(v))
				}
				r, err := run.sdk.ProposeContinuingPolicyWithResponse(ctx, *org, nil, input)
				if err != nil {
					return requestError(err)
				}
				return respond(out, r.HTTPResponse, r.Body)
			}
			if !validID(policy) || revision <= 0 {
				return errService
			}
			input := api.ContinuingDecision{Operation: api.ContinuingDecisionOperation(operation), ExpectedRevision: revision}
			if permissions != nil {
				input.Permissions = &permissions
			}
			if presentations != nil {
				values := []api.ContinuingDecisionPresentations{}
				for _, v := range presentations {
					values = append(values, api.ContinuingDecisionPresentations(v))
				}
				input.Presentations = &values
			}
			if command.Flags().Changed("max-days") {
				input.MaxDays = &days
			}
			r, err := run.sdk.DecideContinuingPolicyWithResponse(ctx, *org, policy, nil, input)
			if err != nil {
				return requestError(err)
			}
			return respond(out, r.HTTPResponse, r.Body)
		}}
		flags := action.Flags()
		if operation == "propose" {
			flags.StringVar(&client, "client", "", "signing client ID")
			flags.StringVar(&use, "use", "", "application, account or host")
			flags.StringVar(&binding, "binding", "", "trust binding ID for host use")
			flags.StringVar(&resource, "resource", "", "target API ID")
		} else {
			flags.StringVar(&policy, "policy", "", "policy ID")
			flags.Int64Var(&revision, "revision", 0, "reviewed policy revision")
		}
		if operation == "propose" || operation == "narrow" {
			flags.StringSliceVar(&permissions, "permission", nil, "allowed API permission names")
			flags.StringSliceVar(&presentations, "presentation", nil, "browser, backend or both separated by a comma")
			flags.IntVar(&days, "max-days", 0, "lifetime limit from each approval in days")
		}
		cmd.AddCommand(action)
	}
	return cmd
}
