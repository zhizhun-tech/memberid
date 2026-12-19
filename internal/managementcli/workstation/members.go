package workstation

import (
	"context"
	"io"

	"github.com/spf13/cobra"

	api "github.com/zhizhun-tech/memberid/internal/contracts/generated/management"
	"github.com/zhizhun-tech/memberid/internal/managementsdk"
)

func confirmFlag(cmd *cobra.Command, value *string) {
	cmd.Flags().StringVar(value, "confirm-impact", "", "confirmation digest from the reviewed impact")
}

func (run *invocation) members(root *cobra.Command, ctx context.Context, out io.Writer) {
	organizations := &cobra.Command{Use: "organization", Short: "Manage organizations"}
	members := &cobra.Command{Use: "member", Short: "Manage Members"}
	administrators := &cobra.Command{Use: "administrator", Short: "Manage administrator assignments"}
	root.AddCommand(organizations, members, administrators)
	var organizationName, owner, memberName string
	organization := &cobra.Command{Use: "create", Short: "Create an organization", Args: cobra.NoArgs, PreRunE: run.connect, RunE: func(*cobra.Command, []string) error {
		if organizationName == "" {
			return errName
		}
		r, err := run.sdk.CreateOrganizationWithResponse(ctx, nil, api.CreateOrganization{DisplayName: organizationName})
		if err != nil {
			return requestError(err)
		}
		return respond(out, r.HTTPResponse, r.Body)
	}}
	organization.Flags().StringVar(&organizationName, "name", "", "organization display name")
	organizations.AddCommand(organization)
	member := &cobra.Command{Use: "create", Short: "Create a Member", Args: cobra.NoArgs, PreRunE: run.connect, RunE: func(*cobra.Command, []string) error {
		if !validID(owner) || memberName == "" {
			return errMemberCreate
		}
		r, err := run.sdk.CreateMemberWithResponse(ctx, owner, nil, api.CreateMember{DisplayName: memberName})
		if err != nil {
			return requestError(err)
		}
		return respond(out, r.HTTPResponse, r.Body)
	}}
	member.Flags().StringVar(&owner, "organization", "", "organization ID")
	member.Flags().StringVar(&memberName, "name", "", "Member display name")
	members.AddCommand(member)
	for _, action := range []struct {
		parent            *cobra.Command
		name, description string
		enabled           bool
	}{
		{members, "block", "Set the manual sign-in block", true},
		{members, "unblock", "Clear the manual sign-in block", false},
		{administrators, "grant", "Grant an administrator assignment", true},
		{administrators, "revoke", "Revoke an administrator assignment", false},
	} {
		var org, id, confirmation string
		cmd := &cobra.Command{Use: action.name, Short: action.description, Args: cobra.NoArgs, PreRunE: run.connect, RunE: func(*cobra.Command, []string) error {
			if !validID(org) || !validID(id) {
				return errTarget
			}
			var editors []api.RequestEditorFn
			if confirmation != "" {
				editors = append(editors, managementsdk.ConfirmImpact(confirmation))
			}
			if action.parent == members {
				r, err := run.sdk.UpdateMemberWithResponse(ctx, org, id, nil, api.UpdateMember{ManualBlocked: &action.enabled}, editors...)
				if err != nil {
					return requestError(err)
				}
				return respond(out, r.HTTPResponse, r.Body)
			}
			r, err := run.sdk.SetMemberAdministratorWithResponse(ctx, org, id, nil, api.AdministratorAssignment{Enabled: action.enabled}, editors...)
			if err != nil {
				return requestError(err)
			}
			return respond(out, r.HTTPResponse, r.Body)
		}}
		cmd.Flags().StringVar(&org, "organization", "", "organization ID")
		cmd.Flags().StringVar(&id, "member", "", "Member ID")
		confirmFlag(cmd, &confirmation)
		action.parent.AddCommand(cmd)
	}
}
