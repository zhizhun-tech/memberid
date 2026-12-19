package workstation

import (
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	api "github.com/zhizhun-tech/memberid/internal/contracts/generated/management"
)

var errDirectory = errors.New("invalid directory command")

type directoryCommands struct {
	run         *invocation
	org, client string
	revision    int64
}

func (run *invocation) directory(root *cobra.Command) {
	d := directoryCommands{run: run}
	group := &cobra.Command{Use: "directory", Short: "Review and manage an organization's directory grants"}
	group.PersistentFlags().StringVar(&d.org, "organization", "", "organization ID being administered")
	group.PersistentFlags().StringVar(&d.client, "client", "", "application client ID (optional for list)")
	root.AddCommand(group)

	list, inspect, replace, resolve := d.list(), d.inspect(), d.replace(), d.resolve()
	for _, cmd := range []*cobra.Command{list, inspect, replace, resolve} {
		write := cmd == replace || cmd == resolve
		if write {
			cmd.Flags().Int64Var(&d.revision, "revision", 0, "required revision from the reviewed grant")
		}
		cmd.Args = cobra.NoArgs
		cmd.PreRunE = func(cmd *cobra.Command, args []string) error {
			if !validID(d.org) || (cmd != list || cmd.Flags().Changed("client")) && !validID(d.client) {
				return fmt.Errorf("%w: supply --organization ID and, except for list, --client ID", errDirectory)
			}
			if write && (!cmd.Flags().Changed("revision") || d.revision < 0) {
				return fmt.Errorf("%w: inspect the grant and supply its --revision", errDirectory)
			}
			return run.connect(cmd, args)
		}
		group.AddCommand(cmd)
	}
}

func (d *directoryCommands) list() *cobra.Command {
	var after, status, permission string
	var limit int
	list := &cobra.Command{Use: "list", Short: "List one page of configured and pending grants"}
	list.RunE = func(cmd *cobra.Command, _ []string) error {
		p := &api.ListDirectoryGrantsParams{Limit: &limit}
		if limit < 1 || limit > 100 {
			return fmt.Errorf("%w: --limit must be 1 to 100", errDirectory)
		}
		if d.client != "" {
			p.ClientID = &d.client
		}
		if cmd.Flags().Changed("after") {
			if !validID(after) {
				return fmt.Errorf("%w: use nextAfter from the previous page", errDirectory)
			}
			p.After = &after
		}
		if cmd.Flags().Changed("status") {
			s := api.ListDirectoryGrantsParamsStatus(status)
			if !s.Valid() {
				return fmt.Errorf("%w: unknown --status", errDirectory)
			}
			p.Status = &s
		}
		if cmd.Flags().Changed("permission") {
			filter := api.ListDirectoryGrantsParamsPermission(permission)
			if !filter.Valid() {
				return fmt.Errorf("%w: unknown --permission", errDirectory)
			}
			p.Permission = &filter
		}
		r, err := d.run.sdk.ListDirectoryGrantsWithResponse(cmd.Context(), d.org, p)
		if err != nil {
			return requestError(err)
		}
		if r.JSON200 == nil {
			return errResult
		}
		return respond(cmd.OutOrStdout(), r.HTTPResponse, r.Body)
	}
	list.Flags().StringVar(&after, "after", "", "exclusive nextAfter from the preceding page")
	list.Flags().IntVar(&limit, "limit", 50, "page size (1–100)")
	list.Flags().StringVar(&status, "status", "", "active, inactive or pendingReview")
	list.Flags().StringVar(&permission, "permission", "", "lookup, read, groupDirectoryRead or enrollmentRead")
	return list
}

func (d *directoryCommands) inspect() *cobra.Command {
	inspect := &cobra.Command{Use: "inspect", Short: "Review the current grant and effects of pending decisions"}
	inspect.RunE = func(cmd *cobra.Command, _ []string) error {
		r, err := d.run.sdk.GetDirectoryGrantWithResponse(cmd.Context(), d.org, d.client, nil)
		if err != nil {
			return requestError(err)
		}
		if r.JSON200 == nil {
			return errResult
		}
		return respondWithReview(cmd.OutOrStdout(), r.HTTPResponse, r.Body, directoryReview(r.JSON200))
	}
	return inspect
}

func (d *directoryCommands) replace() *cobra.Command {
	var members, activation string
	var groups, enrollments bool
	var selection int64
	replace := &cobra.Command{Use: "replace", Short: "Replace all applicable directory rights without changing sign-in"}
	replace.RunE = func(cmd *cobra.Command, _ []string) error {
		change := api.DirectoryGrantChange{ExpectedRevision: d.revision, MemberAccess: api.DirectoryMemberAccess(members), GroupDirectoryRead: groups}
		if !change.MemberAccess.Valid() || !cmd.Flags().Changed("group-read") {
			return fmt.Errorf("%w: specify --member-access and --group-read=true or --group-read=false", errDirectory)
		}
		if cmd.Flags().Changed("enrollment-read") {
			change.EnrollmentRead = &enrollments
		}
		if cmd.Flags().Changed("activation-id") {
			if !validID(activation) {
				return fmt.Errorf("%w: supply the reviewed --activation-id", errDirectory)
			}
			change.ExpectedActivationID = &activation
		}
		if cmd.Flags().Changed("group-selection-revision") {
			if selection < 1 {
				return fmt.Errorf("%w: supply the reviewed --group-selection-revision", errDirectory)
			}
			change.ExpectedGroupSelectionRevision = &selection
		}
		r, err := d.run.sdk.ReplaceDirectoryGrantWithResponse(cmd.Context(), d.org, d.client, nil, change)
		if err != nil {
			return requestError(err)
		}
		if r.JSON200 == nil {
			return errResult
		}
		return respond(cmd.OutOrStdout(), r.HTTPResponse, r.Body)
	}
	replace.Flags().BoolVar(&groups, "group-read", false, "required selected-group read setting (=true or =false)")
	replace.Flags().BoolVar(&enrollments, "enrollment-read", false, "owner only, required for owners (=true or =false)")
	replace.Flags().StringVar(&activation, "activation-id", "", "activationId for a consumer at revision zero")
	replace.Flags().Int64Var(&selection, "group-selection-revision", 0, "reviewed selection revision when enabling group read")
	replace.Flags().StringVar(&members, "member-access", "", "none, lookup by ID, or read including search and enumeration")
	return replace
}

func (d *directoryCommands) resolve() *cobra.Command {
	var decision, members, policy string
	resolve := &cobra.Command{Use: "resolve", Short: "Decide a pending migration after inspecting the grant"}
	resolve.RunE = func(cmd *cobra.Command, _ []string) error {
		var body api.DirectoryMigrationDecision
		var err error
		switch decision {
		case "revoke":
			if cmd.Flags().Changed("member-access") || cmd.Flags().Changed("sign-in-policy") {
				return fmt.Errorf("%w: revoke takes no permission or policy", errDirectory)
			}
			err = body.FromRevokeDirectoryMigration(api.RevokeDirectoryMigration{ExpectedRevision: d.revision, Decision: "revoke"})
		case "enroll":
			level := api.EnrollDirectoryMigrationMemberAccess(members)
			if !level.Valid() || policy != "block" {
				return fmt.Errorf("%w: enroll requires --member-access lookup or read and --sign-in-policy block", errDirectory)
			}
			err = body.FromEnrollDirectoryMigration(api.EnrollDirectoryMigration{ExpectedRevision: d.revision, Decision: "enroll", MemberAccess: level, SignInPolicy: "block"})
		case "grant":
			level := api.GrantDirectoryMigrationMemberAccess(members)
			if !level.Valid() || cmd.Flags().Changed("sign-in-policy") {
				return fmt.Errorf("%w: grant requires --member-access lookup or read and preserves the existing sign-in policy", errDirectory)
			}
			err = body.FromGrantDirectoryMigration(api.GrantDirectoryMigration{ExpectedRevision: d.revision, Decision: "grant", MemberAccess: level})
		default:
			return fmt.Errorf("%w: inspect pending.decisions and specify --decision", errDirectory)
		}
		if err != nil {
			return err
		}
		r, err := d.run.sdk.ResolveDirectoryGrantMigrationWithResponse(cmd.Context(), d.org, d.client, nil, body)
		if err != nil {
			return requestError(err)
		}
		if r.JSON200 == nil {
			return errResult
		}
		return respond(cmd.OutOrStdout(), r.HTTPResponse, r.Body)
	}
	resolve.Flags().StringVar(&decision, "decision", "", "revoke, enroll (reveals the organization to the publisher), or grant")
	resolve.Flags().StringVar(&members, "member-access", "", "lookup by ID or read including search and enumeration")
	resolve.Flags().StringVar(&policy, "sign-in-policy", "", "enroll only, must be block")
	return resolve
}

func directoryReview(grant *api.DirectoryGrant) []string {
	if grant.Pending == nil {
		return []string{"Replacing directory rights leaves the sign-in policy unchanged. Member read permits search and enumeration."}
	}
	var review []string
	for _, decision := range grant.Pending.Decisions {
		switch decision {
		case "revoke":
			review = append(review, "Revoke discards the pending rights and preserves independent grants and sign-in policy.")
		case "enroll":
			review = append(review, "Enroll reveals this organization to the application owner and blocks sign-in. Choose lookup by ID or read including search and enumeration.")
		case "grant":
			review = append(review, "Grant preserves the current enrollment and sign-in policy. Choose lookup by ID or read including search and enumeration.")
		}
	}
	return review
}
