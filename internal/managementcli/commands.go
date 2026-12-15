package managementcli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

func (s session) request(ctx context.Context, method, route string, body io.Reader, out io.Writer, confirmation string) error {
	u, err := url.ParseRequestURI(route)
	if err != nil || u.IsAbs() || u.Host != "" || (!strings.HasPrefix(u.Path, "/api/") && !strings.HasPrefix(u.Path, "/v1/")) || path.Clean(u.Path) != u.Path || strings.Contains(u.Path, "\\") {
		return errors.New("specify a management route beginning with /api/ or /v1/")
	}
	if !origin(s.API) || s.AccessToken == "" || !s.ExpiresAt.After(time.Now()) {
		return errors.New("management session is invalid or expired; sign in again")
	}
	req, err := http.NewRequestWithContext(ctx, method, s.API+route, body)
	if err != nil {
		return err
	}
	if confirmation != "" {
		req.Header.Set("MemberID-Confirm-Impact", confirmation)
	}
	req.Header.Set("Authorization", "Bearer "+s.AccessToken)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := privateClient().Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		var problem struct {
			Error  string                        `json:"error"`
			Impact *identity.AdministratorImpact `json:"impact"`
		}
		_ = json.NewDecoder(io.LimitReader(res.Body, 4096)).Decode(&problem)
		if res.StatusCode == http.StatusConflict && problem.Error == "administrator_impact_required" && problem.Impact != nil {
			return problem.Impact
		}
		if res.StatusCode == http.StatusUnauthorized && problem.Error == "insufficient_user_authentication" {
			return errors.New("recent authentication required: run remote login --fresh with a new session file and review the operation before submitting again")
		}
		return fmt.Errorf("management API returned HTTP %d (%s)", res.StatusCode, problem.Error)
	}
	_, err = io.Copy(out, res.Body)
	return err
}

// Run selects only remote operations. No error path opens a local identity store.
func Run(ctx context.Context, args []string, in io.Reader, out, errOut io.Writer) error {
	if len(args) > 0 && args[0] == "login" {
		return login(ctx, args[1:], out, errOut)
	}
	f := flag.NewFlagSet("remote", flag.ContinueOnError)
	f.SetOutput(errOut)
	confirmation := f.String("confirm-impact", "", "digest from a reviewed access impact")
	file := f.String("session", "", "workstation session file created by remote login")
	if err := f.Parse(args); err != nil {
		return err
	}
	args = f.Args()
	if *file == "" || len(args) < 2 {
		return errors.New("usage: memberid remote --session FILE <request METHOD PATH | organization | member | administrator>")
	}
	var s session
	if err := config.ReadJSON(*file, &s); err != nil {
		return errors.New("could not read management session")
	}
	if args[0] == "request" {
		if len(args) != 3 {
			return errors.New("usage: request METHOD PATH (read JSON mutations from stdin)")
		}
		switch args[1] {
		case "GET":
			return s.request(ctx, args[1], args[2], nil, out, *confirmation)
		case "PUT", "POST", "PATCH", "DELETE":
			return s.request(ctx, args[1], args[2], in, out, *confirmation)
		default:
			return errors.New("unsupported management HTTP method")
		}
	}
	method, route, payload, err := operation(args, errOut)
	if err != nil {
		return err
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	return s.request(ctx, method, route, bytes.NewReader(data), out, *confirmation)
}

func operation(args []string, errOut io.Writer) (method, route string, payload any, err error) {
	f := flag.NewFlagSet("remote "+args[0]+" "+args[1], flag.ContinueOnError)
	f.SetOutput(errOut)
	var name, org, member string
	switch args[0] + " " + args[1] {
	case "organization create":
		f.StringVar(&name, "name", "", "organization display name")
	case "member create":
		f.StringVar(&org, "organization", "", "organization ID")
		f.StringVar(&name, "name", "", "Member display name")
	case "member block", "member unblock", "administrator grant", "administrator revoke":
		f.StringVar(&org, "organization", "", "organization ID")
		f.StringVar(&member, "member", "", "Member ID")
	default:
		return "", "", nil, errors.New("unsupported remote command; use remote request for other management operations")
	}
	if err := f.Parse(args[2:]); err != nil {
		return "", "", nil, err
	}
	if f.NArg() != 0 || args[0] != "organization" && !identity.ValidID(org, identity.OrganizationKind) ||
		args[1] != "create" && !identity.ValidID(member, identity.MemberKind) || args[1] == "create" && name == "" {
		return "", "", nil, errors.New("invalid or missing management command arguments")
	}
	if args[0] == "organization" {
		return "POST", "/api/organizations", map[string]string{"displayName": name}, nil
	}
	members := "/api/organizations/" + org + "/members"
	if args[1] == "create" {
		return "POST", members, map[string]string{"displayName": name}, nil
	}
	if args[0] == "administrator" {
		return "PUT", members + "/" + member + "/administrator", map[string]bool{"enabled": args[1] == "grant"}, nil
	}
	return "PATCH", members + "/" + member, map[string]bool{"manualBlocked": args[1] == "block"}, nil
}
