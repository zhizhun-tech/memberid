package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/console"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

func convertID(args []string, stdout io.Writer) error {
	var mapping identity.ResourceMapping
	var err error
	switch {
	case len(args) == 2 && args[0] == "decode":
		mapping, err = identity.MapPublicID(args[1])
		if err != nil {
			return errors.New("expected a canonical prefixed MemberID resource ID")
		}
	case len(args) == 4 && args[0] == "encode" && args[1] == "--kind":
		mapping, err = identity.MapResourceUUID(args[2], args[3])
		if err != nil {
			return errors.New("expected a supported resource kind and a lowercase, hyphenated UUIDv7")
		}
	default:
		return errors.New("usage: memberid id decode ID | memberid id encode --kind KIND UUID")
	}
	return json.NewEncoder(stdout).Encode(mapping)
}

func idMigrationPlan(ctx context.Context, databaseURL string, args []string, stdout io.Writer) error {
	var ref *identity.ConsoleReference
	if len(args) != 0 {
		if len(args) != 2 || args[0] != "--directory" || args[1] == "" {
			return errors.New("usage: memberid database id-migration-plan [--directory PATH]")
		}
		var settings console.Settings
		if err := config.ReadJSON(filepath.Join(args[1], "console.json"), &settings); err != nil {
			return errors.New("could not read console.json for ID migration planning")
		}
		ref = &identity.ConsoleReference{ClientID: settings.ClientID, Origin: settings.Origin}
	}
	store, err := identity.Open(ctx, databaseURL)
	if err != nil {
		return err
	}
	defer store.Close()
	plan, err := store.PlanIDMigration(ctx, ref)
	if err != nil {
		return err
	}
	if err := json.NewEncoder(stdout).Encode(plan); err != nil {
		return err
	}
	if len(plan.Blockers) != 0 {
		return errors.New("ID migration blockers found in the report")
	}
	return nil
}
