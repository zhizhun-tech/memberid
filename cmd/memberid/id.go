package main

import (
	"encoding/json"
	"errors"
	"io"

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
