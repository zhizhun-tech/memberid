package identity

import (
	"context"
	"errors"
	"github.com/zhizhun-tech/memberid/internal/feishu"
	"strings"
	"time"
)

type FeishuDirectoryCheck struct {
	CheckedAt      time.Time `json:"checkedAt"`
	Credentials    string    `json:"credentials"`
	Search         string    `json:"search"`
	Detail         string    `json:"detail"`
	IdentityStatus string    `json:"identityStatus"`
	Sample         string    `json:"sample,omitempty"`
}

func diagnosticStatus(err error) string {
	switch {
	case err == nil:
		return "verified"
	case errors.Is(err, feishu.ErrPermissionDenied), errors.Is(err, feishu.ErrAuthorizationDenied):
		return "denied"
	default:
		return "inconclusive"
	}
}
func (s *ManagementService) CheckFeishuDirectory(ctx context.Context, p Principal, org, id, q string) (FeishuDirectoryCheck, error) {
	var result FeishuDirectoryCheck
	if !validText(q, 128) || !validProviderID(id) {
		return result, ErrInvalid
	}
	load := func() (feishuSource, error) {
		if err := s.store.authorizeManagementRead(ctx, p, providerResource.require("credential.check", org, "feishu", id)); err != nil {
			return feishuSource{}, err
		}
		return s.feishuSource(ctx, p, org, id, false)
	}
	src, err := load()
	if err != nil {
		return result, err
	}
	result = FeishuDirectoryCheck{CheckedAt: time.Now().UTC(), Search: "unchecked", Detail: "unchecked", IdentityStatus: "unchecked"}
	check, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	result.Credentials = diagnosticStatus(s.feishu.provider.CheckAuthorization(check, src.ClientID, src.secret))
	if result.Credentials == "verified" {
		items, _, err := src.search(check, strings.TrimSpace(q), 0)
		result.Search = diagnosticStatus(err)
		if err == nil {
			switch len(items) {
			case 0:
				result.Sample = "empty"
			case 1:
				e, err := src.directory.Employee(check, src.ClientID, src.secret, items[0].OpenID, nil)
				result.Detail = diagnosticStatus(err)
				if f, ok := errors.AsType[*feishu.DirectoryError](err); ok && f.Operation == "identityStatus" {
					result.Detail = "verified"
					result.IdentityStatus = diagnosticStatus(err)
				} else if err == nil {
					result.IdentityStatus = "inconclusive"
					if e.OpenID == items[0].OpenID {
						result.IdentityStatus = "verified"
					}
				}
			default:
				result.Sample = "ambiguous"
			}
		}
	}
	current, err := load()
	if err != nil {
		return FeishuDirectoryCheck{}, err
	}
	if string(src.selectionAAD()) != string(current.selectionAAD()) {
		return FeishuDirectoryCheck{}, ErrConflict
	}
	return result, nil
}
