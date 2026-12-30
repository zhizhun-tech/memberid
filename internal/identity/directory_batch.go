package identity

import (
	"context"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

const DirectoryBatchLimit = 50

var ErrReviewChanged = errors.New("directory outcome changed")

// Evidence and confirmation are separate, connection-bound comparisons.
// Neither can be submitted as a selection or replace live authorization.
type directoryBatch struct {
	cipher cipher.AEAD
	aad    []byte
	strict bool
}
type batchDecision struct {
	Employee  string          `json:"e"`
	Selection string          `json:"s"`
	MemberID  string          `json:"m,omitempty"`
	Waiting   string          `json:"w,omitempty"`
	Proposed  string          `json:"p,omitempty"`
	Expected  UsernamePreview `json:"u"`
	Collision bool            `json:"c,omitempty"`
}
type BatchPreviewRow struct {
	DirectoryPreview
	Index        int    `json:"index"`
	Confirmation string `json:"confirmation,omitempty"`
}

func (s *ManagementService) batchSource(ctx context.Context, p Principal, org, kind, id string) (directoryBatch, error) {
	var b directoryBatch
	if !p.management() {
		return b, ErrForbidden
	}
	if !validProviderID(id) {
		return b, ErrInvalid
	}
	switch kind {
	case "feishu":
		src, err := s.feishuSource(ctx, p, org, id, true)
		if err != nil {
			return b, err
		}
		b.cipher = s.feishu.cipher
		b.aad = src.selectionAAD()
		b.strict = src.RejectMissingUsername
	case "dingtalk":
		src, _, err := s.directorySource(ctx, p, org, id)
		if err != nil {
			return b, err
		}
		b.cipher = s.dingTalk.cipher
		b.aad, err = selectionAAD(src.DingTalkApplication)
		if err != nil {
			return b, err
		}
		b.strict = src.RejectMissingUsername
	default:
		return b, ErrInvalid
	}
	return b, nil
}

func (b directoryBatch) seal(purpose string, value any) string {
	raw, _ := json.Marshal(value)
	return base64.RawURLEncoding.EncodeToString(b.cipher.Seal(nil, nil, raw, append([]byte(purpose), b.aad...)))
}
func (b directoryBatch) open(purpose, token string, target any) error {
	if len(token) > 4096 {
		return ErrInvalid
	}
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(raw) < b.cipher.Overhead() {
		return ErrInvalid
	}
	data, err := b.cipher.Open(nil, nil, raw, append([]byte(purpose), b.aad...))
	if err != nil || json.Unmarshal(data, target) != nil {
		return ErrConflict
	}
	return nil
}

func directoryDigest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// An expired selection can only locate the exact employee for a new lookup.
// The short internal reference never leaves this request. Preserve the original
// departure generation and require fresh provider evidence even on reuse.
func (b directoryBatch) reference(selection string) (directorySelection, string, error) {
	var pick directorySelection
	if err := b.open("", selection, &pick); err != nil {
		return pick, "", err
	}
	pick.Expires = time.Now().UTC().Add(time.Minute)
	return pick, b.seal("", pick), nil
}

// Fetch evidence per employee to keep provider calls outside transactions and
// within the request timeout. The browser receives no proposed name at this step.
func (s *ManagementService) DirectoryBatchEvidence(ctx context.Context, p Principal, org, kind, id, selection string) (string, error) {
	b, err := s.batchSource(ctx, p, org, kind, id)
	if err != nil {
		return "", err
	}
	pick, reference, err := b.reference(selection)
	if err != nil {
		return "", err
	}
	var v DirectoryPreview
	if kind == "feishu" {
		v, err = s.PreviewFeishuEmployee(ctx, p, org, id, reference)
	} else {
		v, err = s.PreviewDingTalkEmployee(ctx, p, org, id, reference)
	}
	if err != nil {
		return "", err
	}
	d := batchDecision{Employee: directoryDigest(pick.User), Selection: directoryDigest(selection), Waiting: v.Waiting, MemberID: v.memberID, Expected: v.UsernamePreview, Proposed: v.proposed}
	return b.seal("evidence", d), nil
}

func (s *ManagementService) DirectoryBatchPreview(ctx context.Context, p Principal, org, kind, id string, evidence []string) ([]BatchPreviewRow, error) {
	if len(evidence) == 0 || len(evidence) > DirectoryBatchLimit {
		return nil, ErrInvalid
	}
	b, err := s.batchSource(ctx, p, org, kind, id)
	if err != nil {
		return nil, err
	}
	names := map[string]int{}
	seen := map[string]bool{}
	decisions := make([]batchDecision, len(evidence))
	for i, token := range evidence {
		d := &decisions[i]
		if err := b.open("evidence", token, d); err != nil {
			return nil, err
		}
		if seen[d.Employee] {
			d.Employee = ""
			continue
		}
		seen[d.Employee] = true
		if d.MemberID == "" && d.Proposed != "" {
			names[d.Proposed]++
		}
	}
	rows := make([]BatchPreviewRow, 0, len(seen))
	for i, d := range decisions {
		if d.Employee == "" {
			continue
		}
		row := BatchPreviewRow{Index: i, DirectoryPreview: DirectoryPreview{Reuse: d.MemberID != "", Waiting: d.Waiting, UsernamePreview: d.Expected}}
		if names[d.Proposed] > 1 {
			d.Collision = true
			row.UsernamePreview = UsernamePreview{Reason: "batchConflict", Reject: b.strict}
		}
		if !row.Reject {
			row.Confirmation = b.seal("confirmation", d)
		}
		rows = append(rows, row)
	}
	return rows, nil
}

func (s *ManagementService) ConfirmDirectoryRow(ctx context.Context, p Principal, org, kind, id, selection, confirmation string) (DirectoryProvisioningResult, error) {
	var empty DirectoryProvisioningResult
	b, err := s.batchSource(ctx, p, org, kind, id)
	if err != nil {
		return empty, err
	}
	var d batchDecision
	if err := b.open("confirmation", confirmation, &d); err != nil {
		return empty, err
	}
	if d.Selection != directoryDigest(selection) {
		return empty, ErrConflict
	}
	_, reference, err := b.reference(selection)
	if err != nil {
		return empty, err
	}
	if kind == "feishu" {
		return s.provisionFeishu(ctx, p, org, id, reference, employeeAction{review: &d})
	}
	result, err := s.provisionSelectedEmployee(ctx, p, org, id, reference, employeeAction{review: &d})
	if errors.Is(err, errEmployeeChanged) {
		return empty, ErrReviewChanged
	}
	return result, err
}

// Called in the creation transaction. If a concurrent claimant wins after
// preview, roll back the entire row even under the leave-unset policy.
func (d *batchDecision) assign(ctx context.Context, tx pgx.Tx, p Provider, org, member, value string) (UsernamePreview, error) {
	if d == nil {
		return p.assignInitialUsername(ctx, tx, org, member, value)
	}
	if p.proposedUsername(value).Username != d.Proposed {
		return UsernamePreview{}, ErrReviewChanged
	}
	if d.Collision {
		current, err := p.previewUsername(ctx, tx, org, value)
		if err != nil {
			return UsernamePreview{}, err
		}
		if p.RejectMissingUsername || current != d.Expected {
			return UsernamePreview{}, ErrReviewChanged
		}
		return UsernamePreview{Reason: "batchConflict"}, nil
	}
	actual, err := p.assignInitialUsername(ctx, tx, org, member, value)
	if _, rejected := errors.AsType[*UsernameRejection](err); rejected || err == nil && actual != d.Expected {
		return UsernamePreview{}, ErrReviewChanged
	}
	return actual, err
}
