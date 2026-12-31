package identity

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"

	"github.com/zhizhun-tech/memberid/internal/dingtalk"
)

// DirectoryCallbackPath only selects a receiver. The URL carries no authority.
func DirectoryCallbackPath(kind, provider string) string {
	return "/directory-events/" + kind + "/" + provider
}

func (app DingTalkApplication) callbackAAD(revision int64) ([]byte, error) {
	return credentialAAD("dingtalk-callback", ParseKey[Organization](app.OrganizationID), ParseKey[Provider](app.ProviderID), app.CorpID, app.ClientID, revision)
}

func (directory *DingTalkDirectory) ReceiveCallback(ctx context.Context, id string, query url.Values, body []byte) ([]byte, error) {
	if !directory.Webhook || !validProviderID(id) {
		return nil, ErrInvalid
	}
	var app DingTalkApplication
	var ciphertext []byte
	err := directory.applications.store.pool.QueryRow(ctx, `SELECT a.organization_id,a.provider_id,a.corp_id,a.client_id,a.revision,o.lifecycle_revision,
 a.callback_revision,a.callback_ciphertext FROM dingtalk_applications a JOIN organizations o ON o.id=a.organization_id
 WHERE a.provider_id=$1 AND o.status='enabled' AND a.enabled AND a.authorization_status='active' AND a.callback_revision>0`, id).
		Scan(ScanKey[Organization](&app.OrganizationID), &app.ProviderID, &app.CorpID, &app.ClientID, &app.Revision, &app.organizationRevision, &app.callbackRevision, &ciphertext)
	if err != nil {
		return nil, storageError(err)
	}
	aad, err := app.callbackAAD(app.callbackRevision)
	if err != nil {
		return nil, err
	}
	data, err := directory.applications.cipher.Open(nil, nil, ciphertext, aad)
	var secret dingtalk.Callback
	if err != nil || json.Unmarshal(data, &secret) != nil || !secret.Valid() {
		return nil, ErrProviderConfiguration
	}
	event, err := secret.Receive(query, body, app.ClientID, app.CorpID)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if event != nil {
		if err := directory.acceptDirectoryEvent(ctx, app, *event); err != nil {
			return nil, err
		}
	}
	return secret.Acknowledge(app.ClientID)
}
