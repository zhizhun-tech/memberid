package identity

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"log/slog"
	"math"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/feishu"
)

func (app feishuApplication) callbackAAD(revision int64) ([]byte, error) {
	return credentialAAD("feishu-callback", ParseKey[Organization](app.organizationID), ParseKey[Provider](app.ID), app.TenantID, app.ClientID, revision)
}

// The caller has already locked this application for the provider edit.
func (apps *FeishuApplications) configureEvents(ctx context.Context, tx pgx.Tx, input ProviderInput, current, result *feishuApplication) error {
	err := tx.QueryRow(ctx, "SELECT events_enabled,callback_revision FROM feishu_applications WHERE provider_id=$1", current.ID).Scan(&current.DirectoryEventsEnabled, &current.CallbackRevision)
	if err != nil {
		return err
	}
	result.DirectoryEventsEnabled = current.DirectoryEventsEnabled
	result.CallbackRevision = current.CallbackRevision
	if input.DirectoryEventsEnabled != nil {
		result.DirectoryEventsEnabled = *input.DirectoryEventsEnabled
	}
	var encrypted []byte
	if u := input.DirectoryCallback; u != nil {
		secret := feishu.Callback{Token: u.Token, EncryptionKey: u.EncryptionKey}
		if !secret.Valid() || u.ExpectedRevision == nil || *u.ExpectedRevision < 0 || *u.ExpectedRevision == math.MaxInt64 {
			return ErrInvalid
		}
		if *u.ExpectedRevision != current.CallbackRevision {
			return ErrConflict
		}
		result.CallbackRevision++
		aad, err := current.callbackAAD(result.CallbackRevision)
		if err != nil {
			return err
		}
		data, err := json.Marshal(secret)
		if err != nil {
			return err
		}
		encrypted = apps.cipher.Seal(nil, nil, data, aad)
	} else if current.DirectoryEventsEnabled == result.DirectoryEventsEnabled {
		return nil
	}
	_, err = tx.Exec(ctx, `UPDATE feishu_applications SET events_enabled=$2,callback_revision=$3,callback_ciphertext=coalesce($4,callback_ciphertext) WHERE provider_id=$1`,
		current.ID, result.DirectoryEventsEnabled, result.CallbackRevision, encrypted)
	return err
}

type feishuEventSource struct {
	organization, id, app, tenant string
	lifecycle, revision, callback int64
}

const feishuEventSources = `SELECT a.organization_id::text,a.provider_id::text,a.client_id,a.tenant_key,o.lifecycle_revision,a.revision,a.callback_revision
 FROM feishu_applications a JOIN organizations o ON o.id=a.organization_id
 WHERE o.status='enabled' AND a.enabled AND a.authorization_status='active' AND a.events_enabled`

func readEventSource(row pgx.Row) (feishuEventSource, error) {
	var s feishuEventSource
	err := row.Scan(&s.organization, &s.id, &s.app, &s.tenant, &s.lifecycle, &s.revision, &s.callback)
	return s, storageError(err)
}

func (apps *FeishuApplications) ReceiveCallback(ctx context.Context, id string, header http.Header, body []byte) ([]byte, error) {
	if !apps.Webhook || !validProviderID(id) {
		return nil, ErrInvalid
	}
	source, err := readEventSource(apps.store.pool.QueryRow(ctx, feishuEventSources+" AND a.provider_id=$1 AND a.callback_revision>0", id))
	if err != nil {
		return nil, err
	}
	app := feishuApplication{Provider: Provider{ID: id, TenantID: source.tenant, ClientID: source.app}, organizationID: source.organization}
	aad, err := app.callbackAAD(source.callback)
	if err != nil {
		return nil, err
	}
	var ciphertext []byte
	if err = apps.store.pool.QueryRow(ctx, "SELECT callback_ciphertext FROM feishu_applications WHERE provider_id=$1 AND callback_revision=$2", id, source.callback).Scan(&ciphertext); err != nil {
		return nil, storageError(err)
	}
	data, err := apps.cipher.Open(nil, nil, ciphertext, aad)
	var secret feishu.Callback
	if err != nil || json.Unmarshal(data, &secret) != nil || !secret.Valid() {
		return nil, ErrProviderConfiguration
	}
	event, reply, err := secret.Receive(header, body, source.app, source.tenant)
	if err != nil {
		return nil, ErrInvalid
	}
	if event != nil {
		if err = apps.acceptEvent(ctx, source, *event); err != nil {
			return nil, err
		}
	}
	return reply, nil
}

// Recheck the channel under the same lock order as employment changes.
// A receipt is durable only together with the restriction or pending work.
func (apps *FeishuApplications) acceptEvent(ctx context.Context, source feishuEventSource, event feishu.Event) error {
	start := time.Now()
	delayed := false
	err := pgx.BeginFunc(ctx, apps.store.pool, func(tx pgx.Tx) error {
		if event.Departure() {
			if err := managementLock(ctx, tx); err != nil {
				return err
			}
		}
		var revision int64
		if err := tx.QueryRow(ctx, "SELECT lifecycle_revision FROM organizations WHERE id=$1 FOR UPDATE", source.organization).Scan(&revision); err != nil {
			return storageError(err)
		}
		active, err := readEventSource(tx.QueryRow(ctx, feishuEventSources+" AND a.provider_id=$1 FOR UPDATE OF a", source.id))
		if err != nil {
			return err
		}
		if !apps.Webhook {
			active.callback = source.callback
		}
		if active != source || revision != source.lifecycle {
			return ErrConflict
		}
		data, err := json.Marshal(event)
		if err != nil {
			return err
		}
		digest := sha256.Sum256(data)
		result, err := tx.Exec(ctx, `INSERT INTO feishu_events(provider_id,event_id,event_hash) VALUES($1,$2,$3) ON CONFLICT DO NOTHING`, source.id, event.ID, digest[:])
		if err != nil {
			return err
		}
		if result.RowsAffected() == 0 {
			var same bool
			if err := tx.QueryRow(ctx, "SELECT event_hash=$3 FROM feishu_events WHERE provider_id=$1 AND event_id=$2", source.id, event.ID, digest[:]).Scan(&same); err != nil {
				return err
			}
			if !same {
				return ErrInvalid
			}
			return nil
		}
		var binding string
		var confirmed *time.Time
		var departed bool
		err = tx.QueryRow(ctx, `SELECT b.id::text,b.employment_confirmed_at,b.employment_departed FROM member_auth_factor_bindings b
   JOIN authentication_factors f ON f.id=b.authentication_factor_id AND f.provider_id=b.provider_id
   WHERE b.organization_id=$1 AND b.provider_id=$2 AND f.subject=$3 AND f.type='feishu' AND f.status='active'
   AND b.status='active' AND b.factor_type='feishu' FOR UPDATE OF f,b`, source.organization, source.id, event.OpenID).Scan(&binding, &confirmed, &departed)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		var previous int64
		var pending string
		err = tx.QueryRow(ctx, `INSERT INTO feishu_memberships(binding_id) VALUES($1)
   ON CONFLICT(binding_id) DO UPDATE SET event_revision=feishu_memberships.event_revision
   RETURNING last_event_ms,pending_check`, binding).Scan(&previous, &pending)
		if err != nil {
			return err
		}
		if !event.Departure() && event.CreatedMS < previous {
			return nil
		}
		if event.Departure() {
			delayed = !departed && (confirmed == nil || confirmed.UnixMilli() >= event.CreatedMS || previous >= event.CreatedMS)
			switch {
			case delayed:
				pending = "departure"
			case event.CreatedMS >= previous:
				pending = ""
				if !departed {
					if err := recordEmployment(ctx, tx, binding, start, true, false); err != nil {
						return err
					}
					if _, err := tx.Exec(ctx, "UPDATE feishu_memberships SET departed=true,checked_at=$2 WHERE binding_id=$1", binding, start); err != nil {
						return err
					}
				}
			}
		} else if pending == "" {
			pending = "verify"
		}
		_, err = tx.Exec(ctx, `UPDATE feishu_memberships SET event_revision=event_revision+1,last_event_ms=greatest(last_event_ms,$2),pending_check=$3 WHERE binding_id=$1`, binding, event.CreatedMS, pending)
		return err
	})
	if err == nil {
		if delayed {
			slog.Warn("Delayed Feishu departure requires verification", "providerId", source.id)
		}
		slog.Info("Feishu directory receipt committed", "departureNotice", event.Departure(), "elapsedMs", time.Since(start).Milliseconds())
	}
	return err
}
