package identity

import (
	"context"
	"log/slog"
	"sync/atomic"
	"time"
)

// Only aggregate counts leave the worker. Last success describes this
// owner's periodic pass (DingTalk) or batch (Feishu). Binding evidence
// comes from PostgreSQL, including observations before an owner change.
type directoryProgress struct {
	completed atomic.Int64
	connected atomic.Int64
	wanted    atomic.Int64
	pending   atomic.Int64
}

type coverage struct {
	eligible, overdue, unchecked, expired, unconfirmed, departed int
	remaining                                                    *int64
	oldest                                                       int64
}

func directoryCoverage(ctx context.Context, store *Store, provider string) (coverage, error) {
	var value coverage
	err := store.pool.QueryRow(ctx, `WITH candidates AS (
 SELECT b.employment_departed AS departed,m.authority_binding_id=b.id AS authority,b.employment_confirmed_at AS confirmed,
 greatest(b.employment_confirmed_at,i.verified_at,fm.checked_at) AS checked,
 c.authorization_status='active' AS available
 FROM member_auth_factor_bindings b
 JOIN members m ON m.id=b.member_id
 JOIN organizations o ON o.id=b.organization_id AND o.status='enabled'
 JOIN authentication_factors f ON f.id=b.authentication_factor_id AND f.status='active' AND f.provider_id=b.provider_id
 JOIN lifecycle_connections c ON c.provider_id=b.provider_id AND c.organization_id=b.organization_id AND c.enabled
 LEFT JOIN dingtalk_identities i ON i.member_id=b.member_id AND i.provider_id=b.provider_id
 LEFT JOIN feishu_memberships fm ON fm.binding_id=b.id
 WHERE b.factor_type=$1 AND b.status='active')
 SELECT count(*) FILTER (WHERE available),
 count(*) FILTER (WHERE available AND checked < now()-interval '1 hour'),
 count(*) FILTER (WHERE available AND checked IS NULL),
 count(*) FILTER (WHERE authority AND confirmed<=now()-interval '72 hours'),
 count(*) FILTER (WHERE authority AND confirmed IS NULL),
 COALESCE(ceil(extract(epoch FROM now()-min(checked) FILTER(WHERE available)))::bigint,0),
 floor(extract(epoch FROM min(confirmed) FILTER (WHERE authority AND confirmed>now()-interval '72 hours') + interval '72 hours' - now()))::bigint,
 (SELECT count(*) FROM candidates WHERE available AND departed)
 FROM candidates WHERE NOT departed`, provider).Scan(&value.eligible, &value.overdue, &value.unchecked, &value.expired, &value.unconfirmed, &value.oldest, &value.remaining, &value.departed)
	return value, err
}

// Sample independently of pass completion so a stalled scan is visible.
func (p *directoryProgress) monitor(ctx context.Context, store *Store, provider string) func() {
	work, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for waitSynchronization(work, time.Minute) {
			check, stop := context.WithTimeout(work, 5*time.Second)
			c, err := directoryCoverage(check, store, provider)
			stop()
			if work.Err() != nil {
				return
			}
			if err != nil {
				slog.Warn("Directory coverage unavailable", "provider", provider, "reason", synchronizationReason(err, "database"))
				continue
			}
			var expiry any
			if c.remaining != nil {
				expiry = *c.remaining
			}
			args := []any{"provider", provider, "eligible", c.eligible, "departedBindings", c.departed, "overOneHour", c.overdue, "neverChecked", c.unchecked,
				"expiredAuthorities", c.expired, "unconfirmedAuthorities", c.unconfirmed, "earliestExpirySeconds", expiry, "oldestCheckSeconds", c.oldest,
				"backlog", c.overdue + c.unchecked, "pendingStreamSources", p.pending.Load()}
			if last := p.completed.Load(); last > 0 {
				args = append(args, "lastSuccessfulCycle", time.Unix(last, 0).UTC())
			}
			if provider == "dingtalk" || provider == "feishu" {
				args = append(args, "streamsExpected", p.wanted.Load(), "streamsConnected", p.connected.Load())
			}
			slog.Info("Directory synchronization progress", args...)
		}
	}()
	return func() { cancel(); <-done }
}
