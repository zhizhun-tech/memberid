package identity

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"time"

	"github.com/jackc/pgx/v5"
)

type ServiceEnrollment struct {
	RequestID        string              `json:"requestId"`
	OrganizationID   string              `json:"organizationId"`
	AdministratorID  string              `json:"administratorId"`
	DisplayName      string              `json:"displayName"`
	ServiceAccountID string              `json:"serviceAccountId,omitempty"`
	ClientID         string              `json:"clientId,omitempty"`
	KeyID            string              `json:"keyId,omitempty"`
	Fingerprint      string              `json:"fingerprint"`
	ExpiresAt        time.Time           `json:"expiresAt"`
	Status           string              `json:"status"`
	Permissions      []ServicePermission `json:"permissions"`
	Review           string              `json:"review"`
	// The prepare response receives this field after the audit event is recorded.
	Challenge string `json:"challenge,omitempty"`
}

type ServiceEnrollmentChange struct {
	Operation        string `json:"operation"`
	DisplayName      string `json:"displayName"`
	ServiceAccountID string `json:"serviceAccountId"`
	PublicKey        string `json:"publicKey"`
	ExpectedReview   string `json:"expectedReview"`
	Fingerprint      string `json:"fingerprint"`
	Proof            string `json:"proof"`
}

type serviceEnrollmentRecord struct {
	ServiceEnrollment
	public, digest []byte
}

func readServiceEnrollment(ctx context.Context, tx pgx.Tx, org, request string) (serviceEnrollmentRecord, error) {
	r := serviceEnrollmentRecord{ServiceEnrollment: ServiceEnrollment{RequestID: request, OrganizationID: org}}
	err := tx.QueryRow(ctx, `SELECT e.administrator_id,e.display_name,e.account_id,k.client_id,e.key_id,e.fingerprint,e.expires_at,
 CASE WHEN e.status='pending' AND e.expires_at<=clock_timestamp() THEN 'expired' ELSE e.status END,
 e.permissions,e.review,e.public_key,e.challenge_digest
 FROM service_enrollments e LEFT JOIN service_keys k ON k.id=e.key_id WHERE e.organization_id=$1 AND e.request_id=$2`,
		ParseKey[Organization](org), ParseRuntimeUUID(request)).Scan(ScanKey[Member](&r.AdministratorID), &r.DisplayName, ScanOptionalKey[ServiceAccount](&r.ServiceAccountID),
		ScanOptionalKey[ServiceClient](&r.ClientID), ScanOptionalKey[ServiceKey](&r.KeyID), &r.Fingerprint, &r.ExpiresAt, &r.Status, &r.Permissions, &r.Review, &r.public, &r.digest)
	return r, storageError(err)
}

// The server never accepts a caller-selected controller, existing client
// or binding. A currently linked account uses the normal key rotation flow.
func serviceEnrollmentImpact(ctx context.Context, tx pgx.Tx, r *ServiceEnrollment) error {
	org := ParseKey[Organization](r.OrganizationID)
	var lifecycle, revision int64
	var history string
	if err := tx.QueryRow(ctx, `SELECT lifecycle_revision FROM organizations WHERE id=$1 AND status='enabled'`, org).Scan(&lifecycle); err != nil {
		return storageError(err)
	}
	r.Permissions = []ServicePermission{}
	if r.ServiceAccountID != "" {
		id := ParseKey[ServiceAccount](r.ServiceAccountID)
		if !id.Valid() {
			return ErrInvalid
		}
		a, err := readServiceAccount(tx.QueryRow(ctx, "SELECT "+serviceAccountColumns+" FROM service_accounts WHERE organization_id=$1 AND id=$2 FOR UPDATE", org, id))
		if err != nil {
			return err
		}
		if a.Status != "active" || a.ClientID != "" && a.ClientStatus != "retired" {
			return ErrConflict
		}
		r.DisplayName, revision = a.DisplayName, a.Revision
		if err := tx.QueryRow(ctx, `SELECT coalesce(jsonb_agg(jsonb_build_object('resourceId',r.id,'resourceUri',r.resource_uri,
 'scope',g.permission) ORDER BY r.id,g.permission) FILTER(WHERE g.approved),'[]'),
 coalesce(jsonb_agg(g.revision ORDER BY r.id,g.permission)::text,'') FROM service_grants g
 JOIN oauth_api_resources r ON r.id=g.resource_id WHERE g.organization_id=$1 AND g.authority='subject' AND g.recipient_id=$2`, org, id).Scan(&r.Permissions, &history); err != nil {
			return err
		}
	}
	r.Review = reviewKey("enroll direct service client", r.OrganizationID, lifecycle, r.RequestID, r.AdministratorID, r.Fingerprint, r.DisplayName, r.ServiceAccountID, revision, history)
	return nil
}

func prepareServiceEnrollment(ctx context.Context, tx pgx.Tx, r ServiceEnrollment, in ServiceEnrollmentChange) (string, error) {
	if (in.ServiceAccountID == "") == (in.DisplayName == "") || in.ExpectedReview != "" || in.Proof != "" || in.Fingerprint != "" ||
		in.DisplayName != "" && !validText(in.DisplayName, 128) {
		return "", ErrInvalid
	}
	der, fingerprint, err := ServicePublicKey(in.PublicKey)
	if err != nil {
		return "", err
	}
	r.DisplayName, r.ServiceAccountID, r.Fingerprint = in.DisplayName, in.ServiceAccountID, fingerprint
	if err := serviceEnrollmentImpact(ctx, tx, &r); err != nil {
		return "", err
	}
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", err
	}
	challenge := "memberid-installation-v1." + r.OrganizationID + "." + r.RequestID + "." + fingerprint + "." + base64.RawURLEncoding.EncodeToString(random[:])
	digest := sha256.Sum256([]byte(challenge))
	tag, err := tx.Exec(ctx, `INSERT INTO service_enrollments(organization_id,request_id,administrator_id,display_name,account_id,review,permissions,fingerprint,public_key,challenge_digest)
 SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9,$10 WHERE NOT EXISTS(SELECT FROM service_keys WHERE fingerprint=$8)
 ON CONFLICT DO NOTHING`, ParseKey[Organization](r.OrganizationID), ParseRuntimeUUID(r.RequestID), ParseKey[Member](r.AdministratorID),
		r.DisplayName, OptionalKey[ServiceAccount](r.ServiceAccountID), r.Review, r.Permissions, fingerprint, der, digest[:])
	if err != nil {
		return "", err
	}
	if tag.RowsAffected() != 1 {
		return "", ErrConflict
	}
	return challenge, nil
}

func (r serviceEnrollmentRecord) verifies(proof string) bool {
	key, err := x509.ParsePKIXPublicKey(r.public)
	public, ok := key.(*ecdsa.PublicKey)
	if err != nil || !ok {
		return false
	}
	signature, err := base64.RawURLEncoding.Strict().DecodeString(proof)
	return err == nil && ecdsa.VerifyASN1(public, r.digest, signature)
}

func activateServiceEnrollment(ctx context.Context, tx pgx.Tx, r ServiceEnrollment, public []byte) error {
	expected := r.Review
	if err := serviceEnrollmentImpact(ctx, tx, &r); err != nil {
		return err
	}
	if r.Review != expected {
		return ErrConflict
	}
	org := ParseKey[Organization](r.OrganizationID)
	id := ParseKey[ServiceAccount](r.ServiceAccountID)
	if r.ServiceAccountID == "" {
		var err error
		id, err = newResourceKey[ServiceAccount]()
		if err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `INSERT INTO service_accounts(id,organization_id,display_name,creation_key,initial_name)
 VALUES($1,$2,$3,gen_random_uuid(),$3)`, id, org, r.DisplayName); err != nil {
			return storageError(err)
		}
	}
	client, err := allocateServiceClient(ctx, tx)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE service_accounts SET client_id=$2,client_status='active',
 client_revision=client_revision+1,revision=revision+1 WHERE id=$1`, id, client); err != nil {
		return err
	}
	key, err := insertServiceKey(ctx, tx, client.String(), "serviceClient", public, r.Fingerprint)
	if err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `UPDATE service_enrollments SET status='activated',challenge_digest=NULL,account_id=$3,key_id=$4
 WHERE organization_id=$1 AND request_id=$2 AND status='pending' AND expires_at>clock_timestamp()`,
		org, ParseRuntimeUUID(r.RequestID), id, ParseKey[ServiceKey](key))
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrConflict
	}
	return nil
}

func (s *ManagementService) ServiceEnrollment(ctx context.Context, p Principal, org, request string, in *ServiceEnrollmentChange) (ServiceEnrollment, error) {
	var result ServiceEnrollment
	if p.kind != memberPrincipal {
		return result, ErrForbidden
	}
	if !ParseRuntimeUUID(request).Valid {
		return result, ErrInvalid
	}
	write := in != nil
	denied := false
	err := pgx.BeginFunc(ctx, s.store.pool, func(tx pgx.Tx) error {
		action := actionGet
		if write {
			if err := managementLock(ctx, tx); err != nil {
				return err
			}
			action = actionUpdate
		}
		if err := authorizeAll(ctx, tx, p, serviceEnrollmentResource.require(action, org, request)); err != nil {
			return err
		}
		if !write {
			r, err := readServiceEnrollment(ctx, tx, org, request)
			result = r.ServiceEnrollment
			return err
		}
		event := in.Operation
		var challenge string
		if in.Operation == "prepare" {
			var err error
			challenge, err = prepareServiceEnrollment(ctx, tx, ServiceEnrollment{OrganizationID: org, RequestID: request, AdministratorID: p.memberID.String()}, *in)
			if err != nil {
				return err
			}
		} else {
			if in.PublicKey != "" || in.ServiceAccountID != "" || in.DisplayName != "" || in.ExpectedReview == "" {
				return ErrInvalid
			}
			r, err := readServiceEnrollment(ctx, tx, org, request)
			if err != nil {
				return err
			}
			if r.Status != "pending" || r.Review != in.ExpectedReview {
				return ErrConflict
			}
			switch in.Operation {
			case "cancel":
				if in.Fingerprint != "" || in.Proof != "" {
					return ErrInvalid
				}
				_, err = tx.Exec(ctx, `UPDATE service_enrollments SET status='cancelled',challenge_digest=NULL
 WHERE organization_id=$1 AND request_id=$2`, ParseKey[Organization](org), ParseRuntimeUUID(request))
			case "activate":
				if r.AdministratorID != p.memberID.String() {
					return ErrForbidden
				}
				if in.Fingerprint != r.Fingerprint || !r.verifies(in.Proof) {
					// Commit the failed attempt and its redacted event before returning an error.
					denied, event = true, "rejected"
					_, err = tx.Exec(ctx, `UPDATE service_enrollments SET attempts=attempts+1,
 status=CASE WHEN attempts=4 THEN 'locked' ELSE status END,
 challenge_digest=CASE WHEN attempts=4 THEN NULL ELSE challenge_digest END
 WHERE organization_id=$1 AND request_id=$2`, ParseKey[Organization](org), ParseRuntimeUUID(request))
				} else {
					err = activateServiceEnrollment(ctx, tx, r.ServiceEnrollment, r.public)
				}
			default:
				return ErrInvalid
			}
			if err != nil {
				return storageError(err)
			}
		}
		r, err := readServiceEnrollment(ctx, tx, org, request)
		if err != nil {
			return err
		}
		result = r.ServiceEnrollment
		if err := managementEvent(ctx, tx, p, org, "", "serviceEnrollment."+event, result, nil); err != nil {
			return err
		}
		result.Challenge = challenge
		return nil
	})
	if err != nil {
		return ServiceEnrollment{}, err
	}
	if denied {
		return ServiceEnrollment{}, ErrInvalid
	}
	return result, nil
}
