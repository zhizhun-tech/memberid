package identity

import (
	"context"
	"regexp"
	"strings"

	"github.com/jackc/pgx/v5"
)

type MemberField struct {
	Mappings   []MemberFieldMapping `json:"mappings,omitempty"`
	ID         string               `json:"id"`
	Key        string               `json:"key"`
	Label      string               `json:"label"`
	Revision   int64                `json:"revision"`
	ValueCount int64                `json:"valueCount"`
	Review     string               `json:"review"`
}

type MemberFieldMapping struct {
	ApplicationID string `json:"applicationId"`
	DisplayName   string `json:"displayName"`
	Output        string `json:"output"`
	Name          string `json:"name"`
	Operation     string `json:"operation"`
}

type MemberFieldValue struct {
	FieldID  string `json:"fieldId"`
	Key      string `json:"key"`
	Label    string `json:"label"`
	Value    string `json:"value"`
	Revision int64  `json:"revision"`
}

var memberFieldKey = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_]{0,63}$`)

const memberFieldQuery = `SELECT f.id,f.field_key,f.label,f.revision,
 (SELECT count(*) FROM member_field_values v WHERE v.field_id=f.id AND v.value<>''),
 (SELECT jsonb_agg(jsonb_build_object('applicationId',s.id,'displayName',coalesce(nullif(s.data->>'displayName',''),s.entity_id),
     'output',m.output,'name',s.data->'additionalOutputs'->>m.output,'operation',m.operation) ORDER BY s.id,m.output)
  FROM saml_attribute_mappings m JOIN saml_service_providers s ON s.id=m.service_provider_id
  WHERE m.organization_id=f.organization_id AND (m.field_id=f.id OR m.second_field_id=f.id))
 FROM member_fields f WHERE f.organization_id=$1 AND f.field_key IS NOT NULL`

func scanMemberField(row pgx.Row) (MemberField, error) {
	var f MemberField
	err := row.Scan(ScanKey[MemberField](&f.ID), &f.Key, &f.Label, &f.Revision, &f.ValueCount, &f.Mappings)
	f.Review = reviewKey("delete member field", f.ID, f.Revision, f.ValueCount, f.Mappings)
	return f, storageError(err)
}

func (s *ManagementService) MemberFields(ctx context.Context, p Principal, org string) ([]MemberField, error) {
	if err := s.store.authorizeManagementRead(ctx, p, memberFieldsCollection.require(actionList, org)); err != nil {
		return nil, err
	}
	rows, err := s.store.pool.Query(ctx, memberFieldQuery+" ORDER BY f.field_key", ParseKey[Organization](org))
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (MemberField, error) { return scanMemberField(row) })
}

func (s *ManagementService) CreateMemberField(ctx context.Context, p Principal, org, key, label string) (MemberField, error) {
	if !memberFieldKey.MatchString(key) {
		return MemberField{}, ErrInvalid
	}
	return s.changeMemberField(ctx, p, org, MemberField{Key: key, Label: label}, actionCreate)
}

func (s *ManagementService) RenameMemberField(ctx context.Context, p Principal, org, id, label string, revision int64) (MemberField, error) {
	return s.changeMemberField(ctx, p, org, MemberField{ID: id, Label: label, Revision: revision}, actionUpdate)
}

func (s *ManagementService) DeleteMemberField(ctx context.Context, p Principal, org, id, review string) error {
	if review == "" {
		return ErrInvalid
	}
	_, err := s.changeMemberField(ctx, p, org, MemberField{ID: id, Review: review}, actionDelete)
	return err
}

func (s *ManagementService) changeMemberField(ctx context.Context, p Principal, org string, in MemberField, action string) (MemberField, error) {
	var result MemberField
	if action != actionDelete && (!validText(in.Label, 128) || strings.TrimSpace(in.Label) != in.Label) {
		return result, ErrInvalid
	}
	requirement := memberFieldsCollection.require(actionCreate, org)
	if action != actionCreate {
		if !ParseKey[MemberField](in.ID).Valid() {
			return result, ErrInvalid
		}
		requirement = memberFieldResource.require(action, org, in.ID)
	}
	err := pgx.BeginFunc(ctx, s.store.pool, func(tx pgx.Tx) error {
		if err := managementLock(ctx, tx); err != nil {
			return err
		}
		if err := authorizeAll(ctx, tx, p, requirement); err != nil {
			return err
		}
		owner := ParseKey[Organization](org)
		var previous map[string]any
		if action == actionCreate {
			if err := tx.QueryRow(ctx, `INSERT INTO member_fields(organization_id,field_key,label)
    SELECT id,$2,$3 FROM organizations WHERE id=$1 RETURNING id`, owner, in.Key, in.Label).Scan(ScanKey[MemberField](&in.ID)); err != nil {
				return storageError(err)
			}
		} else {
			id := ParseKey[MemberField](in.ID)
			old, err := scanMemberField(tx.QueryRow(ctx, memberFieldQuery+" AND f.id=$2 FOR UPDATE", owner, id))
			if err != nil {
				return err
			}
			previous = map[string]any{"revision": old.Revision, "label": old.Label}
			if action == actionDelete {
				if old.Review != in.Review {
					return ErrConflict
				}
				if len(old.Mappings) > 0 {
					if err := old.detachMappings(ctx, tx, owner); err != nil {
						return err
					}
				}
				if _, err := tx.Exec(ctx, "DELETE FROM member_field_values WHERE field_id=$1", id); err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, "UPDATE member_fields SET field_key=NULL,label=NULL,revision=revision+1 WHERE id=$1", id); err != nil {
					return err
				}
				return managementEvent(ctx, tx, p, org, "", "memberField.delete", map[string]any{"id": old.ID, "key": old.Key, "label": old.Label, "deletedValues": old.ValueCount, "removedMappings": old.Mappings}, previous)
			}
			if old.Revision != in.Revision {
				return ErrConflict
			}
			if old.Label == in.Label {
				result = old
				return nil
			}
			if _, err := tx.Exec(ctx, "UPDATE member_fields SET label=$2,revision=revision+1 WHERE id=$1", id, in.Label); err != nil {
				return err
			}
		}
		var err error
		result, err = scanMemberField(tx.QueryRow(ctx, memberFieldQuery+" AND f.id=$2", owner, ParseKey[MemberField](in.ID)))
		if err != nil {
			return err
		}
		return managementEvent(ctx, tx, p, org, "", "memberField."+action, map[string]any{"id": result.ID, "key": result.Key, "label": result.Label, "revision": result.Revision}, previous)
	})
	return result, err
}

const memberValuesQuery = `SELECT f.id,f.field_key,f.label,coalesce(v.value,''),coalesce(v.revision,0)
 FROM member_fields f LEFT JOIN member_field_values v ON v.field_id=f.id AND v.member_id=$2
 WHERE f.organization_id=$1 AND f.field_key IS NOT NULL`

func scanMemberValue(row pgx.Row) (MemberFieldValue, error) {
	var v MemberFieldValue
	err := row.Scan(ScanKey[MemberField](&v.FieldID), &v.Key, &v.Label, &v.Value, &v.Revision)
	return v, storageError(err)
}

func (s *ManagementService) MemberFieldValues(ctx context.Context, p Principal, org, member string) ([]MemberFieldValue, error) {
	if err := s.store.authorizeManagementRead(ctx, p, memberValuesResource.require(actionGet, org, member)); err != nil {
		return nil, err
	}
	owner, id := ParseKey[Organization](org), ParseKey[Member](member)
	var exists bool
	if err := s.store.pool.QueryRow(ctx, "SELECT true FROM members WHERE organization_id=$1 AND id=$2", owner, id).Scan(&exists); err != nil {
		return nil, storageError(err)
	}
	rows, err := s.store.pool.Query(ctx, memberValuesQuery+" ORDER BY f.field_key", owner, id)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (MemberFieldValue, error) { return scanMemberValue(row) })
}

func (s *ManagementService) PutMemberFieldValue(ctx context.Context, p Principal, org, member, field, value string, revision int64) (MemberFieldValue, error) {
	var result MemberFieldValue
	id := ParseKey[MemberField](field)
	if !id.Valid() || revision < 0 || value != "" && (!validText(value, 1024) || strings.TrimSpace(value) != value) {
		return result, ErrInvalid
	}
	err := pgx.BeginFunc(ctx, s.store.pool, func(tx pgx.Tx) error {
		if err := managementLock(ctx, tx); err != nil {
			return err
		}
		if err := authorizeAll(ctx, tx, p, memberValuesResource.require(actionUpdate, org, member)); err != nil {
			return err
		}
		if err := lockProfileMember(ctx, tx, org, member); err != nil {
			return err
		}
		owner, person := ParseKey[Organization](org), ParseKey[Member](member)
		var err error
		result, err = scanMemberValue(tx.QueryRow(ctx, memberValuesQuery+" AND f.id=$3", owner, person, id))
		if err != nil {
			return err
		}
		if result.Revision != revision {
			return ErrConflict
		}
		if result.Value == value {
			return nil
		}
		result.Value = value
		result.Revision++
		if _, err := tx.Exec(ctx, `INSERT INTO member_field_values(field_id,organization_id,member_id,value,revision)
   VALUES($1,$2,$3,$4,$5) ON CONFLICT(field_id,member_id) DO UPDATE SET value=excluded.value,revision=excluded.revision`, id, owner, person, value, result.Revision); err != nil {
			return err
		}
		return managementEvent(ctx, tx, p, org, member, "member.customField.update", map[string]any{"fieldId": field, "key": result.Key, "revision": result.Revision, "cleared": value == ""}, map[string]any{"revision": revision})
	})
	return result, err
}
