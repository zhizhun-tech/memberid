package identity

import (
	"context"
	"net/netip"
	"strings"

	"github.com/jackc/pgx/v5"
)

// A destination authorizes only the back-channel logout transport. The host,
// port and socket must match a single enabled row in this installation.
type LogoutDestination struct {
	ID       string         `json:"id"`
	Hostname string         `json:"hostname"`
	Port     uint16         `json:"port"`
	Networks []netip.Prefix `json:"networks"`
	Enabled  bool           `json:"enabled"`
	Note     string         `json:"note"`
	Revision int64          `json:"revision"`
}

type LogoutDestinationChange struct {
	Hostname         string   `json:"hostname"`
	Port             *uint16  `json:"port"`
	Networks         []string `json:"networks"`
	Enabled          *bool    `json:"enabled"`
	Note             string   `json:"note"`
	ExpectedRevision int64    `json:"expectedRevision"`
}

func (in LogoutDestinationChange) destination() (LogoutDestination, error) {
	d := LogoutDestination{Hostname: strings.ToLower(in.Hostname), Port: 443, Note: in.Note}
	if in.Port != nil {
		d.Port = *in.Port
	}
	if in.Enabled == nil || d.Port == 0 || len(in.Hostname) > 253 || !logoutHostname.MatchString(in.Hostname) || localhostName.MatchString(in.Hostname) ||
		len(in.Networks) == 0 || len(in.Networks) > 64 || in.Note != "" && !validText(in.Note, 256) {
		return d, ErrInvalid
	}
	d.Enabled = *in.Enabled
	for _, raw := range in.Networks {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil {
			addr, e := netip.ParseAddr(raw)
			if e != nil || addr.Zone() != "" {
				return d, ErrInvalid
			}
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		if prefix != prefix.Masked() || prefix.Addr().Is4In6() || !prefix.Addr().IsPrivate() {
			return d, ErrInvalid
		}
		// Reject supernets even when their first address happens to be private.
		private := false
		for _, block := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"} {
			p := netip.MustParsePrefix(block)
			if p.Contains(prefix.Addr()) && p.Bits() <= prefix.Bits() {
				private = true
				break
			}
		}
		if !private {
			return d, ErrInvalid
		}
		d.Networks = append(d.Networks, prefix)
	}
	return d, nil
}

const readLogoutDestinations = "SELECT id,hostname,port,networks,enabled,note,revision FROM oidc_private_logout_destinations"

func scanLogoutDestination(row pgx.Row) (LogoutDestination, error) {
	var d LogoutDestination
	err := row.Scan(ScanKey[LogoutDestination](&d.ID), &d.Hostname, &d.Port, &d.Networks, &d.Enabled, &d.Note, &d.Revision)
	return d, storageError(err)
}

func (s *ManagementService) LogoutDestinations(ctx context.Context, p Principal) ([]LogoutDestination, error) {
	if err := s.store.authorizeManagementRead(ctx, p, logoutDestinations.require(actionList)); err != nil {
		return nil, err
	}
	rows, err := s.store.pool.Query(ctx, readLogoutDestinations+" ORDER BY hostname,port")
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (LogoutDestination, error) { return scanLogoutDestination(row) })
}

func (s *ManagementService) SaveLogoutDestination(ctx context.Context, p Principal, id string, in LogoutDestinationChange) (LogoutDestination, error) {
	d, err := in.destination()
	if err != nil {
		return LogoutDestination{}, err
	}
	return s.changeLogoutDestination(ctx, p, id, in.ExpectedRevision, &d)
}

func (s *ManagementService) RemoveLogoutDestination(ctx context.Context, p Principal, id string, revision int64) error {
	_, err := s.changeLogoutDestination(ctx, p, id, revision, nil)
	return err
}

func (s *ManagementService) changeLogoutDestination(ctx context.Context, p Principal, id string, revision int64, next *LogoutDestination) (LogoutDestination, error) {
	action := actionUpdate
	key := ParseKey[LogoutDestination](id)
	if id == "" && next != nil && revision == 0 {
		action = actionCreate
	} else if !key.Valid() || revision < 1 {
		return LogoutDestination{}, ErrInvalid
	} else if next == nil {
		action = actionDelete
	}
	var result LogoutDestination
	err := pgx.BeginFunc(ctx, s.store.pool, func(tx pgx.Tx) error {
		if err := managementLock(ctx, tx); err != nil {
			return err
		}
		if err := authorizeAll(ctx, tx, p, logoutDestinations.require(action)); err != nil {
			return err
		}
		var previous map[string]any
		var err error
		if action == actionCreate {
			key, err = newResourceKey[LogoutDestination]()
			if err != nil {
				return err
			}
		} else {
			old, err := scanLogoutDestination(tx.QueryRow(ctx, readLogoutDestinations+" WHERE id=$1 FOR UPDATE", key))
			if err != nil {
				return err
			}
			if old.Revision != revision {
				return ErrConflict
			}
			previous = map[string]any{"hostname": old.Hostname, "port": old.Port, "networks": old.Networks, "enabled": old.Enabled, "note": old.Note, "revision": old.Revision}
		}
		if next == nil {
			if _, err = tx.Exec(ctx, "DELETE FROM oidc_private_logout_destinations WHERE id=$1", key); err != nil {
				return err
			}
			return managementEvent(ctx, tx, p, s.store.SystemOrganizationID(), "", "oidc.logoutDestination.delete", map[string]string{"id": id}, previous)
		}
		result = *next
		result.ID, result.Revision = key.String(), revision+1
		sql := `INSERT INTO oidc_private_logout_destinations(id,hostname,port,networks,enabled,note) VALUES($1,$2,$3,$4,$5,$6)`
		if action == actionUpdate {
			sql = `UPDATE oidc_private_logout_destinations SET hostname=$2,port=$3,networks=$4,enabled=$5,note=$6,revision=revision+1 WHERE id=$1`
		}
		if _, err = tx.Exec(ctx, sql, key, result.Hostname, result.Port, result.Networks, result.Enabled, result.Note); err != nil {
			return storageError(err)
		}
		return managementEvent(ctx, tx, p, s.store.SystemOrganizationID(), "", "oidc.logoutDestination."+action, result, previous)
	})
	return result, err
}

func (s *Store) AllowsPrivateLogout(ctx context.Context, hostname string, target netip.AddrPort) (bool, error) {
	var allowed bool
	err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT FROM oidc_private_logout_destinations
 WHERE enabled AND hostname=$1 AND port=$2 AND $3::inet <<= ANY(networks))`, strings.ToLower(hostname), target.Port(), target.Addr()).Scan(&allowed)
	return allowed, err
}
