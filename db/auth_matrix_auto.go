package db

import (
	"context"
	"encoding/json"
	"log"
	"strings"
)

// ObservedIDInput is the DB-layer input for one extracted object ID.
type ObservedIDInput struct {
	ObjectType string
	Identifier string
}

// AuthMatrixSummary is the compact cross-worker auth & object ledger surfaced in
// graph_overview so the planner and sibling workers immediately see active principals,
// discovered object IDs, and untested cross-principal authorization cells.
type AuthMatrixSummary struct {
	PrincipalsCount      int                   `json:"principals_count"`
	ObservedObjectsCount int                   `json:"observed_objects_count"`
	TotalCells           int                   `json:"total_cells"`
	UntestedCells        int                   `json:"untested_cells"`
	AnomalyCells         int                   `json:"anomaly_cells"`
	Principals           []AuthPrincipalDigest `json:"principals,omitempty"`
	TopObservedObjects   []ObservedObjectItem  `json:"top_observed_objects,omitempty"`
}

type AuthPrincipalDigest struct {
	ID          int64  `json:"id"`
	RoleLabel   string `json:"role_label"`
	TenantLabel string `json:"tenant_label"`
	Fingerprint string `json:"fingerprint"`
	Status      string `json:"status"`
}

type ObservedObjectItem struct {
	ObjectType string `json:"object_type"`
	Identifier string `json:"identifier"`
	Tenant     string `json:"tenant_label"`
	ExchangeID string `json:"source_exchange_id,omitempty"`
}

// RecordTrafficAuthArtifact idempotently upserts a traffic-observed principal and its
// observed object IDs into test_principals and observed_objects, and plans cross-principal
// auth_matrix_cells for object-ID routes on that task when >= 1 principal exists.
func (d *DB) RecordTrafficAuthArtifact(
	ctx context.Context,
	taskID int64,
	host, exchangeID, authFP, authScheme, principalLabel, roleLabel string,
	ids []ObservedIDInput,
) (principalsAdded, objectsAdded, cellsPlanned int, err error) {
	if d == nil || taskID <= 0 {
		return 0, 0, 0, nil
	}
	var principalID *int64
	if authFP != "" {
		if roleLabel == "" {
			roleLabel = "member"
		}
		isGenericLabel := false
		if principalLabel == "" {
			principalLabel = "principal_" + authFP
			isGenericLabel = true
		}
		rank := 10
		switch strings.ToLower(roleLabel) {
		case "admin", "owner", "superadmin":
			rank = 90
		case "dispatcher", "staff", "operator":
			rank = 60
		case "handset", "service":
			rank = 40
		}
		// Prevent session/CSRF cookie rotation from minting 200+ duplicate generic
		// principal rows on one task: once 8 unnamed fingerprints exist for a role,
		// reuse the most recent active generic principal instead of exploding the table.
		if isGenericLabel {
			var existingID int64
			var genericCount int
			_ = d.QueryRowContext(ctx, `
SELECT COUNT(*), COALESCE(MAX(id), 0)
FROM test_principals
WHERE task_id = $1 AND role_label = $2 AND tenant_label LIKE 'principal_%' AND session_status = 'active'`,
				taskID, utf8Clean(roleLabel)).Scan(&genericCount, &existingID)
			if genericCount >= 8 && existingID > 0 {
				var exactID int64
				if d.QueryRowContext(ctx, `SELECT id FROM test_principals WHERE task_id=$1 AND vault_account_id=$2 LIMIT 1`, taskID, authFP).Scan(&exactID) == nil && exactID > 0 {
					principalID = &exactID
				} else {
					principalID = &existingID
				}
			}
		}
		if principalID == nil {
			metaBytes, _ := json.Marshal(map[string]string{
				"auth_scheme": authScheme,
				"fingerprint": authFP,
				"host":        host,
			})
			var pid int64
			var isNew bool
			qerr := d.QueryRowContext(ctx, `
INSERT INTO test_principals (task_id, vault_account_id, role_label, tenant_label, privilege_rank, auth_headers, session_status, last_verified_at)
VALUES ($1, $2, $3, $4, $5, $6::jsonb, 'active', now())
ON CONFLICT (task_id, tenant_label, role_label, vault_account_id)
DO UPDATE SET last_verified_at = now(), session_status = 'active'
RETURNING id, (xmax = 0)`,
				taskID, authFP, utf8Clean(roleLabel), utf8Clean(principalLabel), rank, string(metaBytes)).Scan(&pid, &isNew)
			if qerr != nil {
				return 0, 0, 0, qerr
			}
			principalID = &pid
			if isNew {
				principalsAdded++
			}
		}
	}

	tenant := principalLabel
	if tenant == "" {
		tenant = "anonymous"
	}
	var newObjIDs []int64
	for _, ref := range ids {
		if strings.TrimSpace(ref.ObjectType) == "" || strings.TrimSpace(ref.Identifier) == "" {
			continue
		}
		var oid int64
		var isNew bool
		qerr := d.QueryRowContext(ctx, `
INSERT INTO observed_objects (task_id, object_type, object_identifier, owner_principal_id, tenant_label, source_exchange_id)
VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (task_id, object_type, object_identifier)
DO UPDATE SET owner_principal_id = COALESCE(observed_objects.owner_principal_id, EXCLUDED.owner_principal_id)
RETURNING id, (xmax = 0)`,
			taskID, utf8Clean(ref.ObjectType), utf8Clean(ref.Identifier), principalID, utf8Clean(tenant), utf8Clean(exchangeID)).Scan(&oid, &isNew)
		if qerr != nil {
			continue
		}
		if isNew {
			objectsAdded++
			newObjIDs = append(newObjIDs, oid)
		}
	}

	// Plan auth_matrix_cells for newly observed objects (or existing objects when a new principal arrives).
	if host != "" && (len(newObjIDs) > 0 || principalsAdded > 0) {
		targetObjIDs := newObjIDs
		if len(targetObjIDs) == 0 {
			if oRows, oerr := d.QueryContext(ctx, `SELECT id FROM observed_objects WHERE task_id=$1 ORDER BY id DESC LIMIT 15`, taskID); oerr == nil {
				for oRows.Next() {
					var oid int64
					if oRows.Scan(&oid) == nil {
						targetObjIDs = append(targetObjIDs, oid)
					}
				}
				oRows.Close()
			}
		}
		if len(targetObjIDs) > 0 {
			cellsPlanned = d.planMatrixCellsForHost(ctx, taskID, host, targetObjIDs)
		}
	}
	return principalsAdded, objectsAdded, cellsPlanned, nil
}

func (d *DB) planMatrixCellsForHost(ctx context.Context, taskID int64, host string, objectIDs []int64) int {
	// Load active principals for this task.
	pRows, err := d.QueryContext(ctx, `
SELECT id, task_id, vault_account_id, role_label, tenant_label, privilege_rank, session_status
FROM test_principals WHERE task_id = $1 AND session_status = 'active' ORDER BY id LIMIT 12`, taskID)
	if err != nil {
		return 0
	}
	var principals []TestPrincipal
	for pRows.Next() {
		var p TestPrincipal
		if pRows.Scan(&p.ID, &p.TaskID, &p.VaultAccountID, &p.RoleLabel, &p.TenantLabel, &p.PrivilegeRank, &p.SessionStatus) == nil {
			principals = append(principals, p)
		}
	}
	pRows.Close()
	if len(principals) == 0 {
		return 0
	}

	// Load up to 20 object-ID or parameterized-path routes for this host (tolerating host:port).
	rRows, err := d.QueryContext(ctx, `
SELECT DISTINCT r.id, r.task_id, r.authority, r.method, r.path_template
FROM canonical_routes r
LEFT JOIN canonical_inputs i ON i.route_id = r.id
WHERE r.task_id = $1
  AND SPLIT_PART(LOWER(r.authority), ':', 1) = LOWER($2)
  AND (i.is_object_id = true OR r.path_template LIKE '%{%')
ORDER BY r.id DESC LIMIT 20`, taskID, stripHostPort(host))
	if err != nil {
		return 0
	}
	var routes []CanonicalRoute
	for rRows.Next() {
		var r CanonicalRoute
		if rRows.Scan(&r.ID, &r.TaskID, &r.Authority, &r.Method, &r.PathTemplate) == nil {
			routes = append(routes, r)
		}
	}
	rRows.Close()
	if len(routes) == 0 {
		return 0
	}

	planned := 0
	for _, oid := range objectIDs {
		var obj ObservedObject
		if d.QueryRowContext(ctx, `SELECT id, task_id, object_type, object_identifier, owner_principal_id, tenant_label FROM observed_objects WHERE id=$1`, oid).
			Scan(&obj.ID, &obj.TaskID, &obj.ObjectType, &obj.ObjectIdentifier, &obj.OwnerPrincipalID, &obj.TenantLabel) != nil {
			continue
		}
		for _, r := range routes {
			cells := PlanAuthMatrixCells(r, &obj, principals)
			for _, cell := range cells {
				if cell.Relation == "owner" {
					continue // only queue cross-principal / unauthenticated authorization tests
				}
				res, ierr := d.ExecContext(ctx, `
INSERT INTO auth_matrix_cells (task_id, route_id, object_id, actor_principal_id, relation, verdict)
SELECT $1::bigint, $2::bigint, $3::bigint, $4::bigint, $5::text, 'untested'
WHERE NOT EXISTS (
  SELECT 1 FROM auth_matrix_cells
  WHERE task_id=$1::bigint AND route_id=$2::bigint
    AND COALESCE(object_id, 0::bigint) = COALESCE($3::bigint, 0::bigint)
    AND COALESCE(actor_principal_id, 0::bigint) = COALESCE($4::bigint, 0::bigint)
    AND relation=$5::text
)`, taskID, cell.RouteID, cell.ObjectID, cell.ActorPrincipalID, cell.Relation)
				if ierr != nil {
					log.Printf("[auth-matrix] insert cell task=%d route=%d relation=%s failed: %v", taskID, cell.RouteID, cell.Relation, ierr)
				} else if n, _ := res.RowsAffected(); n > 0 {
					planned++
				}
			}
		}
	}
	return planned
}

// AuthMatrixSummaryForTask returns counts and top entries for the task's principals,
// observed objects, and auth matrix cells so the planner can dispatch targeted BOLA/BFLA.
func (d *DB) AuthMatrixSummaryForTask(ctx context.Context, taskID int64) (AuthMatrixSummary, error) {
	var out AuthMatrixSummary
	if d == nil || taskID <= 0 {
		return out, nil
	}
	_ = d.QueryRowContext(ctx, `SELECT COUNT(*) FROM test_principals WHERE task_id=$1`, taskID).Scan(&out.PrincipalsCount)
	_ = d.QueryRowContext(ctx, `SELECT COUNT(*) FROM observed_objects WHERE task_id=$1`, taskID).Scan(&out.ObservedObjectsCount)
	_ = d.QueryRowContext(ctx, `
SELECT COUNT(*),
       COUNT(*) FILTER (WHERE verdict = 'untested'),
       COUNT(*) FILTER (WHERE verdict = 'anomaly_candidate')
FROM auth_matrix_cells WHERE task_id=$1`, taskID).Scan(&out.TotalCells, &out.UntestedCells, &out.AnomalyCells)

	if pRows, err := d.QueryContext(ctx, `
SELECT id, role_label, tenant_label, vault_account_id, session_status
FROM test_principals WHERE task_id=$1 ORDER BY privilege_rank DESC, id DESC LIMIT 12`, taskID); err == nil {
		for pRows.Next() {
			var p AuthPrincipalDigest
			if pRows.Scan(&p.ID, &p.RoleLabel, &p.TenantLabel, &p.Fingerprint, &p.Status) == nil {
				out.Principals = append(out.Principals, p)
			}
		}
		pRows.Close()
	}

	if oRows, err := d.QueryContext(ctx, `
SELECT object_type, object_identifier, tenant_label, source_exchange_id
FROM observed_objects WHERE task_id=$1 ORDER BY id DESC LIMIT 20`, taskID); err == nil {
		for oRows.Next() {
			var o ObservedObjectItem
			if oRows.Scan(&o.ObjectType, &o.Identifier, &o.Tenant, &o.ExchangeID) == nil {
				out.TopObservedObjects = append(out.TopObservedObjects, o)
			}
		}
		oRows.Close()
	}
	return out, nil
}
