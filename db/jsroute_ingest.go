package db

import (
	"fmt"
	"strings"
)

// IngestRouteAssets registers routes mined from a bundle as endpoint assets for one
// task, anchored on the bundle's host. Routes are leads: the planner still has to
// request them before anything becomes an observation or finding.
func (d *DB) IngestRouteAssets(taskID int64, sourceHost string, routes []string) (int, error) {
	as := d.Assets()
	if as == nil {
		return 0, fmt.Errorf("asset store is not enabled")
	}
	return as.IngestRouteAssets(taskID, sourceHost, routes)
}

// IngestRouteAssets registers mined routes as GET endpoint assets for one task,
// anchored on the bundle's host.
func (as *AssetStore) IngestRouteAssets(taskID int64, sourceHost string, routes []string) (int, error) {
	if taskID <= 0 {
		return 0, fmt.Errorf("task id is required")
	}
	host := DomainKey(sourceHost)
	if host == "" {
		return 0, fmt.Errorf("source host is required")
	}
	registered := 0
	for _, route := range routes {
		route = strings.TrimSpace(route)
		if !strings.HasPrefix(route, "/") {
			continue
		}
		if _, err := as.UpsertEndpoint(UpsertEndpointReq{
			URL: "https://" + host + route, Method: "GET", TaskID: taskID,
		}); err != nil {
			return registered, fmt.Errorf("ingest route %s: %w", route, err)
		}
		registered++
	}
	return registered, nil
}
