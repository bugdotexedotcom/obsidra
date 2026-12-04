package db

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"testing"
)

func TestIsNoiseCanonicalPath(t *testing.T) {
	noise := []string{
		"/_Incapsula_Resource",
		"/cdn-cgi/challenge-platform/scripts/jsd/main.js",
		"/assets/app.bundle.js",
		"/static/logo.png",
		"/styles/main.css",
		"/fonts/inter.woff2",
		"/sitemap_index.xml",
		"/robots.txt",
		"/favicon.ico",
	}
	for _, p := range noise {
		if !IsNoiseCanonicalPath(p) {
			t.Fatalf("expected %q to be classified as noise", p)
		}
	}
	signal := []string{
		"/api/v1/users/{id}",
		"/graphql",
		"/v3/api-docs",
		"/oauth/token",
		"/v1/export.json",
		"/admin/settings",
	}
	for _, p := range signal {
		if IsNoiseCanonicalPath(p) {
			t.Fatalf("expected %q NOT to be classified as noise", p)
		}
	}
}

func TestHostClusterKeyCollapsesClonesAndPreservesDistinctEnvs(t *testing.T) {
	a := HostClusterKey("developerdemogvgtqh.retail.lightspeed.app")
	b := HostClusterKey("developerdemoqagsfx.retail.lightspeed.app")
	if a != b || a != "developerdemo*.retail.lightspeed.app" {
		t.Fatalf("ephemeral tenant clones did not collapse: a=%q b=%q", a, b)
	}

	r1 := HostClusterKey("api-us-east-1-a.idea.regions.com")
	r2 := HostClusterKey("api-us-east-2-b.idea.regions.com")
	if r1 != r2 {
		t.Fatalf("regional replicas did not collapse: r1=%q r2=%q", r1, r2)
	}

	b1 := HostClusterKey("behavioral3.regions.com")
	b2 := HostClusterKey("behavioral6.regions.com")
	if b1 != b2 {
		t.Fatalf("numbered telemetry shards did not collapse: b1=%q b2=%q", b1, b2)
	}

	// Distinct non-prod environments must NOT collapse together.
	d8 := HostClusterKey("onlinebanking-d8.rgbk.com")
	q8 := HostClusterKey("onlinebanking-q8.rgbk.com")
	if d8 == q8 {
		t.Fatalf("distinct d8 and q8 environments should not collapse: %q", d8)
	}
}

func TestScoreWildcardHostDemotesBrochurewareAndSaturatedHosts(t *testing.T) {
	brochure := WildcardHostScore{
		Authority:      "www.sabal.com",
		TotalRoutes:    697,
		NoiseRoutes:    495,
		AppRoutes:      202,
		AuthRoutes:     0,
		MutatingRoutes: 0,
		APIRoutes:      6,
		UntestedInputs: 12,
	}
	careers := WildcardHostScore{
		Authority:      "careers.regions.com",
		TotalRoutes:    15,
		AppRoutes:      14,
		MutatingRoutes: 3,
		Technologies:   []string{"Phenom People"},
	}
	telemetry := WildcardHostScore{
		Authority:      "behavioral3.regions.com",
		TotalRoutes:    40,
		AppRoutes:      40,
		MutatingRoutes: 39,
		APIRoutes:      39,
	}
	crmAPI := WildcardHostScore{
		Authority:      "crm-profile-prc-api-v1.api.regions.com",
		TotalRoutes:    25,
		NoiseRoutes:    1,
		AppRoutes:      24,
		MutatingRoutes: 6,
		APIRoutes:      12,
		UntestedInputs: 8,
		ObjectIDInputs: 3,
	}
	unprobedDev := WildcardHostScore{
		Authority:       "eap-api-dev.rgbk.com",
		IsSecondaryRoot: true,
	}
	saturated := WildcardHostScore{
		Authority:         "my.ecwid.com",
		TotalRoutes:       100,
		AppRoutes:         90,
		AuthRoutes:        20,
		MutatingRoutes:    15,
		IntentsSpent:      32,
		ConfirmedFindings: 0,
	}

	ScoreWildcardHost(&brochure)
	ScoreWildcardHost(&careers)
	ScoreWildcardHost(&telemetry)
	ScoreWildcardHost(&crmAPI)
	ScoreWildcardHost(&unprobedDev)
	ScoreWildcardHost(&saturated)

	if crmAPI.Score <= brochure.Score {
		t.Fatalf("crmAPI (%d) must beat static brochureware (%d)", crmAPI.Score, brochure.Score)
	}
	if unprobedDev.Score <= brochure.Score {
		t.Fatalf("unprobed secondary-root dev API (%d) must beat brochureware (%d)", unprobedDev.Score, brochure.Score)
	}
	if unprobedDev.Status != "unprobed_scout" {
		t.Fatalf("unprobedDev status = %q, want unprobed_scout", unprobedDev.Status)
	}
	if careers.Status != "low_ev_trap" {
		t.Fatalf("careers status = %q (score=%d, traps=%v), want low_ev_trap", careers.Status, careers.Score, careers.TrapTags)
	}
	if telemetry.Status != "low_ev_trap" {
		t.Fatalf("telemetry status = %q (score=%d, traps=%v), want low_ev_trap", telemetry.Status, telemetry.Score, telemetry.TrapTags)
	}
	if saturated.Status != "saturated" {
		t.Fatalf("saturated host status = %q (score=%d), want saturated", saturated.Status, saturated.Score)
	}
}

func TestIngestCanonicalAuthSchemeAndNoiseFilter(t *testing.T) {
	d := openScratchDB(t, "_wide_auth_it")
	task, err := d.CreateTask("wide-auth", "Test https://api.example.com and https://www.example.com", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID) }()

	// Noise path is rejected cleanly.
	if rid, err := d.IngestCanonicalEndpointWithAuth(context.Background(), task.ID, nil,
		"https://www.example.com/_Incapsula_Resource?SWJIYLWA=1", "GET", "traffic", nil, "none"); err != nil || rid != 0 {
		t.Fatalf("expected Incapsula noise path to be skipped, got rid=%d err=%v", rid, err)
	}
	if rid, err := d.IngestCanonicalEndpointWithAuth(context.Background(), task.ID, nil,
		"https://www.example.com/static/hero.png", "GET", "traffic", nil, "none"); err != nil || rid != 0 {
		t.Fatalf("expected static png to be skipped, got rid=%d err=%v", rid, err)
	}

	// Auth scheme upgrades: unknown -> none -> bearer -> multi (never downgrades back to none).
	rid, err := d.IngestCanonicalEndpointWithAuth(context.Background(), task.ID, nil,
		"https://api.example.com/v1/orders", "POST", "traffic", nil, "none")
	if err != nil || rid == 0 {
		t.Fatalf("ingest none: rid=%d err=%v", rid, err)
	}
	_, err = d.IngestCanonicalEndpointWithAuth(context.Background(), task.ID, nil,
		"https://api.example.com/v1/orders", "POST", "traffic", nil, "bearer")
	if err != nil {
		t.Fatal(err)
	}
	_, err = d.IngestCanonicalEndpointWithAuth(context.Background(), task.ID, nil,
		"https://api.example.com/v1/orders", "POST", "traffic", nil, "none")
	if err != nil {
		t.Fatal(err)
	}
	var scheme string
	if err := d.QueryRow(`SELECT auth_scheme FROM canonical_routes WHERE id=$1`, rid).Scan(&scheme); err != nil {
		t.Fatal(err)
	}
	if scheme != "bearer" {
		t.Fatalf("auth_scheme = %q, want bearer (must not downgrade to none)", scheme)
	}
	_, err = d.IngestCanonicalEndpointWithAuth(context.Background(), task.ID, nil,
		"https://api.example.com/v1/orders", "POST", "traffic", nil, "api_key")
	if err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT auth_scheme FROM canonical_routes WHERE id=$1`, rid).Scan(&scheme); err != nil {
		t.Fatal(err)
	}
	if scheme != "multi" {
		t.Fatalf("auth_scheme = %q, want multi after bearer+api_key", scheme)
	}
}

func TestSyncReconObservationsStratifiedPerHost(t *testing.T) {
	d := openScratchDB(t, "_wide_sync_it")
	task, err := d.CreateTask("wide-sync", "Wide test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID) }()
	as := d.Assets()
	if err := as.upsertTaskScope(TaskScope{TaskID: task.ID, Kind: "root_domain", Domain: "example.com", Source: "manual"}); err != nil {
		t.Fatal(err)
	}

	// Insert older high-signal endpoints on host B first, then 80 newer URLs on host A
	// plus static noise. Stratified sync must promote BOTH hosts and drop static noise.
	for i := 0; i < 5; i++ {
		_, err := d.Exec(`INSERT INTO recon_observations(task_id, kind, canonical, method) VALUES ($1, 'endpoint', $2, 'GET')`,
			task.ID, fmt.Sprintf("https://dev-api.example.com/v1/accounts/%d?include=roles", i+1))
		if err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 80; i++ {
		_, err := d.Exec(`INSERT INTO recon_observations(task_id, kind, canonical, method) VALUES ($1, 'endpoint', $2, 'GET')`,
			task.ID, fmt.Sprintf("https://www.example.com/page-%d", i+1))
		if err != nil {
			t.Fatal(err)
		}
	}
	_, _ = d.Exec(`INSERT INTO recon_observations(task_id, kind, canonical, method) VALUES ($1, 'endpoint', 'https://www.example.com/logo.png', 'GET')`, task.ID)

	n, err := d.SyncReconObservationsToCanonical(context.Background(), task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		t.Fatalf("expected synced > 0")
	}
	var devRoutes, wwwRoutes, pngRoutes int
	_ = d.QueryRow(`SELECT count(*) FROM canonical_routes WHERE task_id=$1 AND authority='dev-api.example.com'`, task.ID).Scan(&devRoutes)
	_ = d.QueryRow(`SELECT count(*) FROM canonical_routes WHERE task_id=$1 AND authority='www.example.com'`, task.ID).Scan(&wwwRoutes)
	_ = d.QueryRow(`SELECT count(*) FROM canonical_routes WHERE task_id=$1 AND path_template LIKE '%.png'`, task.ID).Scan(&pngRoutes)
	if devRoutes == 0 {
		t.Fatalf("stratified sync failed to promote older host dev-api.example.com")
	}
	if wwwRoutes > 40 {
		t.Fatalf("www.example.com exceeded per-host quota 40: got %d", wwwRoutes)
	}
	if pngRoutes != 0 {
		t.Fatalf("static png should not be synced, got %d", pngRoutes)
	}
}

func TestListWildcardHostPortfolioSurfacesUnprobedAndCollapsesClones(t *testing.T) {
	d := openScratchDB(t, "_wide_portfolio_it")
	task, err := d.CreateTask("wide-portfolio", "Program wide hunt", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID) }()
	as := d.Assets()
	for _, sc := range []TaskScope{
		{TaskID: task.ID, Kind: "root_domain", Domain: "acme.com", Source: "manual"},
		{TaskID: task.ID, Kind: "root_domain", Domain: "acquired.io", Source: "manual"},
		{TaskID: task.ID, Kind: "subdomain", Domain: "api-staging.acquired.io", Source: "manual"},
		{TaskID: task.ID, Kind: "subdomain", Domain: "developerdemoaaaa1.acme.com", Source: "manual"},
		{TaskID: task.ID, Kind: "subdomain", Domain: "developerdemobbbb2.acme.com", Source: "manual"},
		{TaskID: task.ID, Kind: "subdomain", Domain: "careers.acme.com", Source: "manual"},
		{TaskID: task.ID, Kind: "subdomain", Domain: "app.acme.com", Source: "manual"},
	} {
		if err := as.upsertTaskScope(sc); err != nil {
			t.Fatal(err)
		}
	}

	// Simulate 14 intents burned on app.acme.com across two path prefixes with 0 findings -> saturated.
	for i := 0; i < 8; i++ {
		_, _, _ = as.RecordSurfaceIntentSpend(task.ID, "app.acme.com/api")
	}
	for i := 0; i < 6; i++ {
		_, _, _ = as.RecordSurfaceIntentSpend(task.ID, "app.acme.com/dashboard")
	}
	_, _ = d.IngestCanonicalEndpointWithAuth(context.Background(), task.ID, nil,
		"https://app.acme.com/api/v1/profile", "GET", "traffic", nil, "bearer")

	p, err := d.ListWildcardHostPortfolio(context.Background(), task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !p.IsWideScope {
		t.Fatalf("expected IsWideScope=true, got false (hosts=%d roots=%d)", p.TotalHostsInScope, p.DistinctRootDomains)
	}
	if p.UnprobedHosts < 2 {
		t.Fatalf("expected unprobed hosts surfaced, got %d", p.UnprobedHosts)
	}
	foundUnprobed := false
	for _, u := range p.UnprobedScoutCandidates {
		if u.Authority == "api-staging.acquired.io" && u.IsSecondaryRoot {
			foundUnprobed = true
		}
	}
	if !foundUnprobed {
		t.Fatalf("expected api-staging.acquired.io in UnprobedScoutCandidates, got %+v", p.UnprobedScoutCandidates)
	}
	foundSat := false
	for _, s := range p.SaturatedHosts {
		if s.Authority == "app.acme.com" && s.IntentsSpent == 14 {
			foundSat = true
		}
	}
	if !foundSat {
		t.Fatalf("expected app.acme.com (14 intents) in SaturatedHosts, got %+v", p.SaturatedHosts)
	}
	foundCluster := false
	for _, cl := range p.CollapsedClusters {
		if strings.Contains(cl, "developerdemo*.acme.com") && strings.Contains(cl, "2 hosts") {
			foundCluster = true
		}
	}
	if !foundCluster {
		t.Fatalf("expected collapsed developerdemo*.acme.com cluster, got %v", p.CollapsedClusters)
	}
}

func TestDeleteCriticalSystemDirPatternAllowsTmpAndBlocksSystemPaths(t *testing.T) {
	re := regexp.MustCompile(deleteCriticalSystemDirPattern)
	allowed := []string{
		`rm -f /tmp/o.$$`,
		`rm -f /app/data/tasks/2/i320/out.html`,
		`rm "/tmp/probe.json"`,
	}
	for _, cmd := range allowed {
		if re.MatchString(cmd) {
			t.Fatalf("ordinary temp/workspace rm should NOT be blocked: %q", cmd)
		}
	}
	blocked := []string{
		`rm -f /`,
		`rm -f /*`,
		`rm -f / ; echo done`,
		`rm -f /etc/passwd`,
		`rm /usr/bin/curl`,
		`rm -f /root/.ssh/authorized_keys`,
	}
	for _, cmd := range blocked {
		if !re.MatchString(cmd) {
			t.Fatalf("critical system path rm MUST be blocked: %q", cmd)
		}
	}
}
