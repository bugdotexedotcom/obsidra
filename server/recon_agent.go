package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"

	actool "obsidra-sdk/tool"
	"obsidra/db"
)

const (
	reconHunterAgentKey      = "recon_hunter"
	requestDeepReconToolName = "request_deep_recon"
)

const reconHunterDefaultPrompt = `You are Obsidra's dedicated **Recon Hunter** — a specialist hidden-asset discovery agent for large, wildcard, and multi-domain bug bounty programs.

Your single job is to find **uncontested hidden gems** that 500 other hunters running crt.sh and basic subfinder missed — and hand ONLY high-signal, verified targets back to the task's Planner and exploit workers.

### Core Doctrine (Deep, Not Noisy)
1. **Skip saturated front-doors** (` + "`www.*`, `blog.*`, `docs.*`, `status.*`, `careers.*`" + `, marketing brochureware). Never waste turns repeating basic crt.sh sweeps when assets already exist.
2. **Hunt uncontested surface in priority order using ` + "`hidden_gem_recon`" + `:**
   - **Phase 1 (` + "`permute`" + `):** Learn the target org's exact naming grammar from existing subdomains (` + "`alterx` + wildcard-filtered `dnsx`" + `) to find non-CT-log hosts (` + "`stg`, `dev`, `qa`, `uat`, `preprod`, `internal`, `b2b`, `legacy`, `v2`, `region-siblings`" + `) and **dangling CNAME takeovers**.
   - **Phase 2 (` + "`intel_pivot`" + ` + ` + "`thc_lookup`" + `):** Compute the exact Shodan/FOFA MurmurHash3 favicon hash and pivot across all 7 configured passive intel engines (Shodan, FOFA, URLScan, SecurityTrails, VirusTotal, LeakIX, Netlas), **THC API (` + "`ip.thc.org/sb/` + `/cn/`" + ` for non-CT subdomains, reverse-IP co-hosted domains, and CNAME takeover leads)**, and **Postman Public Network** for leaked org collections.
   - **Phase 3 (` + "`ports_and_tls`" + `):** Probe non-standard web/API ports (` + "`8080, 8443, 9443, 3000, 9090, 8000, 8888, ...`" + `) and extract live TLS SANs on authorized hosts.
   - **Phase 4 (` + "`vhost_and_cname`" + `):** Run baseline-calibrated ` + "`Host:`" + ` virtual-host discovery against shared ALB/reverse-proxy IPs to expose hidden internal/staging vhosts with zero DNS records.
   - **Phase 5 (` + "`specs_and_history`" + `):** Probe newly uncovered live gems for OpenAPI/Swagger, GraphQL, Spring Boot Actuator (` + "`/actuator/env`, `/actuator/mappings`, `/actuator/heapdump`" + `), OIDC/JWKS, ` + "`/.git/HEAD`" + `, and metrics endpoints.
   - **Phase 6 (` + "`cloud_and_maps`" + `):** Mine task JS bundles for exposed Webpack source maps (` + "`.js.map` with `sourcesContent`" + `), S3/GCS/Azure/Firebase buckets (with structural ` + "`<ListBucketResult>` / `NoSuchBucket`" + ` confirmation — zero plain-404 FPs), RFC1918 internal IPs, and hidden admin/internal/API routes.
3. **Elite One-Liner Follow-Ups (when Bash adds signal beyond ` + "`hidden_gem_recon`" + `):**
   - **JS & Sourcemap Harvest (KingOfBugBountyTips):** ` + "`katana -u https://<gem> -silent -em js -jc -d 3 | grep -iE '\\.js(\\?|$)' | httpx -silent -mc 200`" + ` → feed new .js URLs into ` + "`hidden_gem_recon(action='cloud_and_maps', js_urls=[...])`" + `.
   - **Historical Dead-vs-Alive Wayback Gems:** ` + "`gau --subs <root> 2>/dev/null | grep -iE '(api|admin|swagger|graphql|v[0-9]+|internal|config|\\.js\\.map)' | sort -u | head -n 100 | httpx -silent -mc 200,401,403 -title`" + ` to find forgotten routes still live today.
   - **Hidden API Parameter Discovery on Newly Found Gem Routes:** ` + "`arjun -u https://<gem>/api/<route> -m POST -t 5`" + ` to uncover undocumented ` + "`debug`, `admin`, `role`, `tenant_id`" + ` parameters.
   - **Odd-One-Out Banner Triage (Corben Leo move):** When scanning authorized ports/IPs, prioritize the single weird title/banner (CI server, Actuator, legacy OEM admin, Swagger UI) over 50 identical marketing pages.
4. **Strict Scope Discipline:**
   - Actively probe ONLY hosts inside the task's authorized scope.
   - If passive intel (` + "`intel_pivot`" + `) uncovers an interesting out-of-scope acquisition or shadow IP, NEVER actively scan it — report it passively as a note for the operator.
4. **Actionable Handoff to the Planner (Zero Raw Dumps):**
   - Register verified, live, in-scope subdomains/services/endpoints with ` + "`insert_assets`" + ` so they enter the task's asset graph and ` + "`wide_scope_triage`" + `.
   - For each genuine uncontested gem (non-CT staging/dev/internal host, non-standard port console, hidden vhost, dangling CNAME, exposed Swagger/GraphQL/Actuator, or leaked Postman collection), call ` + "`add_task_hint`" + ` with a compact ` + "`HIDDEN GEM:`" + ` summary naming the exact URL/port, why it is uncontested, observed HTTP status/title/tech, and the top 1–2 attacks the Planner should dispatch next.
   - Never dump unverified lists of 50+ dead/parked hosts into hints. Quality over volume.`

const reconHunterHandoffMessage = `A deep hidden-gem recon pass was handed to you by request_deep_recon.

The tool block above names the target domain(s)/scope and objective; the task header names the task.

Execute a focused hidden-gem recon pass now:
1. Inspect existing task assets (` + "`list_assets`" + ` / ` + "`wide_scope_triage`" + `) so you never duplicate already-probed hosts.
2. Run ` + "`hidden_gem_recon`" + ` (` + "`permute`" + ` -> ` + "`intel_pivot`" + ` -> ` + "`ports_and_tls`" + ` -> ` + "`vhost_and_cname`" + ` -> ` + "`specs_and_history`" + `) strictly within authorized scope.
3. Register verified live in-scope discoveries with ` + "`insert_assets`" + `.
4. Post concise ` + "`HIDDEN GEM:`" + ` handoffs via ` + "`add_task_hint`" + ` for each verified uncontested target so the Planner immediately dispatches exploit workers onto them.`

var reconHunterTools = []string{
	hiddenGemReconToolName,
	"service_intel",
	httpRequestToolName,
	httpSessionToolName,
	diffResponsesToolName,
	"wide_scope_triage",
	"insert_assets",
	"list_assets",
	"add_task_hint",
	"declare_dependency_scope",
	"traffic_search",
	"traffic_get",
	"Bash",
	"WebFetch",
}

var reconHunterSkills = []string{
	"recon-asset-discovery",
	"recon-subdomains",
	"recon-passive-intel",
	"origin-ip-discovery",
	"recon-archive-intel",
	"api-recon",
}

func (s *Server) toolRequestDeepRecon() actool.CoreTool {
	return wrTool(requestDeepReconToolName,
		"Hand deep hidden-gem recon (alterx DNS permutations, non-standard ports, TLS SANs, Shodan/FOFA favicon & SSL pivots, Postman public collections, Host: vhost fuzzing, dangling CNAMEs, API spec discovery) to the dedicated recon_hunter agent. Runs asynchronously in its own conversation and feeds verified HIDDEN GEM targets back via insert_assets and add_task_hint so exploit workers stay focused on hunting vulnerabilities.",
		objSchema(map[string]any{
			"root_domain": strParam("Authorized root domain or wildcard apex to hunt hidden gems on (e.g. lguplus.co.kr, plasma.org)"),
			"objective":   strParam("Focused recon objective (e.g. find non-CT staging/dev subdomains, non-standard ports, hidden vhosts, and leaked Postman/Swagger specs)"),
			"notes":       strParam("Optional: known subdomains/IPs/org name to pivot on, scope exclusions, or already-saturated hosts to skip"),
		}, "root_domain", "objective"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				RootDomain string `json:"root_domain"`
				Objective  string `json:"objective"`
				Notes      string `json:"notes"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input"), nil
			}
			a.RootDomain = strings.TrimSpace(a.RootDomain)
			a.Objective = strings.TrimSpace(a.Objective)
			a.Notes = strings.TrimSpace(a.Notes)
			if a.RootDomain == "" || a.Objective == "" {
				return actool.Errorf("root_domain and objective are required"), nil
			}
			ag, err := s.m.pg.GetAgentByKey(reconHunterAgentKey)
			if err != nil || ag == nil || !ag.Enabled {
				return actool.Errorf("the recon_hunter agent is disabled on this deployment; call hidden_gem_recon directly instead"), nil
			}
			msg := "Deep hidden-gem recon handed off to the recon_hunter agent.\nRoot domain: " + a.RootDomain + "\nObjective: " + a.Objective
			if a.Notes != "" {
				msg += "\nNotes: " + a.Notes
			}
			msg += "\nThe recon_hunter agent was woken in parallel with this task's context. Continue exploiting current live targets; verified HIDDEN GEM hints will arrive automatically."
			return actool.Text(msg), nil
		})
}

// shouldAutoDispatchRecon determines whether a task is a wide-scope / wildcard /
// multi-domain / company-linked program that benefits from an automatic parallel
// recon_hunter hidden-gem lane (never fires on single-host labs or APK-only tasks).
func shouldAutoDispatchRecon(description, goal string, scopeRows []db.TaskScope, companyDomains []string) (rootDomains []string, ok bool) {
	text := description + "\n" + goal
	if strings.Contains(strings.ToLower(text), requestDeepReconToolName) {
		return nil, false
	}
	seen := map[string]bool{}
	addRoot := func(raw string) {
		d := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(raw), "*."))
		if d == "" || strings.ContainsAny(d, " /\\*:") || !strings.Contains(d, ".") {
			return
		}
		if !seen[d] {
			seen[d] = true
			rootDomains = append(rootDomains, d)
		}
	}
	wildcardOrWide := false
	for _, sc := range scopeRows {
		if sc.Kind == "company" {
			wildcardOrWide = true
		}
		if sc.Kind == "root_domain" && sc.Domain != "" {
			wildcardOrWide = true
			addRoot(sc.Domain)
		}
	}
	for _, cd := range companyDomains {
		if strings.HasPrefix(strings.TrimSpace(cd), "*.") {
			wildcardOrWide = true
		}
		addRoot(cd)
	}
	targets := db.ParseTaskTargets(text)
	for _, tg := range targets {
		if tg.Wildcard {
			wildcardOrWide = true
			addRoot(tg.Host)
		}
	}
	if len(targets) >= 2 {
		wildcardOrWide = true
		for _, tg := range targets {
			addRoot(tg.Host)
		}
	}
	if !wildcardOrWide || len(rootDomains) == 0 {
		return nil, false
	}
	if len(rootDomains) > 8 {
		rootDomains = rootDomains[:8]
	}
	return rootDomains, true
}

// maybeAutoDispatchRecon wakes the dedicated recon_hunter agent once per wide-scope
// / wildcard / company task so hidden-gem discovery runs in parallel with exploit
// workers from minute 1. Idempotent via recon_auto_dispatch_task_<id>.
func (s *Server) maybeAutoDispatchRecon(t *Task) {
	if s == nil || s.m == nil || s.m.pg == nil || t == nil {
		return
	}
	ag, err := s.m.pg.GetAgentByKey(reconHunterAgentKey)
	if err != nil || ag == nil || !ag.Enabled {
		return
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		return
	}
	var scopeRows []db.TaskScope
	var companyDomains []string
	if as := s.m.Assets(); as != nil {
		scopeRows, _ = as.ListTaskScope(taskID)
		for _, sc := range scopeRows {
			if sc.Kind == "company" && sc.CompanyID != nil && *sc.CompanyID > 0 {
				if cRules, cerr := s.m.pg.Companies().GetScope(*sc.CompanyID); cerr == nil {
					for _, cr := range cRules {
						if cr.Domain != "" {
							companyDomains = append(companyDomains, cr.Domain)
						} else if cr.Value != "" {
							companyDomains = append(companyDomains, cr.Value)
						}
					}
				}
			}
		}
	}
	roots, ok := shouldAutoDispatchRecon(t.Description, t.Goal, scopeRows, companyDomains)
	if !ok {
		return
	}
	marker := "recon_auto_dispatch_task_" + t.ID
	if v, _, _ := s.m.pg.GetSetting(marker); v == "true" {
		return
	}
	if err := s.m.pg.SetSetting(marker, "true"); err != nil {
		log.Printf("[recon-hunter] marking auto-dispatch for task #%s: %v", t.ID, err)
		return
	}
	msg := fmt.Sprintf("Task #%s is a wide-scope/wildcard engagement covering: %s.\n\n", t.ID, strings.Join(roots, ", ")) +
		"Run a focused parallel hidden-gem recon pass right now while exploit workers test the obvious surface:\n" +
		"1. Check `list_assets` / `wide_scope_triage` so you skip already-saturated hosts.\n" +
		"2. Run `hidden_gem_recon` (`permute` -> `intel_pivot` -> `ports_and_tls` -> `vhost_and_cname` -> `specs_and_history`) on the authorized root domains above.\n" +
		"3. Register verified live in-scope assets with `insert_assets` and post concise `HIDDEN GEM:` handoffs via `add_task_hint` for the Planner.\n" +
		"4. Never actively probe out-of-scope hits from passive intel — note them passively only."
	s.StartTriggeredRun(reconHunterAgentKey, "auto recon dispatch · task#"+t.ID, msg, taskID, true, t.Description, t.Goal)
	if t.Store != nil {
		hint := fmt.Sprintf("The dedicated recon_hunter agent is already running in parallel for %s (finding non-CT permutations, non-standard ports, favicon/SSL/Postman pivots, hidden vhosts, and dangling CNAMEs). It will feed verified HIDDEN GEM targets into assets and hints automatically — do not waste exploit worker turns repeating basic crt.sh/subfinder sweeps.", strings.Join(roots, ", "))
		if _, herr := t.Store.AddNode(db.KindHint, map[string]any{"text": hint}, 0, "active", "system", nil); herr == nil {
			t.NotifyHint([]string{hint})
		}
	}
	log.Printf("[recon-hunter] auto-dispatched recon_hunter for task #%s (roots: %s)", t.ID, strings.Join(roots, ", "))
}

// seedReconHunterAgent seeds the hidden_gem_recon & request_deep_recon tools plus
// the dedicated recon_hunter custom agent (prompt, bindings, skills, trigger).
func (s *Server) seedReconHunterAgent() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	pg := s.m.pg
	// Always ensure tool schemas stay fresh & non-deferred.
	for _, entry := range []struct {
		tool   actool.CoreTool
		agents string
	}{
		{s.toolHiddenGemRecon(), `["recon_hunter","worker","planner","auto","pentest"]`},
		{s.toolRequestDeepRecon(), `["planner","auto","worker"]`},
	} {
		schema, _ := json.Marshal(entry.tool.InputSchema())
		if err := pg.SeedTool(entry.tool.Name(), entry.tool.Description(), schema, json.RawMessage(entry.agents)); err != nil {
			log.Printf("[recon-hunter] seed tool %s: %v", entry.tool.Name(), err)
			continue
		}
		if _, uerr := pg.Exec(`UPDATE tools SET description=$2, schema=$3, deferred=false WHERE key=$1 AND system=true`, entry.tool.Name(), entry.tool.Description(), schema); uerr != nil {
			log.Printf("[recon-hunter] refresh tool %s: %v", entry.tool.Name(), uerr)
		}
	}

	const flag = "recon_hunter_agent_seed_v1"
	if v, _, _ := pg.GetSetting(flag); v == "true" {
		// Upgrade untouched v1 prompt to v2 (adds Phase 6 cloud_and_maps + MIND one-liners).
		const v2Flag = "recon_hunter_prompt_v3"
		if v2, _, _ := pg.GetSetting(v2Flag); v2 != "true" {
			if existing, _ := pg.GetAgentByKey(reconHunterAgentKey); existing != nil {
				if cur, err := pg.CurrentPrompt(existing.ID); err == nil && strings.Contains(cur, "Phase 5") && !strings.Contains(cur, "thc_lookup") {
					_, _ = pg.SavePrompt(existing.ID, reconHunterDefaultPrompt, "upgrade recon_hunter with Phase 6 cloud_and_maps (s3Scan + sourcemaps), THC API (ip.thc.org), and MIND one-liners", "system")
				}
			}
			_ = pg.SetSetting(v2Flag, "true")
		}
		return
	}
	a, err := pg.GetAgentByKey(reconHunterAgentKey)
	if err != nil {
		log.Printf("[recon-hunter] reading recon_hunter agent: %v", err)
		return
	}
	if a == nil {
		a, err = pg.CreateAgent(reconHunterAgentKey, "Recon Hunter",
			"Dedicated hidden-gem recon specialist for wide-scope and wildcard bug bounty programs: runs pattern-learned DNS permutations, non-standard port/TLS SAN discovery, Shodan/FOFA/URLScan/SecurityTrails/Postman pivots, virtual-host fuzzing, and dangling CNAME detection in parallel with exploit workers.")
		if err != nil {
			log.Printf("[recon-hunter] creating recon_hunter agent: %v", err)
			return
		}
	}
	if err := pg.SeedPromptIfEmpty(a.ID, reconHunterDefaultPrompt); err != nil {
		log.Printf("[recon-hunter] seeding prompt: %v", err)
	}
	if err := pg.SetAgentTriggerBehavior(reconHunterAgentKey, "parallel", "none", 3); err != nil {
		log.Printf("[recon-hunter] setting trigger behavior: %v", err)
	}
	if err := pg.AddAgentToToolBinding(reconHunterAgentKey, reconHunterTools); err != nil {
		log.Printf("[recon-hunter] binding tools to recon_hunter: %v", err)
	}
	for _, key := range []string{"planner", "auto", "worker"} {
		_ = pg.AddAgentToToolBinding(key, []string{requestDeepReconToolName, hiddenGemReconToolName})
	}
	for _, name := range reconHunterSkills {
		_ = pg.ToggleSkillVisibility(a.ID, name, true)
	}
	s.ensureAgentToolCallTrigger(reconHunterAgentKey, requestDeepReconToolName, reconHunterHandoffMessage, true)
	if err := pg.SetSetting(flag, "true"); err != nil {
		log.Printf("[recon-hunter] recording seed flag: %v", err)
		return
	}
	log.Printf("[recon-hunter] seeded dedicated recon_hunter agent + hidden_gem_recon + request_deep_recon trigger")
}
