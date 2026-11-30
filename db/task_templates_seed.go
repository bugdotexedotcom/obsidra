package db

import (
	"errors"
	"fmt"
)

// builtinTaskTemplate is one shipped task preset inserted on first startup.
type builtinTaskTemplate struct {
	Name        string
	Description string
	Goal        string
}

// builtinTaskTemplates are the presets a fresh install starts with: the three
// shapes of work this product is actually used for. The goals are written as
// operating instructions, not marketing: they name what to enumerate, what
// evidence converts a lead into a finding, and what completion means. Names are
// operator-facing and are matched by nkey during the one-shot seed, so renaming
// one here would ship as a new preset on next start only on databases that never
// ran the seed.
var builtinTaskTemplates = []builtinTaskTemplate{
	{
		Name: "Single-domain full hunt",
		Description: "Target: replace this line with the exact host in scope, for example app.example.com. " +
			"Add the program name, any test accounts the program provides, and anything the program marks out of scope.",
		Goal: "Run a full vulnerability hunt against the single host in the task description. Treat that host as the whole scope: " +
			"do not widen to the parent domain or to sibling subdomains unless the description explicitly includes them. " +
			"First confirm the host is live and register it as task scope. Then enumerate every web entry point on it: " +
			"the standard ports plus any non-standard ports found open, the root page and directories reachable from it, " +
			"routes and API endpoints referenced from JavaScript bundles, endpoints the frontend calls at runtime, " +
			"and any admin, debug, health, metrics, or documentation paths. " +
			"For each entry point, map the functional surface before testing: its parameters (query, body, path, headers, cookies), " +
			"the identity and permission checks that gate it, and the business actions it performs. " +
			"Then test the vulnerability classes that apply: injection (SQL, NoSQL, command, template), XSS, SSRF, " +
			"IDOR and object-level authorization, authentication bypass, upload and path traversal, deserialization, " +
			"mass assignment, race conditions, and information disclosure. " +
			"Prove every candidate with a second independent request, a different identity, or a payload variant that changes the outcome; " +
			"a version match or a suspicious parameter is only a lead, not a finding. " +
			"Report each confirmed issue with a reproducible PoC and the request and response evidence. " +
			"Done means every live entry point on the host has been enumerated and tested, every vulnerability class that plausibly applies " +
			"has been attempted, and each untested item is listed with the reason it was skipped. " +
			"The count of findings is not the completion signal.",
	},
	{
		Name: "Program scope bulk hunt",
		Description: "Target list: replace this line with the assets in this program's scope, one per line, " +
			"or give the absolute path to a scope export. Add the program name and anything the program marks out of scope.",
		Goal: "Run a full vulnerability hunt across the asset list for this program's scope in the task description. " +
			"The list may be pasted text or a file path; if it is a path, read the file first, register every entry as task scope, " +
			"and never test an asset outside it. Confirm which entries are live and sort the live ones by value: " +
			"assets with login, payment, API, admin, or sensitive business functions come first. " +
			"For each live asset, enumerate its web entry points, including non-standard ports and endpoints referenced from JavaScript, " +
			"then map each entry point's parameters, identity system, and business actions before testing. " +
			"Test the vulnerability classes that apply to each entry point: injection, XSS, SSRF, IDOR and object-level authorization, " +
			"authentication bypass, upload and path traversal, deserialization, mass assignment, race conditions, and information disclosure. " +
			"A finding on one asset does not carry over to another; verify it on the asset where you report it. " +
			"Prove every candidate with a second independent request or a different identity, and attach the request and response evidence. " +
			"Report each confirmed issue with a reproducible PoC. " +
			"Done means every live asset in the list has had its entry points enumerated and its plausible vulnerability classes tested, " +
			"and every asset that could not be reached or tested is listed with the reason. " +
			"The number of assets checked or findings reported is not the completion signal.",
	},
	{
		Name: "Asset mapping pass",
		Description: "Target list: replace this line with the assets to map, one per line, or give the absolute path to a scope export. " +
			"This pass builds the inventory only and does not exploit anything.",
		Goal: "Map the attack surface of every asset listed for this program in the task description. " +
			"The list may be pasted text or a file path; if it is a path, read the file first, then work through it item by item without sampling. " +
			"For each asset, confirm whether it is live, fingerprint the server, framework, language, and notable third-party components " +
			"from headers, error pages, and static asset paths, and find every reachable web entry point and service: " +
			"root pages, API paths, login and admin panels, documentation and debug routes, non-standard ports, " +
			"and endpoints referenced from JavaScript. " +
			"Register each discovery in the task asset graph with the evidence that it exists: URL, status code, page title, " +
			"technology markers, and response headers that identify the stack. " +
			"Record the trust boundaries and auth gates that later exploitation depends on: which endpoints answer without a session, " +
			"which accept a session or token, and which act on object identifiers. " +
			"Do not send exploit payloads, do not attempt authentication bypass, and do not modify target data; " +
			"this pass produces the inventory, not findings. " +
			"Done means every item in the list is accounted for, every live asset has its technology fingerprinted and its entry points registered, " +
			"and every dead or unreachable asset is recorded with the evidence of that determination. " +
			"A sample is not a mapping.",
	},
}

// seedTaskTemplates inserts the shipped task presets exactly once. The settings
// flag is what makes the seed one-shot: without it, an operator who deletes a
// preset would see it resurrected on the next restart. Inserts still use the
// normalized-name conflict path so a lost flag or a concurrent initialization
// cannot duplicate a preset, and an existing row (including a user-edited one)
// is never overwritten.
func (d *DB) seedTaskTemplates() error {
	if v, _, _ := d.GetSetting(taskTemplatesSeedFlagV1); v == "done" {
		return nil
	}
	for _, template := range builtinTaskTemplates {
		if _, err := d.CreateTaskTemplate(TaskTemplateInput{
			Name:        template.Name,
			Description: template.Description,
			Goal:        template.Goal,
		}); err != nil && !errors.Is(err, ErrTaskTemplateNameConflict) {
			return fmt.Errorf("task template %q: %w", template.Name, err)
		}
	}
	return d.SetSetting(taskTemplatesSeedFlagV1, "done")
}
