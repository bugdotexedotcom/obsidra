package db

import (
	"strings"
	"testing"
)

// wantTaskTemplateNames is the shipped preset set this seed must produce. Pinning
// the names here keeps the seed honest: they are the operator-facing product, not
// an implementation detail that may drift with the data.
var wantTaskTemplateNames = []string{
	"Single-domain full hunt",
	"Program scope bulk hunt",
	"Asset mapping pass",
}

// openTemplateSeedTestDB opens a database owned by one seed test. The seed runs
// inside Open, so a test that needs a fresh flag and untouched rows cannot share
// the package test database; each suffix stays isolated until TestMain drops it.
func openTemplateSeedTestDB(t *testing.T, suffix string) *DB {
	t.Helper()
	return openScratchDB(t, suffix)
}

// taskTemplateByName returns the listed preset with that exact name, or nil.
func taskTemplateByName(templates []*TaskTemplate, name string) *TaskTemplate {
	for _, template := range templates {
		if template.Name == name {
			return template
		}
	}
	return nil
}

// taskTemplateIDs pins the id of each shipped preset so a rerun can prove it
// inserted nothing new.
func taskTemplateIDs(t *testing.T, d *DB, names []string) map[string]int64 {
	t.Helper()
	templates, err := d.ListTaskTemplates()
	if err != nil {
		t.Fatalf("ListTaskTemplates: %v", err)
	}
	ids := make(map[string]int64, len(names))
	for _, name := range names {
		template := taskTemplateByName(templates, name)
		if template == nil {
			t.Fatalf("preset %q missing", name)
		}
		ids[name] = template.ID
	}
	return ids
}

// TestTaskTemplateSeedFreshDatabase: a brand new install must open the templates
// page with the shipped presets already present, fully populated.
func TestTaskTemplateSeedFreshDatabase(t *testing.T) {
	d := openTemplateSeedTestDB(t, "_template_seed_fresh_it")

	flag, ok, err := d.GetSetting(taskTemplatesSeedFlagV1)
	if err != nil {
		t.Fatalf("GetSetting(%q): %v", taskTemplatesSeedFlagV1, err)
	}
	if !ok || flag != "done" {
		t.Fatalf("seed flag = (%q, %v), want (\"done\", true)", flag, ok)
	}

	templates, err := d.ListTaskTemplates()
	if err != nil {
		t.Fatalf("ListTaskTemplates: %v", err)
	}
	if len(templates) != len(wantTaskTemplateNames) {
		t.Fatalf("fresh database has %d task templates, want %d", len(templates), len(wantTaskTemplateNames))
	}
	for _, want := range wantTaskTemplateNames {
		got := taskTemplateByName(templates, want)
		if got == nil {
			t.Fatalf("fresh database is missing preset %q", want)
		}
		if strings.TrimSpace(got.Description) == "" {
			t.Errorf("preset %q has an empty description", want)
		}
		if len(strings.Fields(got.Goal)) < 50 {
			t.Errorf("preset %q goal has only %d words, too short to be actionable", want, len(strings.Fields(got.Goal)))
		}
		if got.NKey != strings.ToLower(got.Name) {
			t.Errorf("preset %q nkey = %q, want %q", want, got.NKey, strings.ToLower(got.Name))
		}
		if got.CreatedAt.IsZero() || got.UpdatedAt.IsZero() {
			t.Errorf("preset %q has zero timestamps: created=%v updated=%v", want, got.CreatedAt, got.UpdatedAt)
		}
		if got.InterceptRules == nil {
			t.Errorf("preset %q intercept_rules is nil, want an empty array", want)
		}
	}
}

// TestTaskTemplateSeedIsIdempotentOnSecondRun: a later startup inserts nothing
// new, even when the one-shot flag was lost, because the inserts themselves are
// conflict safe.
func TestTaskTemplateSeedIsIdempotentOnSecondRun(t *testing.T) {
	d := openTemplateSeedTestDB(t, "_template_seed_idem_it")
	before := taskTemplateIDs(t, d, wantTaskTemplateNames)

	// Drop the flag so the seed body runs again instead of short-circuiting on it.
	if _, err := d.Exec(`DELETE FROM settings WHERE key=$1`, taskTemplatesSeedFlagV1); err != nil {
		t.Fatalf("clear seed flag: %v", err)
	}
	if err := d.seedTaskTemplates(); err != nil {
		t.Fatalf("second seed: %v", err)
	}
	after := taskTemplateIDs(t, d, wantTaskTemplateNames)
	for _, name := range wantTaskTemplateNames {
		if after[name] != before[name] {
			t.Errorf("preset %q id changed on rerun: %d -> %d", name, before[name], after[name])
		}
	}
	listed, err := d.ListTaskTemplates()
	if err != nil {
		t.Fatalf("ListTaskTemplates after rerun: %v", err)
	}
	if len(listed) != len(wantTaskTemplateNames) {
		t.Fatalf("rerun left %d task templates, want %d", len(listed), len(wantTaskTemplateNames))
	}

	// With the flag back in place the normal restart path is a pure no-op.
	if err := d.seedTaskTemplates(); err != nil {
		t.Fatalf("flagged seed: %v", err)
	}
	afterFlagged := taskTemplateIDs(t, d, wantTaskTemplateNames)
	for _, name := range wantTaskTemplateNames {
		if afterFlagged[name] != before[name] {
			t.Errorf("preset %q id changed on flagged rerun: %d -> %d", name, before[name], afterFlagged[name])
		}
	}
}

// TestTaskTemplateSeedDoesNotResurrectDeletedPreset: deleting a preset is an
// operator decision, and the next startup must not bring it back.
func TestTaskTemplateSeedDoesNotResurrectDeletedPreset(t *testing.T) {
	d := openTemplateSeedTestDB(t, "_template_seed_delete_it")
	before := taskTemplateIDs(t, d, wantTaskTemplateNames)

	deletedName := wantTaskTemplateNames[0]
	removed, err := d.DeleteTaskTemplate(before[deletedName])
	if err != nil {
		t.Fatalf("DeleteTaskTemplate(%d): %v", before[deletedName], err)
	}
	if !removed {
		t.Fatalf("DeleteTaskTemplate(%d) reported no deletion", before[deletedName])
	}

	// seedBuiltins is the real startup entry point, not the seed helper.
	if err := d.seedBuiltins(); err != nil {
		t.Fatalf("seedBuiltins: %v", err)
	}

	templates, err := d.ListTaskTemplates()
	if err != nil {
		t.Fatalf("ListTaskTemplates after restart: %v", err)
	}
	if taskTemplateByName(templates, deletedName) != nil {
		t.Fatalf("deleted preset %q was recreated on restart", deletedName)
	}
	for _, name := range wantTaskTemplateNames[1:] {
		got := taskTemplateByName(templates, name)
		if got == nil {
			t.Fatalf("restart lost untouched preset %q", name)
		}
		if got.ID != before[name] {
			t.Errorf("untouched preset %q id changed on restart: %d -> %d", name, before[name], got.ID)
		}
	}
}

// TestTaskTemplateSeedListedByAPIQuery: the seeded rows must come back through
// the exact query behind GET /api/task-templates, with every field the templates
// page renders.
func TestTaskTemplateSeedListedByAPIQuery(t *testing.T) {
	d := openTemplateSeedTestDB(t, "_template_seed_list_it")

	// ListTaskTemplates is exactly what server.pgListTaskTemplates calls.
	templates, err := d.ListTaskTemplates()
	if err != nil {
		t.Fatalf("ListTaskTemplates: %v", err)
	}
	for _, want := range wantTaskTemplateNames {
		got := taskTemplateByName(templates, want)
		if got == nil {
			t.Fatalf("API list query is missing preset %q", want)
		}
		if got.Name == "" || got.Description == "" || got.Goal == "" {
			t.Errorf("API list query returned an empty field for %q: %+v", want, got)
		}
		if got.InterceptRules == nil {
			t.Errorf("preset %q intercept_rules is nil, want an empty array", want)
		}
	}
}
