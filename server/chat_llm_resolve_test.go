package server

import (
	"strings"
	"testing"

	"obsidra/db"
)

// TestChatUnavailableReasonDistinguishesStates pins the operator-facing message
// to the actual configuration state: nothing configured vs. configured-but-not-
// activated must read differently so the user knows what to do.
func TestChatUnavailableReasonDistinguishesStates(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	// A cleanup, not a defer: a deferred Close runs before every t.Cleanup, so the
	// profile cleanup below would hit a closed manager, fail silently and leave an
	// ACTIVE profile in the shared database, which makes every later server's
	// engine ready to claim leftover intents.
	t.Cleanup(func() { _ = m.Close() })
	var priorDefault int64
	if active, _ := m.pg.ActiveProfile(); active != nil {
		priorDefault = active.ID
	}
	t.Cleanup(func() {
		if priorDefault > 0 {
			_ = m.pg.SetActiveProfile(priorDefault)
		}
	})
	td := t.TempDir()
	s := newQuietServer(t, m, td, td, td)

	// Start from a clean profile table, but never destroy rows a shared dev DB
	// already carries: pointing the suite at the dev database must not delete the
	// operator's live profiles. Snapshot the rows and restore them in a cleanup
	// registered before the test's own profile cleanup, so LIFO order deletes the
	// test profile first and restores the table afterwards.
	existing, _ := m.pg.ListProfiles()
	if len(existing) > 0 {
		rows, err := m.pg.Query(`SELECT row_to_json(t)::text FROM llm_profiles t`)
		if err != nil {
			t.Fatalf("snapshot llm_profiles: %v", err)
		}
		var snapshots []string
		for rows.Next() {
			var raw string
			if err := rows.Scan(&raw); err != nil {
				rows.Close()
				t.Fatalf("snapshot llm_profiles row: %v", err)
			}
			snapshots = append(snapshots, raw)
		}
		rows.Close()
		t.Cleanup(func() {
			for _, raw := range snapshots {
				_, _ = m.pg.Exec(`INSERT INTO llm_profiles SELECT (jsonb_populate_record(NULL::llm_profiles, $1::jsonb)).* ON CONFLICT DO NOTHING`, raw)
			}
		})
	}
	for _, p := range existing {
		if p.IsDefault {
			// The active profile cannot be deleted directly; clear the flag first.
			_, _ = m.pg.Exec(`UPDATE llm_profiles SET is_default=false WHERE id=$1`, p.ID)
		}
		_ = m.pg.DeleteProfile(p.ID)
	}

	if reason := s.chatUnavailableReason(); !strings.Contains(reason, "No LLM configured yet") {
		t.Fatalf("no-profile reason=%q, want No LLM configured yet", reason)
	}

	id, err := m.pg.SaveProfile(&db.LLMProfile{Name: "p1", Format: "anthropic", Model: "claude-x", APIKey: "sk-test"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`UPDATE llm_profiles SET is_default=false WHERE id=$1`, id)
		_ = m.pg.DeleteProfile(id)
	})

	// Profile exists but is not activated.
	if reason := s.chatUnavailableReason(); !strings.Contains(reason, "No active LLM profile") {
		t.Fatalf("inactive reason=%q, want No active LLM profile", reason)
	}

	// Once activated, the reason no longer claims a missing/inactive config.
	if err := m.pg.SetActiveProfile(id); err != nil {
		t.Fatal(err)
	}
	if reason := s.chatUnavailableReason(); strings.Contains(reason, "No LLM configured yet") || strings.Contains(reason, "No active LLM profile") {
		t.Fatalf("active reason=%q should not report missing/inactive", reason)
	}
}

// TestResolveChatAgentHonoursConversationProfile is the regression guard for the
// reported bug: a conversation that picked a valid profile must resolve a chat
// agent even when NO global profile is active, so the send precheck stops
// rejecting it with "LLM not configured".
func TestResolveChatAgentHonoursConversationProfile(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	// A cleanup, not a defer: a deferred Close runs before every t.Cleanup, so the
	// profile cleanup below would hit a closed manager, fail silently and leave an
	// ACTIVE profile in the shared database, which makes every later server's
	// engine ready to claim leftover intents.
	t.Cleanup(func() { _ = m.Close() })
	td := t.TempDir()
	s := newQuietServer(t, m, td, td, td)

	// Force the global fallback to nil so a non-nil result can ONLY come from the
	// conversation's own profile — this is exactly the situation the user hit
	// (no usable global config) and isolates the fix from the test host's env.
	s.cfgMu.Lock()
	s.chatAgent = nil
	s.cfgMu.Unlock()

	id, err := m.pg.SaveProfile(&db.LLMProfile{Name: "conv-pick", Format: "anthropic", Model: "claude-x", APIKey: "sk-test"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteProfile(id) })

	// A conversation that pinned this profile resolves a chat agent despite the
	// nil global fallback; without the fix the send precheck rejected it outright.
	conv := &db.Conversation{AgentKey: "mainagent", LLMProfileID: &id}
	if s.resolveChatAgent(conv) == nil {
		t.Fatalf("resolveChatAgent(conversation with valid profile) = nil; global fallback wrongly gates the pick")
	}

	// With neither a pick nor a global fallback there is genuinely nothing to run.
	if s.resolveChatAgent(&db.Conversation{AgentKey: "mainagent"}) != nil {
		t.Fatalf("resolveChatAgent with neither pick nor global config should be nil")
	}
}
