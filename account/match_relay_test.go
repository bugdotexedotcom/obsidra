package account

import "testing"

// relayMessage is the shape captured from a real Bugcrowd forward-bot delivery: To: is the
// destination mailbox, the alias survives only in the subject prefix, and the sender is the
// relay's own address. Copying that shape here keeps the matcher honest about what the
// provider actually sends.
func relayMessage() Message {
	return Message{
		To:      []string{"1337kn16h7@gmail.com"},
		From:    "Bugcrowd Relay <forward-bot@bugcrowdninja.com>",
		Subject: "[Relayed on behalf of some-service@example.test to bugdotexe+task412-viewer-1@bugcrowdninja.com] Your verification code",
	}
}

func TestMessageMatchesRelaySubjectCarried(t *testing.T) {
	msg := relayMessage()
	bases := map[string]string{AliasFamilyBugcrowd: "bugdotexe@bugcrowdninja.com"}
	family, err := FamilyForAlias(bases, "bugdotexe+task412-viewer-1@bugcrowdninja.com")
	if err != nil || family != AliasFamilyBugcrowd {
		t.Fatalf("family lookup = %q / %v", family, err)
	}
	rule := MatchRule{
		SubjectCarries: "bugdotexe+task412-viewer-1@bugcrowdninja.com",
		FromDomain:     "bugcrowdninja.com",
	}
	if !messageMatches(msg, rule) {
		t.Fatal("the relay-shaped message must match its own alias")
	}

	// Exact recipient matching, which the HackerOne path relies on, cannot select this
	// message — that is precisely why the relay needs its own rule.
	if messageMatches(msg, MatchRule{To: "bugdotexe+task412-viewer-1@bugcrowdninja.com"}) {
		t.Fatal("a rewritten To: must not satisfy exact recipient matching")
	}

	// Another account of the same task must not consume this message.
	other := rule
	other.SubjectCarries = "bugdotexe+task412-editor-2@bugcrowdninja.com"
	if messageMatches(msg, other) {
		t.Fatal("a sibling account's alias must not match")
	}

	// A message that merely mentions the alias from any other sender is not the relay.
	spoofed := relayMessage()
	spoofed.From = "noreply@example.test"
	if messageMatches(spoofed, rule) {
		t.Fatal("the relay guard must reject a non-relay sender")
	}
}
