package db

import (
	"math"
	"testing"
)

// TestIntentValuePriorsAndOverrides: the score must follow the documented formula, let the
// planner override each input, and stay comparable when no class is named.
func TestIntentValuePriorsAndOverrides(t *testing.T) {
	// Payout x likelihood / cost, from the class prior.
	idor := IntentValueOf(IntentValueInput{Class: "idor"})
	if idor.Score <= 0 {
		t.Fatalf("idor score = %v, want positive", idor.Score)
	}
	// A cheap high-payout class must outrank a cheap low-payout one.
	if idor.Score <= IntentValueOf(IntentValueInput{Class: "csrf"}).Score {
		t.Fatal("idor must outrank csrf on expected value")
	}
	// An expensive direction loses value.
	expensive := IntentValueOf(IntentValueInput{Class: "idor", Cost: 4})
	if expensive.Score >= idor.Score {
		t.Fatalf("cost should reduce the score: %v vs %v", expensive.Score, idor.Score)
	}
	// A program's own bounty table beats the prior.
	rich := IntentValueOf(IntentValueInput{Class: "xss", PayoutUSD: 10000})
	if rich.Score <= IntentValueOf(IntentValueInput{Class: "xss"}).Score {
		t.Fatal("a supplied payout must raise the score")
	}
	// Grounded intents are likelier, but only within the cap.
	grounded := IntentValueOf(IntentValueInput{Class: "sqli", Grounded: true})
	plain := IntentValueOf(IntentValueInput{Class: "sqli"})
	if grounded.Likelihood <= plain.Likelihood || grounded.Likelihood > maxLikelihood {
		t.Fatalf("grounded likelihood = %v, plain = %v", grounded.Likelihood, plain.Likelihood)
	}
	// An unknown class still gets a comparable score rather than zero.
	unknown := IntentValueOf(IntentValueInput{Class: "wat"})
	if unknown.Score <= 0 {
		t.Fatalf("unknown class score = %v, want the default prior", unknown.Score)
	}
	// The formula is exactly what the struct reports.
	v := IntentValueOf(IntentValueInput{Class: "ssrf", PayoutUSD: 5000, Likelihood: 0.4, Cost: 2})
	want := math.Round((5000*0.4/2)*100) / 100
	if v.Score != want {
		t.Fatalf("score = %v, want %v", v.Score, want)
	}
	// Basis explains where the numbers came from.
	if len(v.Basis) < 2 {
		t.Fatalf("basis = %v, want the overrides explained", v.Basis)
	}
}

// TestIntentValueFromPayloadIgnoresJunk: a malformed estimate must not fail the write; the
// prior applies instead.
func TestIntentValueFromPayloadIgnoresJunk(t *testing.T) {
	in := IntentValueFromPayload(map[string]any{
		"vuln_class":          "IDOR",
		"expected_payout_usd": "lots",
		"likelihood":          true,
		"cost_units":          nil,
	})
	if in.Class != "IDOR" || in.PayoutUSD != 0 || in.Likelihood != 0 || in.Cost != 0 {
		t.Fatalf("payload parse = %+v, want only the class", in)
	}
	v := IntentValueOf(in)
	if v.Class != "idor" {
		t.Fatalf("class = %q, want it lowercased for the prior lookup", v.Class)
	}
}
