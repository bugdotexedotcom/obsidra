package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestWorkerPromptNamesTheShippedReconToolchain: ffuf/httpx/katana are installed in
// the image but the worker prompt named none of them, so runs used 4,489 hand-rolled
// Bash curl/python calls and zero ffuf/httpx/katana invocations. The prompt must name
// the tools, the bundled wordlists and the background pattern for long scans.
func TestWorkerPromptNamesTheShippedReconToolchain(t *testing.T) {
	sys := workerSystem("127.0.0.1:8788", "", "/data", "/data/tasks/1/i2")
	for _, want := range []string{"ffuf", "httpx", "katana", "/opt/wordlists/common-paths.txt", "/opt/wordlists/common-subdomains.txt"} {
		if !strings.Contains(sys, want) {
			t.Fatalf("worker prompt is missing %q", want)
		}
	}
	if strings.Contains(strings.ToLower(sys), "nuclei -") {
		t.Fatal("worker prompt must not steer toward nuclei")
	}
}

// TestBundledReconWordlistsExist: guidance is useless if the image ships no
// wordlists (ffuf refuses to run without -w). The repo files are what the Dockerfile
// copies to /opt/wordlists.
func TestBundledReconWordlistsExist(t *testing.T) {
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"common-paths.txt", "common-subdomains.txt"} {
		body, err := os.ReadFile(filepath.Join(root, "wordlists", name))
		if err != nil {
			t.Fatalf("bundled wordlist %s: %v", name, err)
		}
		lines := strings.Split(strings.TrimSpace(string(body)), "\n")
		min := 40
		if name == "common-paths.txt" {
			min = 10000 // content discovery needs real breadth, not a demo list
		}
		if len(lines) < min {
			t.Fatalf("bundled wordlist %s has %d entries, want at least %d", name, len(lines), min)
		}
	}
}

// TestBundledWordlistsAreTargetAgnostic: the lists are LLM-generated, so guard the
// property the generator is supposed to hold: no customer/program names and no
// exploit payload vocabulary baked into the shipped defaults.
func TestBundledWordlistsAreTargetAgnostic(t *testing.T) {
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	banned := []string{"hackerone", "deere", "visa", "aiven", "pullrequest", "sontiq", "nuclei"}
	for _, name := range []string{"common-paths.txt", "common-subdomains.txt"} {
		body, err := os.ReadFile(filepath.Join(root, "wordlists", name))
		if err != nil {
			t.Fatal(err)
		}
		lower := strings.ToLower(string(body))
		for _, bad := range banned {
			if strings.Contains(lower, bad) {
				t.Fatalf("bundled wordlist %s contains target/exploit vocabulary %q", name, bad)
			}
		}
	}
	// The lists must be reproducible by an LLM, not hand-maintained.
	if _, err := os.Stat(filepath.Join(root, "scripts", "generate_wordlist.py")); err != nil {
		t.Fatalf("LLM wordlist generator is missing: %v", err)
	}
}
