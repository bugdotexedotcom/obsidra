package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"obsidra/account"
)

// accountToolEvent is one durable record of a state-changing test-account tool
// attempt. The model sees the tool result, but transcripts redact account results
// and the activity table stores only the call JSON, so without this file a failed
// registration leaves no trace of why it failed or where the account went.
type accountToolEvent struct {
	Time      string `json:"ts"`
	Action    string `json:"action"`
	Target    string `json:"target,omitempty"`
	AccountID string `json:"account_id,omitempty"`
	Owner     string `json:"owner,omitempty"`
	TaskID    int64  `json:"task_id,omitempty"`
	Provider  string `json:"provider,omitempty"`
	OK        bool   `json:"ok"`
	Error     string `json:"error,omitempty"`
	Count     int    `json:"count,omitempty"`
}

const accountToolEventsMaxBytes = 1 << 20

var (
	accountToolEventsMu sync.Mutex
	// accountToolEventsFile overrides the log path (tests); empty uses ~/.obsidra.
	accountToolEventsFile string
)

func accountToolEventsPath() string {
	if accountToolEventsFile != "" {
		return accountToolEventsFile
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".obsidra", "test_account_tool_events.jsonl")
}

// recordAccountToolEvent appends one attempt to the durable log. Best effort: a
// logging failure must never fail the account action itself.
func recordAccountToolEvent(event accountToolEvent) {
	path := accountToolEventsPath()
	if path == "" {
		return
	}
	event.Time = time.Now().UTC().Format(time.RFC3339Nano)
	line, err := json.Marshal(event)
	if err != nil {
		return
	}
	accountToolEventsMu.Lock()
	defer accountToolEventsMu.Unlock()
	if info, statErr := os.Stat(path); statErr == nil && info.Size() > accountToolEventsMaxBytes {
		_ = os.Rename(path, path+".1")
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer file.Close()
	_, _ = file.Write(append(line, '\n'))
}

// accountToolProviderReason classifies a mailbox failure into the few safe
// reasons a retry decision needs, without copying provider or credential text into
// the tool result. The account package's typed errors are body-free; arbitrary
// errors are reduced to "provider error" on purpose, because a test proving the
// failure path must not be able to leak a secret through an error string.
func accountToolProviderReason(err error) string {
	if err == nil {
		return ""
	}
	var rate *account.RateLimitError
	if errors.As(err, &rate) {
		if rate.RetryAfter > 0 {
			return fmt.Sprintf("rate limited (retry after %s)", rate.RetryAfter)
		}
		return "rate limited"
	}
	var provider *account.ProviderError
	if errors.As(err, &provider) {
		return fmt.Sprintf("provider returned HTTP %d", provider.StatusCode)
	}
	if errors.Is(err, account.ErrProviderDecode) {
		return "provider response was malformed"
	}
	if errors.Is(err, account.ErrNoDomain) {
		return "provider offered no active domain"
	}
	var protocol *account.ProtocolError
	if errors.As(err, &protocol) {
		return "provider protocol error"
	}
	return "provider error"
}
