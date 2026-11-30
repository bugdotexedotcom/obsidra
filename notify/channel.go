package notify

import (
	"context"
	"errors"
	"sort"
	"strconv"
	"strings"
)

// Channel is the adapter for one notification channel. Implementations must be
// **stateless**: the same instance is reused concurrently by several channel
// configurations, and credentials come in through the cfg argument only.
type Channel interface {
	// Kind returns the channel kind identifier; it must match the registry key.
	Kind() string
	// Validate is called when configuration is saved and checks required fields and
	// formats. The returned error is shown directly to the person configuring the
	// channel, so the text must say *which field is missing* rather than a vague
	// "invalid configuration".
	Validate(cfg map[string]any) error
	// Send delivers one message and returns the **number of items actually
	// delivered** together with an error.
	//
	// Why return a count: every platform caps message length, so a digest that does
	// not fit is truncated. If the caller blindly marked the whole batch as delivered,
	// the dropped items would simply vanish -- not visible in the message, yet the
	// delivery history says success, so nothing anywhere reveals that a finding was
	// never sent. With kept returned, the caller marks only the first kept items and
	// leaves the rest for the next batch.
	//
	// An error means delivery failed; *PermanentError means it must not be retried.
	// When an error is returned, kept is meaningless and the caller must ignore it.
	Send(ctx context.Context, cfg map[string]any, m Message) (int, error)
	// DefaultRatePerMin returns the per-minute delivery cap the platform recommends,
	// used as the default rate limit for a new channel instance. 0 means no known
	// limit.
	DefaultRatePerMin() int
	// SecretKeys returns the config keys that hold credentials for this channel.
	// Their values are masked when echoed back by the API, and a masked value on
	// update keeps the stored value. Only the implementation knows which fields count
	// as credentials (the whole WeCom webhook URL is a credential, while for DingTalk
	// it is only the secret inside it), so this knowledge has to come from the channel
	// rather than be guessed upstairs.
	SecretKeys() []string
	// DestinationKeys returns the config keys that decide **where the message goes**.
	//
	// Like SecretKeys this is security relevant: the destination and the credential
	// are two independent fields, and if "change only the address, keep the
	// credentials" were allowed, anyone able to edit a channel configuration could
	// send the real stored credentials to a server they control, which would make
	// configuration masking pointless. See PrepareConfigUpdate.
	DestinationKeys() []string
}

// registry is the channel table. Deliberately an explicit literal instead of init()
// self-registration: "which channels exist" is visible in one place, and a missing
// registration shows up at compile time rather than through a runtime side effect.
var registry = map[string]Channel{
	KindDingTalk: dingTalkChannel{},
	KindFeishu:   feishuChannel{},
	KindWeCom:    weComChannel{},
	KindWebhook:  webhookChannel{},
	KindTelegram: telegramChannel{},
	KindEmail:    emailChannel{},
}

// Get looks up a channel implementation by kind.
func Get(kind string) (Channel, bool) {
	c, ok := registry[kind]
	return c, ok
}

// ValidKind reports whether kind is a supported channel kind.
func ValidKind(kind string) bool {
	_, ok := registry[kind]
	return ok
}

// Kinds returns every supported channel kind in lexicographic order (so the UI
// dropdown renders stably).
func Kinds() []string {
	out := make([]string, 0, len(registry))
	for k := range registry {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// PermanentError marks a delivery failure that must not be retried: bad credentials,
// rejection by the target, invalid request body. Retrying only makes sense for
// transient failures (network blips, rate limits, a 5xx from the peer); backing off
// again and again over a permanent failure never succeeds and buries the real error
// in retry log noise.
type PermanentError struct{ Err error }

func (e *PermanentError) Error() string { return e.Err.Error() }
func (e *PermanentError) Unwrap() error { return e.Err }

// Permanent marks err as a permanent failure. It returns nil for a nil err, which
// makes `return Permanent(someCheck())` read nicely.
func Permanent(err error) error {
	if err == nil {
		return nil
	}
	return &PermanentError{Err: err}
}

// IsPermanent reports whether err's chain carries the permanent-failure marker.
func IsPermanent(err error) bool {
	var pe *PermanentError
	return errors.As(err, &pe)
}

// ---- config access helpers ----
//
// Channel configuration comes from a JSONB column, so after encoding/json it is a
// map[string]any where numbers are float64 and arrays are []any. The helpers below
// normalise that layer and tolerate the type drift caused by leaving fields blank in
// the UI (for instance a port entered as a string).

// cfgString reads a string config value, trimming surrounding whitespace -- pasting
// from a web form very easily brings some along.
func cfgString(cfg map[string]any, key string) string {
	v, ok := cfg[key]
	if !ok {
		return ""
	}
	s, ok := v.(string)
	if !ok {
		return ""
	}
	return strings.TrimSpace(s)
}

// cfgInt reads an integer config value, accepting both float64 (the JSON default) and
// string sources.
func cfgInt(cfg map[string]any, key string) int {
	switch v := cfg[key].(type) {
	case float64:
		return int(v)
	case int:
		return v
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil {
			return 0
		}
		return n
	default:
		return 0
	}
}

// cfgBool reads a boolean config value, accepting the strings "true"/"1".
func cfgBool(cfg map[string]any, key string) bool {
	switch v := cfg[key].(type) {
	case bool:
		return v
	case string:
		s := strings.ToLower(strings.TrimSpace(v))
		return s == "true" || s == "1" || s == "yes"
	default:
		return false
	}
}

// cfgStrings reads a string-array config value, trimming entries and dropping empty
// ones.
func cfgStrings(cfg map[string]any, key string) []string {
	raw, ok := cfg[key].([]any)
	if !ok {
		// Also accept a single string, which is convenient for form posts with one value.
		if s := cfgString(cfg, key); s != "" {
			return []string{s}
		}
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, v := range raw {
		s, ok := v.(string)
		if !ok {
			continue
		}
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// cfgMap reads a string-map config value (such as custom HTTP headers), trimming keys
// and values and dropping empty keys.
func cfgMap(cfg map[string]any, key string) map[string]string {
	raw, ok := cfg[key].(map[string]any)
	if !ok {
		return nil
	}
	out := make(map[string]string, len(raw))
	for k, v := range raw {
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		s, ok := v.(string)
		if !ok {
			continue
		}
		out[k] = s
	}
	return out
}
