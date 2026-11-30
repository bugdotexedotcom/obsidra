package server

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// Nuxt embeds server state as a flat JSON array where objects and lists hold
// indexes into that array. These helpers resolve one level at a time so a
// malformed payload degrades to empty values instead of panicking.

func decodeNuxtPayload(raw []byte) ([]any, error) {
	var payload []any
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, fmt.Errorf("decode nuxt payload: %w", err)
	}
	if len(payload) == 0 {
		return nil, fmt.Errorf("empty nuxt payload")
	}
	return payload, nil
}

func nuxtDeref(payload []any, value any) (any, bool) {
	index, ok := value.(float64)
	if !ok {
		return nil, false
	}
	i := int(index)
	if i < 0 || i >= len(payload) {
		return nil, false
	}
	return payload[i], true
}

// nuxtKey resolves value one hop and reads key from the resulting object.
func nuxtKey(payload []any, value any, key string) any {
	if resolved, ok := nuxtDeref(payload, value); ok {
		value = resolved
	}
	object, ok := value.(map[string]any)
	if !ok {
		return nil
	}
	return object[key]
}

func nuxtMap(payload []any, value any) map[string]any {
	if resolved, ok := nuxtDeref(payload, value); ok {
		value = resolved
	}
	object, ok := value.(map[string]any)
	if !ok {
		return nil
	}
	return object
}

func nuxtList(payload []any, value any) []any {
	if resolved, ok := nuxtDeref(payload, value); ok {
		value = resolved
	}
	list, ok := value.([]any)
	if !ok {
		return nil
	}
	return list
}

func nuxtString(payload []any, value any) string {
	if resolved, ok := nuxtDeref(payload, value); ok {
		value = resolved
	}
	if s, ok := value.(string); ok {
		return strings.TrimSpace(s)
	}
	return ""
}

func nuxtBool(payload []any, value any) bool {
	if resolved, ok := nuxtDeref(payload, value); ok {
		value = resolved
	}
	if b, ok := value.(bool); ok {
		return b
	}
	return false
}

func nuxtFloat(payload []any, value any) float64 {
	if resolved, ok := nuxtDeref(payload, value); ok {
		value = resolved
	}
	switch v := value.(type) {
	case float64:
		return v
	case string:
		if f, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil {
			return f
		}
	}
	return 0
}

// findNuxtProgramNode locates the program object in the payload: the object that
// carries both an activity status and a reward table.
func findNuxtProgramNode(payload []any) (map[string]any, bool) {
	for _, node := range payload {
		object, ok := node.(map[string]any)
		if !ok {
			continue
		}
		if _, hasActivity := object["activityStatus"]; !hasActivity {
			continue
		}
		if _, hasRewards := object["rewards"]; !hasRewards {
			continue
		}
		return object, true
	}
	// Some payload versions drop the rewards table on ended programs.
	for _, node := range payload {
		object, ok := node.(map[string]any)
		if !ok {
			continue
		}
		if _, hasActivity := object["activityStatus"]; hasActivity {
			if _, hasTitle := object["title"]; hasTitle {
				return object, true
			}
		}
	}
	return nil, false
}
