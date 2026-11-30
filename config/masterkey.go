package config

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
)

// MasterKeyFileEnv names the file that holds the 32-byte AES-256 key used to
// encrypt stored secrets (LLM API keys) at rest.
const MasterKeyFileEnv = "OBSIDRA_MASTER_KEY_FILE"

const masterKeyLen = 32

// MasterKey reads the master key. A nil key with no error means the feature is
// not configured: the process keeps working and stores secrets in plaintext,
// which the diagnostics endpoint reports. A path that is configured but cannot
// be read or decoded is an error, because running half-configured would quietly
// stop being able to open values this key already encrypted.
func MasterKey() ([]byte, error) {
	path := strings.TrimSpace(os.Getenv(MasterKeyFileEnv))
	if path == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read master key %s: %w", path, err)
	}
	key, err := decodeMasterKey(raw)
	if err != nil {
		return nil, fmt.Errorf("master key %s: %w", path, err)
	}
	return key, nil
}

// decodeMasterKey accepts the three obvious file shapes: 64 hex characters,
// standard base64 of 32 bytes, or a raw binary 32-byte file.
func decodeMasterKey(raw []byte) ([]byte, error) {
	text := strings.TrimSpace(string(raw))
	if len(text) == 2*masterKeyLen {
		if key, err := hex.DecodeString(text); err == nil {
			return key, nil
		}
	}
	if key, err := base64.StdEncoding.DecodeString(text); err == nil && len(key) == masterKeyLen {
		return key, nil
	}
	if len(raw) >= masterKeyLen {
		return raw[:masterKeyLen], nil
	}
	return nil, fmt.Errorf("want %d raw bytes, %d hex characters or base64 of %d bytes",
		masterKeyLen, 2*masterKeyLen, masterKeyLen)
}
