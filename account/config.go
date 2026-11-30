package account

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Config is the test-email provider configuration. It is loaded from the
// test-email.env file; real environment variables override file values.
type Config struct {
	Provider     string
	MailTMBase   string
	MailTMDomain string
	IMAPHost     string
	IMAPPort     int
	IMAPUser     string
	IMAPPassword string
	IMAPTLS      bool
}

// Environment variable keys, used both inside the env file and as real
// environment overrides.
const (
	envProvider     = "OBSIDRA_TEST_EMAIL_PROVIDER"
	envMailTMBase   = "OBSIDRA_MAILTM_BASE"
	envMailTMDomain = "OBSIDRA_MAILTM_DOMAIN"
	envIMAPHost     = "OBSIDRA_IMAP_HOST"
	envIMAPPort     = "OBSIDRA_IMAP_PORT"
	envIMAPUser     = "OBSIDRA_IMAP_USER"
	envIMAPPassword = "OBSIDRA_IMAP_PASSWORD"
	envIMAPTLS      = "OBSIDRA_IMAP_TLS"
)

// Config field classifications for the redacting serializer; see
// marshalRedacted.
var (
	configSecretFields = map[string]bool{"IMAPPassword": true}
	configPublicFields = map[string]bool{
		"Provider": true, "MailTMBase": true, "MailTMDomain": true,
		"IMAPHost": true, "IMAPPort": true, "IMAPUser": true, "IMAPTLS": true,
	}
)

// MarshalJSON omits the IMAP password entirely: Config's JSON form is a
// display surface, not a storage format.
func (c Config) MarshalJSON() ([]byte, error) {
	return marshalRedacted(c, configSecretFields, configPublicFields)
}

func (c Config) String() string {
	return fmt.Sprintf("Config{Provider:%s MailTMBase:%s MailTMDomain:%s IMAPHost:%s IMAPPort:%d IMAPUser:%s IMAPTLS:%t}",
		c.Provider, c.MailTMBase, c.MailTMDomain, c.IMAPHost, c.IMAPPort, c.IMAPUser, c.IMAPTLS)
}

func (c Config) GoString() string {
	return fmt.Sprintf("account.Config{Provider:%q MailTMBase:%q MailTMDomain:%q IMAPHost:%q IMAPPort:%d IMAPUser:%q IMAPTLS:%t}",
		c.Provider, c.MailTMBase, c.MailTMDomain, c.IMAPHost, c.IMAPPort, c.IMAPUser, c.IMAPTLS)
}

// DefaultPaths returns the vault file locations under ~/.obsidra, outside the
// workspace and outside PostgreSQL. When the home directory cannot be
// determined it returns an error rather than ambiguous empty strings.
func DefaultPaths() (accountsPath string, emailEnvPath string, err error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", "", fmt.Errorf("account: cannot locate home directory for vault paths: %w", err)
	}
	return filepath.Join(home, ".obsidra", "test_accounts.json"),
		filepath.Join(home, ".obsidra", "test-email.env"),
		nil
}

// LoadConfig reads the KEY=VALUE env file at path, then lets real environment
// variables override file values. Override semantics are uniform: an empty
// value means unset, in both directions — an empty environment variable does
// not override the file, and an empty file value is simply absent. A MISSING
// file is treated as an empty file, so env-only configuration works; a file
// that exists but cannot be read still fails. The provider must be in the
// whitelist (manual, mailtm, imap); anything else, malformed lines and
// unparseable port/TLS values are rejected.
// ConfigSources maps a config field (its JSON name) to the layer its effective value came
// from: "env", "file" or "default". The settings UI shows this so an operator can see when
// the environment is shadowing something they saved.
type ConfigSources map[string]string

// LoadConfig is LoadConfigSourced without the source report.
func LoadConfig(path string) (Config, error) {
	cfg, _, err := LoadConfigSourced(path)
	return cfg, err
}

// LoadConfigSourced resolves the effective test-email configuration and where each field
// came from: environment first, then the env file, then the default.
func LoadConfigSourced(path string) (Config, ConfigSources, error) {
	raw, err := readProtectedFile(path, "test-email.env")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			// Missing file = empty file: the environment alone configures the
			// provider (the spec lets real env variables override file values).
			raw = nil
		} else {
			return Config{}, nil, fmt.Errorf("account: cannot read email config: %w", err)
		}
	}
	fileVals, err := parseEnvFile(raw)
	if err != nil {
		return Config{}, nil, err
	}

	sources := ConfigSources{
		"provider": "default", "mailtm_base": "default", "mailtm_domain": "default",
		"imap_host": "default", "imap_port": "default", "imap_user": "default",
		"imap_password": "default", "imap_tls": "default",
	}
	// Non-empty environment values win over the file.
	lookup := func(key, field string) (string, bool) {
		if v, ok := os.LookupEnv(key); ok && v != "" {
			sources[field] = "env"
			return v, true
		}
		if v, ok := fileVals[key]; ok && v != "" {
			sources[field] = "file"
			return v, true
		}
		return "", false
	}

	cfg := Config{Provider: "manual"}
	if v, ok := lookup(envProvider, "provider"); ok {
		cfg.Provider = v
	}
	if v, ok := lookup(envMailTMBase, "mailtm_base"); ok {
		cfg.MailTMBase = v
	}
	if v, ok := lookup(envMailTMDomain, "mailtm_domain"); ok {
		cfg.MailTMDomain = v
	}
	if v, ok := lookup(envIMAPHost, "imap_host"); ok {
		cfg.IMAPHost = v
	}
	if v, ok := lookup(envIMAPPort, "imap_port"); ok {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > 65535 {
			return Config{}, nil, fmt.Errorf("account: invalid %s value %q", envIMAPPort, v)
		}
		cfg.IMAPPort = n
	}
	if v, ok := lookup(envIMAPUser, "imap_user"); ok {
		cfg.IMAPUser = v
	}
	if v, ok := lookup(envIMAPPassword, "imap_password"); ok {
		cfg.IMAPPassword = v
	}
	if v, ok := lookup(envIMAPTLS, "imap_tls"); ok {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return Config{}, nil, fmt.Errorf("account: invalid %s value %q", envIMAPTLS, v)
		}
		cfg.IMAPTLS = b
	}

	if !validProvider(cfg.Provider) {
		return Config{}, nil, fmt.Errorf("account: unknown provider %q (allowed: manual, mailtm, imap)", cfg.Provider)
	}
	return cfg, sources, nil
}

// parseEnvFile parses KEY=VALUE lines, skipping blanks and # comments. A line
// that is neither is rejected without echoing its content, which may be a
// mistyped secret.
func parseEnvFile(raw []byte) (map[string]string, error) {
	vals := map[string]string{}
	for i, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("account: email config line %d is not KEY=VALUE", i+1)
		}
		k = strings.TrimSpace(k)
		if k == "" {
			return nil, fmt.Errorf("account: email config line %d has an empty key", i+1)
		}
		vals[k] = strings.TrimSpace(v)
	}
	return vals, nil
}
