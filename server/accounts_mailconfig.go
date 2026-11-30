package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"

	"obsidra/account"
)

// Verification-mail settings keys. The env file is never written: the UI stores overrides
// in the settings KV, and the effective configuration layers as
// DB > environment > env file > defaults. That is what makes a Gmail IMAP setting work in
// the shipped container, whose compose file injects OBSIDRA_TEST_EMAIL_PROVIDER=mailtm.
const (
	settingTestEmailProvider     = "test_email.provider"
	settingTestEmailMailTMBase   = "test_email.mailtm_base"
	settingTestEmailMailTMDomain = "test_email.mailtm_domain"
	settingTestEmailIMAPHost     = "test_email.imap_host"
	settingTestEmailIMAPPort     = "test_email.imap_port"
	settingTestEmailIMAPUser     = "test_email.imap_user"
	settingTestEmailIMAPPassword = "test_email.imap_password"
	settingTestEmailIMAPTLS      = "test_email.imap_tls"
	// settingTestEmailResearcherAlias is the base address derived researcher aliases are built
	// from, for example bugdotexe@wearehackerone.com. An address, not a credential.
	settingTestEmailResearcherAlias = "test_email.researcher_alias"
	// settingTestEmailResearcherAliasBugcrowd is the Bugcrowd forward-bot base alias. Its mail
	// arrives with To: rewritten, so the account tool matches it in the subject instead.
	settingTestEmailResearcherAliasBugcrowd = "test_email.researcher_alias_bugcrowd"
)

// mailSettingFields lists the payload fields in the order the settings card shows them.
var mailSettingFields = []string{
	"provider", "mailtm_base", "mailtm_domain",
	"imap_host", "imap_port", "imap_user", "imap_tls",
}

func validMailProvider(provider string) bool {
	switch provider {
	case "manual", "mailtm", "imap":
		return true
	}
	return false
}

// effectiveAccountConfig resolves the configuration the account tool will use. It never
// fails: an unreadable or legacy env file degrades to the manual provider plus a warning,
// so the settings card can still be used to fix it (and the saved DB values still apply).
// The returned map records where each field came from ("db", "env", "file" or "default").
func (m *Manager) effectiveAccountConfig() (account.Config, map[string]string, string) {
	sources := map[string]string{}
	for _, field := range mailSettingFields {
		sources[field] = "default"
	}
	sources["imap_password"] = "default"
	sources["researcher_alias"] = "default"
	sources["researcher_alias_bugcrowd"] = "default"
	cfg := account.Config{Provider: "manual"}
	warning := ""
	if _, envPath, err := account.DefaultPaths(); err != nil {
		warning = "the test-email configuration path is unavailable on this host"
	} else if loaded, loadedSources, loadErr := account.LoadConfigSourced(envPath); loadErr != nil {
		warning = "the existing test-email configuration cannot be read; saved settings still apply: " + loadErr.Error()
	} else {
		cfg = loaded
		for field, source := range loadedSources {
			sources[field] = source
		}
	}
	if m == nil || m.pg == nil {
		return cfg, sources, warning
	}
	read := func(key string) (string, bool) {
		value, ok, err := m.pg.GetSetting(key)
		if err != nil || !ok {
			return "", false
		}
		value = strings.TrimSpace(value)
		return value, value != ""
	}
	if v, ok := read(settingTestEmailProvider); ok {
		cfg.Provider, sources["provider"] = v, "db"
	}
	if v, ok := read(settingTestEmailMailTMBase); ok {
		cfg.MailTMBase, sources["mailtm_base"] = v, "db"
	}
	if v, ok := read(settingTestEmailMailTMDomain); ok {
		cfg.MailTMDomain, sources["mailtm_domain"] = v, "db"
	}
	if v, ok := read(settingTestEmailIMAPHost); ok {
		cfg.IMAPHost, sources["imap_host"] = v, "db"
	}
	if v, ok := read(settingTestEmailIMAPPort); ok {
		port, parseErr := strconv.Atoi(v)
		if parseErr != nil || port <= 0 || port > 65535 {
			warning = joinWarnings(warning, "the saved IMAP port is not a valid port number; using the lower layer")
		} else {
			cfg.IMAPPort, sources["imap_port"] = port, "db"
		}
	}
	if v, ok := read(settingTestEmailIMAPUser); ok {
		cfg.IMAPUser, sources["imap_user"] = v, "db"
	}
	if v, ok := read(settingTestEmailIMAPPassword); ok {
		cfg.IMAPPassword, sources["imap_password"] = v, "db"
	}
	if v, ok := read(settingTestEmailIMAPTLS); ok {
		tlsOn, parseErr := strconv.ParseBool(v)
		if parseErr != nil {
			warning = joinWarnings(warning, "the saved IMAP TLS flag is not a boolean; using the lower layer")
		} else {
			cfg.IMAPTLS, sources["imap_tls"] = tlsOn, "db"
		}
	}
	if !validMailProvider(cfg.Provider) {
		warning = joinWarnings(warning, fmt.Sprintf("the configured provider %q is not supported (manual, mailtm or imap); pick one here", cfg.Provider))
	}
	return cfg, sources, warning
}

func joinWarnings(existing, add string) string {
	if existing == "" {
		return add
	}
	return existing + "; " + add
}

// accountConfigForTool is the loader installed into the agent tool: the layered config, or
// an error the tool already knows how to report when the configuration cannot be used.
func (m *Manager) accountConfigForTool() (account.Config, error) {
	cfg, _, warning := m.effectiveAccountConfig()
	if !validMailProvider(cfg.Provider) {
		return account.Config{}, fmt.Errorf("the configured test-email provider is not usable; check it in the test-account settings")
	}
	if warning != "" {
		log.Printf("[accounts] test-email configuration: %s", warning)
	}
	if cfg.Provider == "imap" {
		if cfg.IMAPHost == "" || cfg.IMAPPort <= 0 || cfg.IMAPUser == "" || cfg.IMAPPassword == "" {
			return account.Config{}, fmt.Errorf("the IMAP configuration is incomplete; fill it in the test-account settings")
		}
		if !cfg.IMAPTLS {
			return account.Config{}, fmt.Errorf("IMAP requires TLS; enable it in the test-account settings")
		}
	}
	return cfg, nil
}

// mailSettingsPayload is the settings card's read shape: effective values, no secret, and
// where each value came from.
func (m *Manager) mailSettingsPayload() map[string]any {
	cfg, sources, warning := m.effectiveAccountConfig()
	// The base alias is not part of the provider configuration: it applies only to tasks
	// that opted into the researcher alias, so it is read and reported separately.
	researcherAlias, researcherAliasBugcrowd := "", ""
	if m != nil && m.pg != nil {
		if value, ok, err := m.pg.GetSetting(settingTestEmailResearcherAlias); err == nil && ok {
			researcherAlias = strings.TrimSpace(value)
			if researcherAlias != "" {
				sources["researcher_alias"] = "db"
			}
		}
		if value, ok, err := m.pg.GetSetting(settingTestEmailResearcherAliasBugcrowd); err == nil && ok {
			researcherAliasBugcrowd = strings.TrimSpace(value)
			if researcherAliasBugcrowd != "" {
				sources["researcher_alias_bugcrowd"] = "db"
			}
		}
	}
	return map[string]any{
		"provider":                  cfg.Provider,
		"mailtm_base":               cfg.MailTMBase,
		"mailtm_domain":             cfg.MailTMDomain,
		"imap_host":                 cfg.IMAPHost,
		"imap_port":                 cfg.IMAPPort,
		"imap_user":                 cfg.IMAPUser,
		"imap_tls":                  cfg.IMAPTLS,
		"researcher_alias":          researcherAlias,
		"researcher_alias_bugcrowd": researcherAliasBugcrowd,
		"has_password":              cfg.IMAPPassword != "",
		"sources":                   sources,
		"warning":                   warning,
	}
}

// mailSettingsPatch is the write shape. A nil field is left alone, an empty string clears
// the DB override so the lower layer applies again.
type mailSettingsPatch struct {
	Provider     *string `json:"provider"`
	MailTMBase   *string `json:"mailtm_base"`
	MailTMDomain *string `json:"mailtm_domain"`
	IMAPHost     *string `json:"imap_host"`
	IMAPPort     *int    `json:"imap_port"`
	IMAPUser     *string `json:"imap_user"`
	IMAPPassword *string `json:"imap_password"`
	IMAPTLS      *bool   `json:"imap_tls"`
	// ResearcherAlias is the base address the per-task researcher aliases are derived
	// from. Not a secret: it is the address a program replies to.
	ResearcherAlias *string `json:"researcher_alias"`
	// ResearcherAliasBugcrowd is the same for the Bugcrowd forward-bot alias.
	ResearcherAliasBugcrowd *string `json:"researcher_alias_bugcrowd"`
}

// prospective applies the patch to an effective config without touching the database.
func (p mailSettingsPatch) prospective(base account.Config) account.Config {
	if p.Provider != nil {
		base.Provider = strings.TrimSpace(*p.Provider)
	}
	if p.MailTMBase != nil {
		base.MailTMBase = strings.TrimSpace(*p.MailTMBase)
	}
	if p.MailTMDomain != nil {
		base.MailTMDomain = strings.TrimSpace(*p.MailTMDomain)
	}
	if p.IMAPHost != nil {
		base.IMAPHost = strings.TrimSpace(*p.IMAPHost)
	}
	if p.IMAPPort != nil {
		base.IMAPPort = *p.IMAPPort
	}
	if p.IMAPUser != nil {
		base.IMAPUser = strings.TrimSpace(*p.IMAPUser)
	}
	if p.IMAPPassword != nil {
		base.IMAPPassword = *p.IMAPPassword
	}
	if p.IMAPTLS != nil {
		base.IMAPTLS = *p.IMAPTLS
	}
	return base
}

func (p mailSettingsPatch) validate(cfg account.Config) error {
	if !validMailProvider(cfg.Provider) {
		return fmt.Errorf("provider must be manual, mailtm or imap")
	}
	if cfg.Provider == "imap" {
		if cfg.IMAPHost == "" || cfg.IMAPPort <= 0 || cfg.IMAPUser == "" {
			return fmt.Errorf("IMAP needs a host, a port and a user")
		}
		if cfg.IMAPPort > 65535 {
			return fmt.Errorf("the IMAP port must be between 1 and 65535")
		}
		if cfg.IMAPPassword == "" {
			return fmt.Errorf("IMAP needs the account's app password")
		}
		if !cfg.IMAPTLS {
			return fmt.Errorf("IMAP requires TLS")
		}
	}
	return nil
}

func decodeMailSettingsPatch(r *http.Request) (mailSettingsPatch, error) {
	var patch mailSettingsPatch
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&patch); err != nil {
		return mailSettingsPatch{}, err
	}
	return patch, nil
}

// getAccountMailSettings serves the effective configuration and its provenance.
func (s *Server) getAccountMailSettings(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, s.m.mailSettingsPayload())
}

// putAccountMailSettings validates the prospective configuration, then stores only the
// provided fields as DB overrides. The env file is never touched.
func (s *Server) putAccountMailSettings(w http.ResponseWriter, r *http.Request) {
	patch, err := decodeMailSettingsPatch(r)
	if err != nil {
		writeErr(w, 400, "invalid JSON body: "+err.Error())
		return
	}
	current, _, _ := s.m.effectiveAccountConfig()
	if err := patch.validate(patch.prospective(current)); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	store := func(key string, value *string) error {
		if value == nil {
			return nil
		}
		return s.m.pg.SetSetting(key, strings.TrimSpace(*value))
	}
	for _, field := range []struct {
		key   string
		value *string
	}{
		{settingTestEmailProvider, patch.Provider},
		{settingTestEmailMailTMBase, patch.MailTMBase},
		{settingTestEmailMailTMDomain, patch.MailTMDomain},
		{settingTestEmailIMAPHost, patch.IMAPHost},
		{settingTestEmailIMAPUser, patch.IMAPUser},
		{settingTestEmailIMAPPassword, patch.IMAPPassword},
	} {
		if err := store(field.key, field.value); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if patch.IMAPPort != nil {
		value := ""
		if *patch.IMAPPort > 0 {
			value = strconv.Itoa(*patch.IMAPPort)
		}
		if err := s.m.pg.SetSetting(settingTestEmailIMAPPort, value); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if patch.IMAPTLS != nil {
		if err := s.m.pg.SetBool(settingTestEmailIMAPTLS, *patch.IMAPTLS); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if patch.ResearcherAliasBugcrowd != nil {
		base := strings.TrimSpace(*patch.ResearcherAliasBugcrowd)
		if base != "" {
			if _, err := account.ResearcherAliasFor(base, 1, "acct", 1); err != nil {
				writeErr(w, 400, err.Error())
				return
			}
		}
		if err := s.m.pg.SetSetting(settingTestEmailResearcherAliasBugcrowd, base); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if patch.ResearcherAlias != nil {
		base := strings.TrimSpace(*patch.ResearcherAlias)
		// Validate through the same derivation registration uses, so a malformed or
		// already-tagged base is refused here instead of stranding an opted-in task later.
		if base != "" {
			if _, err := account.ResearcherAliasFor(base, 1, "acct", 1); err != nil {
				writeErr(w, 400, err.Error())
				return
			}
		}
		// An empty value clears the DB override so the lower layer applies again.
		if err := s.m.pg.SetSetting(settingTestEmailResearcherAlias, base); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	writeJSON(w, 200, s.m.mailSettingsPayload())
}

// testAccountMailSettings probes the configuration described by the request, layered over
// the effective one, without saving anything.
func (s *Server) testAccountMailSettings(w http.ResponseWriter, r *http.Request) {
	patch, err := decodeMailSettingsPatch(r)
	if err != nil && !errors.Is(err, io.EOF) {
		writeErr(w, 400, "invalid JSON body: "+err.Error())
		return
	}
	current, _, _ := s.m.effectiveAccountConfig()
	cfg := patch.prospective(current)
	if err := patch.validate(cfg); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	detail, err := account.Probe(r.Context(), cfg)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "provider": cfg.Provider, "detail": detail})
}

// researcherAliases resolves every operator-configured base alias by family. A family with
// no base is simply absent: only the family a task actually selects must be configured, and
// the account tool reports the missing one when it is used.
func (m *Manager) researcherAliases() (map[string]string, error) {
	if m == nil || m.pg == nil {
		return map[string]string{}, nil
	}
	bases := map[string]string{}
	for family, key := range map[string]string{
		account.AliasFamilyHackerOne: settingTestEmailResearcherAlias,
		account.AliasFamilyBugcrowd:  settingTestEmailResearcherAliasBugcrowd,
	} {
		value, _, err := m.pg.GetSetting(key)
		if err != nil {
			return nil, fmt.Errorf("the researcher alias base addresses could not be read")
		}
		base := strings.TrimSpace(value)
		if base == "" {
			continue
		}
		// Validate through the same derivation used at registration time, so a malformed or
		// already-tagged base is reported before a task depends on it.
		if _, err := account.ResearcherAliasFor(base, 1, "acct", 1); err != nil {
			return nil, err
		}
		bases[family] = base
	}
	return bases, nil
}
