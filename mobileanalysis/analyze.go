package mobileanalysis

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode/utf16"

	"obsidra/jsanalysis"
)

const (
	maxArchiveEntries   = 25000
	maxEntryReadBytes   = 8 << 20
	maxTotalScanBytes   = 48 << 20
	maxAPIEndpoints     = 300
	maxExtractedJSBytes = 12 << 20
	maxExtractedJSFiles = 20
)

// Options controls deterministic archive analysis.
type Options struct {
	// DecodedManifestPath, if provided (e.g. from apktool d), supplies a decoded
	// text AndroidManifest.xml for full XML parsing when the archive's own
	// AndroidManifest.xml is compiled binary AXML.
	DecodedManifestPath string
	// DecodedDir, if provided (e.g. an apktool/jadx/il output directory), is also
	// scanned for text XML configs, network_security_config.xml, and source leads.
	DecodedDir string
}

// AnalyzeArchive inspects one .apk, .xapk, .apks, or .ipa archive statically
// without executing any code or making any network calls.
func AnalyzeArchive(archivePath string, opts Options) (*MobileReport, error) {
	f, err := os.Open(archivePath)
	if err != nil {
		return nil, fmt.Errorf("mobileanalysis: open archive: %w", err)
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("mobileanalysis: stat archive: %w", err)
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		f.Close()
		return nil, fmt.Errorf("mobileanalysis: hash archive: %w", err)
	}
	archiveSHA := hex.EncodeToString(h.Sum(nil))
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		f.Close()
		return nil, err
	}
	zr, err := zip.NewReader(f, info.Size())
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("mobileanalysis: invalid zip/apk/ipa archive: %w", err)
	}
	defer f.Close()

	rep := &MobileReport{
		ArchivePath:   archivePath,
		ArchiveSHA256: archiveSHA,
		Platform:      PlatformUnknown,
		Framework:     FrameworkUnknown,
	}

	// Collect top-level entries; if this is an .xapk / .apks bundle containing
	// nested .apk files, inspect base.apk (or largest apk) recursively in memory!
	ctx := newScanAccumulator()
	var nestedAPKs []*zip.File
	for idx, zf := range zr.File {
		if idx >= maxArchiveEntries {
			rep.Warnings = append(rep.Warnings, "archive entry count exceeded cap; remaining entries skipped")
			break
		}
		name := cleanZipName(zf.Name)
		if name == "" {
			continue
		}
		ctx.recordPath(name)
		lower := strings.ToLower(name)
		if strings.HasSuffix(lower, ".apk") && !strings.Contains(lower, "__macosx") {
			rep.SplitAPKs = append(rep.SplitAPKs, name)
			nestedAPKs = append(nestedAPKs, zf)
			continue
		}
		ctx.inspectZipEntry(zf, name, rep)
	}

	// Unpack nested base.apk + config splits inside .xapk / .apks bundles.
	if len(nestedAPKs) > 0 {
		rep.Platform = PlatformAndroid
		sort.Slice(nestedAPKs, func(i, j int) bool {
			li, lj := strings.ToLower(nestedAPKs[i].Name), strings.ToLower(nestedAPKs[j].Name)
			bi := strings.HasSuffix(li, "base.apk") || !strings.Contains(li, "config.")
			bj := strings.HasSuffix(lj, "base.apk") || !strings.Contains(lj, "config.")
			if bi != bj {
				return bi
			}
			return nestedAPKs[i].UncompressedSize64 > nestedAPKs[j].UncompressedSize64
		})
		for i, naf := range nestedAPKs {
			if i >= 6 {
				break
			}
			rawAPK, rerr := readZipEntryBounded(naf, 64<<20)
			if rerr != nil || len(rawAPK) == 0 {
				continue
			}
			nzr, nerr := zip.NewReader(bytes.NewReader(rawAPK), int64(len(rawAPK)))
			if nerr != nil {
				continue
			}
			for j, sub := range nzr.File {
				if j >= maxArchiveEntries {
					break
				}
				sname := cleanZipName(sub.Name)
				if sname == "" {
					continue
				}
				ctx.recordPath(sname)
				ctx.inspectZipEntry(sub, naf.Name+"!"+sname, rep)
			}
		}
	}

	// Optional decoded manifest (e.g. from apktool) overrides binary AXML.
	if p := strings.TrimSpace(opts.DecodedManifestPath); p != "" {
		if raw, rerr := os.ReadFile(p); rerr == nil && len(raw) > 0 {
			parseAndroidManifestXML(raw, p, rep, ctx)
		}
	}
	if d := strings.TrimSpace(opts.DecodedDir); d != "" {
		scanDecodedDirectory(d, rep, ctx)
	}

	finalizeReport(rep, ctx)
	return rep, nil
}

type scanAccumulator struct {
	paths         map[string]bool
	endpoints     map[string]bool
	headers       map[string]bool
	findings      map[string]StaticFinding
	secrets       map[string]SecretFingerprint
	deepLinks     map[string]DeepLink
	permissions   map[string]bool
	totalScanned  int64
	jsTotalBytes  int
}

func newScanAccumulator() *scanAccumulator {
	return &scanAccumulator{
		paths:       map[string]bool{},
		endpoints:   map[string]bool{},
		headers:     map[string]bool{},
		findings:    map[string]StaticFinding{},
		secrets:     map[string]SecretFingerprint{},
		deepLinks:   map[string]DeepLink{},
		permissions: map[string]bool{},
	}
}

func (a *scanAccumulator) recordPath(p string) {
	a.paths[strings.ToLower(p)] = true
}

func (a *scanAccumulator) addFinding(f StaticFinding) {
	f.Snippet, _ = jsanalysis.RedactText(strings.TrimSpace(f.Snippet))
	if len(f.Snippet) > 220 {
		f.Snippet = f.Snippet[:220] + "..."
	}
	key := f.Kind + "|" + f.Title + "|" + f.Source
	if _, exists := a.findings[key]; !exists {
		a.findings[key] = f
	}
}

func (a *scanAccumulator) addDeepLink(dl DeepLink) {
	dl.Scheme = strings.ToLower(strings.TrimSpace(dl.Scheme))
	if dl.Scheme == "" {
		return
	}
	key := dl.Scheme + "|" + dl.Host + "|" + dl.Path
	if _, exists := a.deepLinks[key]; !exists {
		a.deepLinks[key] = dl
	}
}

func (a *scanAccumulator) addEndpoint(u string) {
	u = strings.TrimRight(strings.TrimSpace(u), `"'.,;)>]}`)
	if len(u) < 10 || len(u) > 300 || len(a.endpoints) >= maxAPIEndpoints {
		return
	}
	low := strings.ToLower(u)
	// Filter noisy XML namespace / W3C / Android schema / Play Store boilerplate URLs.
	for _, skip := range []string{
		"schemas.android.com", "www.w3.org", "xml.org", "apache.org/licenses",
		"xmlns.com", "purl.org", "ns.adobe.com", "play.google.com/store",
		"itunes.apple.com", "fonts.googleapis.com", "example.com", "example.org",
		"localhost", "127.0.0.1", "0.0.0.0", "github.com/", "mozilla.org/",
	} {
		if strings.Contains(low, skip) {
			return
		}
	}
	a.endpoints[u] = true
}

func (a *scanAccumulator) addHeader(h string) {
	h = strings.TrimSpace(h)
	if h != "" {
		a.headers[h] = true
	}
}

func (a *scanAccumulator) addSecret(kind, source, value string) {
	sum := sha256.Sum256([]byte(kind + ":" + value))
	fp := hex.EncodeToString(sum[:8])
	if _, exists := a.secrets[fp]; !exists {
		a.secrets[fp] = SecretFingerprint{
			Kind:        kind,
			Source:      source,
			Fingerprint: fp,
			Length:      len(value),
		}
	}
}

func (a *scanAccumulator) inspectZipEntry(zf *zip.File, label string, rep *MobileReport) {
	if zf.FileInfo().IsDir() {
		return
	}
	lower := strings.ToLower(label)
	base := strings.ToLower(filepath.Base(zf.Name))

	// Detect platform from canonical archive members.
	if base == "androidmanifest.xml" || strings.HasSuffix(lower, ".dex") {
		rep.Platform = PlatformAndroid
	}
	if strings.Contains(lower, "payload/") && strings.Contains(lower, ".app/") {
		rep.Platform = PlatformIOS
	}

	// 1. AndroidManifest.xml (text XML or binary AXML).
	if base == "androidmanifest.xml" {
		if raw, err := readZipEntryBounded(zf, maxEntryReadBytes); err == nil {
			if bytes.HasPrefix(bytes.TrimSpace(raw), []byte("<")) {
				parseAndroidManifestXML(raw, label, rep, a)
			} else {
				parseBinaryAXMLStrings(raw, label, rep, a)
			}
		}
		return
	}

	// 2. Android network_security_config.xml
	if strings.Contains(base, "network_security_config") && strings.HasSuffix(base, ".xml") {
		if raw, err := readZipEntryBounded(zf, 2<<20); err == nil {
			analyzeNetworkSecurityConfig(raw, label, a)
		}
		return
	}

	// 3. iOS Info.plist / entitlements
	if base == "info.plist" && strings.Contains(lower, ".app/") {
		if raw, err := readZipEntryBounded(zf, 2<<20); err == nil {
			parseIOSInfoPlist(raw, label, rep, a)
		}
		return
	}
	if strings.HasSuffix(base, ".entitlements") || base == "embedded.mobileprovision" {
		if raw, err := readZipEntryBounded(zf, 2<<20); err == nil {
			analyzeIOSEntitlements(raw, label, a)
		}
		return
	}

	// 4. Embedded React Native / Capacitor / Cordova JS bundles -> capture for jsanalysis handoff!
	if isEmbeddedHybridJS(lower, base) && len(rep.JSBundles) < maxExtractedJSFiles && a.jsTotalBytes < maxExtractedJSBytes {
		if raw, err := readZipEntryBounded(zf, 6<<20); err == nil && len(raw) >= 64 {
			sum := sha256.Sum256(raw)
			rep.JSBundles = append(rep.JSBundles, ExtractedJSBundle{
				Name:   label,
				SHA256: hex.EncodeToString(sum[:]),
				Bytes:  len(raw),
				Body:   raw,
			})
			a.jsTotalBytes += len(raw)
			scanTextForMobileSignals(raw, label, a)
		}
		return
	}

	// 5. High-signal config, JSON, properties, DEX, IL, or strings files (bounded total scan budget).
	if a.totalScanned >= maxTotalScanBytes {
		return
	}
	if isHighSignalScanFile(lower, base) {
		limit := int64(4 << 20)
		if strings.HasSuffix(base, ".dex") || strings.HasSuffix(base, ".dll") || strings.HasSuffix(base, ".blob") {
			limit = 6 << 20
		}
		if raw, err := readZipEntryBounded(zf, limit); err == nil && len(raw) > 0 {
			a.totalScanned += int64(len(raw))
			scanTextForMobileSignals(raw, label, a)
		}
	}
}

func isEmbeddedHybridJS(lower, base string) bool {
	if base == "index.android.bundle" || base == "main.jsbundle" {
		return true
	}
	if strings.HasSuffix(base, ".js") || strings.HasSuffix(base, ".mjs") {
		return strings.Contains(lower, "assets/www/") ||
			strings.Contains(lower, "assets/public/") ||
			strings.Contains(lower, "assets/flutter_assets/") ||
			strings.Contains(lower, ".app/www/") ||
			strings.Contains(lower, ".app/public/")
	}
	return false
}

func isHighSignalScanFile(lower, base string) bool {
	if strings.HasSuffix(base, ".json") || strings.HasSuffix(base, ".xml") ||
		strings.HasSuffix(base, ".properties") || strings.HasSuffix(base, ".plist") ||
		strings.HasSuffix(base, ".env") || strings.HasSuffix(base, ".config") ||
		strings.HasSuffix(base, ".yaml") || strings.HasSuffix(base, ".yml") ||
		strings.HasSuffix(base, ".il") || strings.HasSuffix(base, ".smali") ||
		strings.HasSuffix(base, ".java") || strings.HasSuffix(base, ".kt") {
		// Skip noisy resource drawables/layouts/values unless strings/config.
		if strings.Contains(lower, "res/drawable") || strings.Contains(lower, "res/layout") || strings.Contains(lower, "res/anim") {
			return false
		}
		return true
	}
	if base == "classes.dex" || base == "classes2.dex" || base == "assemblies.blob" ||
		strings.HasSuffix(base, ".dll") || strings.Contains(lower, "google-services.json") ||
		strings.Contains(lower, "googleservice-info.plist") {
		return true
	}
	return false
}

var (
	mobileURLPattern         = regexp.MustCompile(`https?://[a-zA-Z0-9._-]+\.[a-zA-Z]{2,24}(?::\d{2,5})?(?:/[A-Za-z0-9_./~:?#\[\]@!$&'*+,;=%-]{0,180})?`)
	mobileCustomHeaderRe     = regexp.MustCompile(`\b(X-(?:Mobile-[A-Za-z-]+|App-[A-Za-z-]+|API-Key|Auth-[A-Za-z-]+|Client-[A-Za-z-]+|Device-[A-Za-z-]+|Signature|Tenant-[A-Za-z-]+)|Client_Id|Client_Secret)\b`)
	mobileWeakCryptoRe       = regexp.MustCompile(`(?i)\b(?:AES/ECB|DES/ECB|Cipher\.getInstance\(["']AES["']\)|IvParameterSpec|AesManaged|MD5|SHA-1)\b`)
	mobileWebViewDangerRe    = regexp.MustCompile(`\b(?:AllowUniversalAccessFromFileURLs|setAllowUniversalAccessFromFileURLs|AllowFileAccessFromFileURLs|setAllowFileAccessFromFileURLs|addJavascriptInterface|onReceivedSslError)\b`)
	mobileTrustAllRe         = regexp.MustCompile(`\b(?:TrustAllCerts|ALLOW_ALL_HOSTNAME_VERIFIER|ServerCertificateCustomValidationCallback|checkServerTrusted)\b`)
	mobileBiometricNoKeyRe   = regexp.MustCompile(`\bBiometricPrompt\.Authenticate\b|\bBiometricPrompt\b`)
	mobileSecretPatterns     = []struct {
		kind string
		re   *regexp.Regexp
	}{
		{"aws_access_key", regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)},
		{"google_api_key", regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`)},
		{"firebase_url", regexp.MustCompile(`https://[a-zA-Z0-9-]+\.firebaseio\.com`)},
		{"stripe_live_key", regexp.MustCompile(`\b[sr]k_live_[0-9a-zA-Z]{16,}\b`)},
		{"private_key", regexp.MustCompile(`-----BEGIN [A-Z ]{0,32}PRIVATE KEY-----`)},
		{"client_secret_literal", regexp.MustCompile(`(?i)\b(?:ClientSecret|Client_Secret|MuleSoftClientSecret|RasClientSecret|TransmitToken|api[_-]?secret|signing[_-]?key)\b\s*[:=]\s*["']([^"'\s]{12,160})["']`)},
		{"hardcoded_aes_key", regexp.MustCompile(`(?i)\b(?:_?aesKey|AES_KEY|SECRET_KEY|ENCRYPTION_KEY)\b[^\n]{0,60}["']([^"'\s]{12,64})["']`)},
	}
)

func scanTextForMobileSignals(raw []byte, source string, a *scanAccumulator) {
	// Extract printable ASCII strings from binary blobs (.dex, .dll, .blob) as well as plain text.
	text := string(raw)
	for _, u := range mobileURLPattern.FindAllString(text, 120) {
		a.addEndpoint(u)
	}
	for _, m := range mobileCustomHeaderRe.FindAllStringSubmatch(text, 30) {
		a.addHeader(m[1])
	}
	for _, pat := range mobileSecretPatterns {
		for _, m := range pat.re.FindAllStringSubmatch(text, 10) {
			val := m[0]
			if len(m) > 1 && m[1] != "" {
				val = m[1]
			}
			a.addSecret(pat.kind, source, val)
		}
	}
	if m := mobileWebViewDangerRe.FindString(text); m != "" {
		sev := "medium"
		if strings.Contains(m, "UniversalAccess") || strings.Contains(m, "addJavascriptInterface") || strings.Contains(m, "onReceivedSslError") {
			sev = "high"
		}
		a.addFinding(StaticFinding{
			Kind:     "webview_dangerous_api",
			Severity: sev,
			Title:    "Dangerous WebView/SSL API usage: " + m,
			Source:   source,
			Detail:   "Found " + m + " in application code; inspect whether untrusted URLs or file:// origins reach this WebView.",
			Snippet:  m,
		})
	}
	if m := mobileTrustAllRe.FindString(text); m != "" {
		a.addFinding(StaticFinding{
			Kind:     "tls_validation_weakness",
			Severity: "medium",
			Title:    "Custom TLS certificate/hostname trust override: " + m,
			Source:   source,
			Detail:   "Custom TLS trust handler (" + m + ") present; verify it does not blindly accept arbitrary certificates.",
			Snippet:  m,
		})
	}
	if m := mobileWeakCryptoRe.FindString(text); m != "" && !strings.Contains(strings.ToLower(source), "res/") {
		a.addFinding(StaticFinding{
			Kind:     "weak_crypto_indicator",
			Severity: "low",
			Title:    "Crypto primitive indicator (" + m + ") — inspect key/IV management",
			Source:   source,
			Detail:   "Detected " + m + "; check for hardcoded keys, static IVs, or ECB mode.",
			Snippet:  m,
		})
	}
	if mobileBiometricNoKeyRe.MatchString(text) && !strings.Contains(text, "CryptoObject") && !strings.Contains(text, "AndroidKeyStore") {
		a.addFinding(StaticFinding{
			Kind:     "biometric_without_keystore",
			Severity: "medium",
			Title:    "BiometricPrompt without CryptoObject / AndroidKeyStore binding",
			Source:   source,
			Detail:   "BiometricPrompt appears without CryptoObject/AndroidKeyStore references in the same module; verify whether biometric auth is purely a client-side boolean callback.",
		})
	}
}

// --- Android Manifest (Text XML + Binary AXML string-pool fallback) ---

type androidManifestXML struct {
	Package     string `xml:"package,attr"`
	VersionName string `xml:"versionName,attr"`
	UsesSDK     struct {
		MinSDK    string `xml:"minSdkVersion,attr"`
		TargetSDK string `xml:"targetSdkVersion,attr"`
	} `xml:"uses-sdk"`
	Permissions []struct {
		Name string `xml:"name,attr"`
	} `xml:"uses-permission"`
	Application struct {
		Debuggable           string `xml:"debuggable,attr"`
		AllowBackup          string `xml:"allowBackup,attr"`
		UsesCleartextTraffic string `xml:"usesCleartextTraffic,attr"`
		NetworkSecurityCfg   string `xml:"networkSecurityConfig,attr"`
		Activities           []androidComponentXML `xml:"activity"`
		ActivityAliases      []androidComponentXML `xml:"activity-alias"`
		Services             []androidComponentXML `xml:"service"`
		Receivers            []androidComponentXML `xml:"receiver"`
		Providers            []androidComponentXML `xml:"provider"`
	} `xml:"application"`
}

type androidComponentXML struct {
	Name          string `xml:"name,attr"`
	Exported      string `xml:"exported,attr"`
	Permission    string `xml:"permission,attr"`
	Authorities   string `xml:"authorities,attr"`
	IntentFilters []struct {
		Actions []struct {
			Name string `xml:"name,attr"`
		} `xml:"action"`
		Categories []struct {
			Name string `xml:"name,attr"`
		} `xml:"category"`
		Data []struct {
			Scheme     string `xml:"scheme,attr"`
			Host       string `xml:"host,attr"`
			Path       string `xml:"path,attr"`
			PathPrefix string `xml:"pathPrefix,attr"`
		} `xml:"data"`
	} `xml:"intent-filter"`
}

func parseAndroidManifestXML(raw []byte, source string, rep *MobileReport, a *scanAccumulator) {
	rep.Platform = PlatformAndroid
	// Strip android: namespace prefix for clean Go encoding/xml attribute binding.
	clean := bytes.ReplaceAll(raw, []byte("android:"), []byte(""))
	var m androidManifestXML
	if err := xml.Unmarshal(clean, &m); err != nil {
		return
	}
	if m.Package != "" {
		rep.PackageID = m.Package
	}
	if m.VersionName != "" {
		rep.VersionName = m.VersionName
	}
	if m.UsesSDK.MinSDK != "" {
		rep.MinSDK = m.UsesSDK.MinSDK
	}
	if m.UsesSDK.TargetSDK != "" {
		rep.TargetSDK = m.UsesSDK.TargetSDK
	}
	for _, p := range m.Permissions {
		if p.Name != "" {
			a.permissions[p.Name] = true
		}
	}
	if strings.EqualFold(m.Application.Debuggable, "true") {
		a.addFinding(StaticFinding{
			Kind: "android_debuggable", Severity: "high",
			Title: "android:debuggable=\"true\" enabled in AndroidManifest.xml", Source: source,
			Detail: "Any local user/ADB session can attach jdb/run-as and read private app storage without root.",
		})
	}
	if strings.EqualFold(m.Application.AllowBackup, "true") {
		a.addFinding(StaticFinding{
			Kind: "android_allow_backup", Severity: "low",
			Title: "android:allowBackup=\"true\" in AndroidManifest.xml", Source: source,
			Detail: "Application data may be included in backups unless restricted by fullBackupContent / dataExtractionRules.",
		})
	}
	if strings.EqualFold(m.Application.UsesCleartextTraffic, "true") {
		a.addFinding(StaticFinding{
			Kind: "android_cleartext_traffic", Severity: "medium",
			Title: "android:usesCleartextTraffic=\"true\" enabled globally", Source: source,
			Detail: "Application permits unencrypted HTTP traffic across all domains.",
		})
	}

	inspectComps := func(kind string, comps []androidComponentXML) {
		for _, c := range comps {
			isExported := strings.EqualFold(c.Exported, "true") || (c.Exported == "" && len(c.IntentFilters) > 0)
			if !isExported {
				continue
			}
			ec := ExportedComponent{
				Kind:       kind,
				Name:       c.Name,
				Permission: c.Permission,
			}
			if c.Authorities != "" {
				ec.Authorities = strings.Split(c.Authorities, ";")
			}
			browsable := false
			for _, f := range c.IntentFilters {
				for _, act := range f.Actions {
					ec.Actions = append(ec.Actions, act.Name)
				}
				for _, cat := range f.Categories {
					if strings.HasSuffix(cat.Name, "BROWSABLE") {
						browsable = true
					}
				}
				for _, d := range f.Data {
					if d.Scheme != "" {
						ec.Schemes = append(ec.Schemes, d.Scheme)
						path := d.Path
						if path == "" {
							path = d.PathPrefix
						}
						a.addDeepLink(DeepLink{Scheme: d.Scheme, Host: d.Host, Path: path, Source: c.Name})
					}
				}
			}
			rep.ExportedComponents = append(rep.ExportedComponents, ec)
			if c.Permission == "" && (kind == "provider" || kind == "service" || kind == "receiver") {
				a.addFinding(StaticFinding{
					Kind: "exported_component_no_permission", Severity: "medium",
					Title: fmt.Sprintf("Exported Android %s without permission: %s", kind, c.Name), Source: source,
					Detail: "Any third-party app on the device can invoke or query this exported " + kind + ".",
				})
			}
			if browsable && len(ec.Schemes) > 0 {
				a.addFinding(StaticFinding{
					Kind: "browsable_deeplink", Severity: "info",
					Title: fmt.Sprintf("BROWSABLE deep link handler on %s (%s)", c.Name, strings.Join(ec.Schemes, ",")), Source: source,
					Detail: "Verify intent/URI validation, OAuth token handling, and WebView URL loading for deep-link hijacking.",
				})
			}
		}
	}
	inspectComps("activity", m.Application.Activities)
	inspectComps("activity", m.Application.ActivityAliases)
	inspectComps("service", m.Application.Services)
	inspectComps("receiver", m.Application.Receivers)
	inspectComps("provider", m.Application.Providers)
}

// parseBinaryAXMLStrings extracts UTF-16LE & ASCII strings from compiled binary
// AndroidManifest.xml so even without apktool, package ID, permissions, deep-link
// schemes, and manifest flags are recovered deterministically.
func parseBinaryAXMLStrings(raw []byte, source string, rep *MobileReport, a *scanAccumulator) {
	rep.Platform = PlatformAndroid
	// Decode UTF-16LE runs (Android AXML string pool commonly uses UTF-16LE).
	var utf16Text strings.Builder
	for i := 0; i+1 < len(raw); i += 2 {
		u := uint16(raw[i]) | (uint16(raw[i+1]) << 8)
		if u >= 0x20 && u <= 0x7e {
			utf16Text.WriteRune(rune(utf16.Decode([]uint16{u})[0]))
		} else {
			utf16Text.WriteByte('\n')
		}
	}
	combined := string(raw) + "\n" + utf16Text.String()
	permRe := regexp.MustCompile(`android\.permission\.[A-Z0-9_]+`)
	for _, p := range permRe.FindAllString(combined, 60) {
		a.permissions[p] = true
	}
	if strings.Contains(combined, "usesCleartextTraffic") {
		a.addFinding(StaticFinding{
			Kind: "manifest_flag_present", Severity: "info",
			Title: "usesCleartextTraffic attribute present in binary AndroidManifest.xml", Source: source,
			Detail: "Decode with apktool to inspect exact boolean value.",
		})
	}
	if strings.Contains(combined, "BROWSABLE") {
		a.addFinding(StaticFinding{
			Kind: "browsable_deeplink_binary", Severity: "info",
			Title: "BROWSABLE deep-link intent-filter present in binary AndroidManifest.xml", Source: source,
			Detail: "Decode manifest with apktool to enumerate custom schemes and host/path restrictions.",
		})
	}
	scanTextForMobileSignals([]byte(combined), source, a)
}

func analyzeNetworkSecurityConfig(raw []byte, source string, a *scanAccumulator) {
	text := string(raw)
	if strings.Contains(text, `src="user"`) {
		a.addFinding(StaticFinding{
			Kind: "android_trusts_user_ca", Severity: "low",
			Title: "network_security_config.xml trusts user-installed CAs", Source: source,
			Detail: "User CAs are trusted (enables direct HTTPS interception via Obsidra recording proxy without patching).",
		})
	}
	if strings.Contains(text, `cleartextTrafficPermitted="true"`) {
		a.addFinding(StaticFinding{
			Kind: "android_nsc_cleartext", Severity: "medium",
			Title: "Cleartext HTTP traffic permitted in network_security_config.xml", Source: source,
			Detail: "At least one domain-config or base-config sets cleartextTrafficPermitted=\"true\".",
		})
	}
	if !strings.Contains(text, "<pin-set") {
		a.addFinding(StaticFinding{
			Kind: "android_no_nsc_pinning", Severity: "info",
			Title: "No certificate pinning (<pin-set>) in network_security_config.xml", Source: source,
			Detail: "Declarative Android network security pinning is absent (check runtime code for OkHttp CertificatePinner).",
		})
	}
}

// --- iOS Info.plist & Entitlements ---

var (
	plistKeyValRe  = regexp.MustCompile(`(?s)<key>([^<]+)</key>\s*<string>([^<]*)</string>`)
	plistURLSchRe  = regexp.MustCompile(`(?s)<key>CFBundleURLSchemes</key>\s*<array>(.*?)</array>`)
	plistStringTag = regexp.MustCompile(`<string>([^<]+)</string>`)
)

func parseIOSInfoPlist(raw []byte, source string, rep *MobileReport, a *scanAccumulator) {
	rep.Platform = PlatformIOS
	text := string(raw)
	for _, m := range plistKeyValRe.FindAllStringSubmatch(text, 80) {
		k, v := strings.TrimSpace(m[1]), strings.TrimSpace(m[2])
		switch k {
		case "CFBundleIdentifier":
			rep.PackageID = v
		case "CFBundleShortVersionString":
			rep.VersionName = v
		case "MinimumOSVersion":
			rep.MinSDK = v
		}
	}
	if strings.Contains(text, "NSAllowsArbitraryLoads") && strings.Contains(text, "<true/>") {
		a.addFinding(StaticFinding{
			Kind: "ios_ats_disabled", Severity: "medium",
			Title: "iOS App Transport Security (NSAllowsArbitraryLoads) disabled in Info.plist", Source: source,
			Detail: "Cleartext HTTP connections are permitted globally on iOS.",
		})
	}
	for _, blk := range plistURLSchRe.FindAllStringSubmatch(text, 20) {
		for _, sm := range plistStringTag.FindAllStringSubmatch(blk[1], 20) {
			scheme := strings.TrimSpace(sm[1])
			if scheme != "" {
				a.addDeepLink(DeepLink{Scheme: scheme, Source: source})
				a.addFinding(StaticFinding{
					Kind: "ios_custom_url_scheme", Severity: "info",
					Title: "iOS custom URL scheme registered: " + scheme + "://", Source: source,
					Detail: "Test custom URL scheme handling (application:openURL:) for auth/token hijacking or unvalidated navigation.",
				})
			}
		}
	}
	scanTextForMobileSignals(raw, source, a)
}

func analyzeIOSEntitlements(raw []byte, source string, a *scanAccumulator) {
	text := string(raw)
	if strings.Contains(text, "<key>get-task-allow</key>") && strings.Contains(text, "<true/>") {
		a.addFinding(StaticFinding{
			Kind: "ios_debuggable_entitlement", Severity: "high",
			Title: "iOS get-task-allow=true (debuggable entitlement)", Source: source,
			Detail: "App binary carries debuggable entitlement permitting debugger/Frida attachment without jailbreak.",
		})
	}
	applinkRe := regexp.MustCompile(`applinks:([a-zA-Z0-9._*-]+)`)
	for _, m := range applinkRe.FindAllStringSubmatch(text, 20) {
		a.addDeepLink(DeepLink{Scheme: "https", Host: m[1], Source: source + " (applinks)"})
	}
}

func scanDecodedDirectory(dir string, rep *MobileReport, a *scanAccumulator) {
	count := 0
	_ = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || count >= 300 {
			return nil
		}
		lower := strings.ToLower(path)
		base := strings.ToLower(d.Name())
		if base == "androidmanifest.xml" {
			if raw, rerr := os.ReadFile(path); rerr == nil && bytes.HasPrefix(bytes.TrimSpace(raw), []byte("<")) {
				parseAndroidManifestXML(raw, path, rep, a)
				count++
			}
			return nil
		}
		if strings.Contains(base, "network_security_config") && strings.HasSuffix(base, ".xml") {
			if raw, rerr := os.ReadFile(path); rerr == nil {
				analyzeNetworkSecurityConfig(raw, path, a)
				count++
			}
			return nil
		}
		if strings.HasSuffix(base, ".il") || strings.HasSuffix(base, ".json") || strings.HasSuffix(base, ".plist") {
			if info, ierr := d.Info(); ierr == nil && info.Size() > 0 && info.Size() <= 4<<20 {
				if raw, rerr := os.ReadFile(path); rerr == nil {
					scanTextForMobileSignals(raw, path, a)
					count++
				}
			}
		}
		_ = lower
		return nil
	})
}

func detectFramework(rep *MobileReport, a *scanAccumulator) {
	has := func(substr string) bool {
		for p := range a.paths {
			if strings.Contains(p, substr) {
				return true
			}
		}
		return false
	}
	var signals []string
	switch {
	case has("libflutter.so") || has("libapp.so") || has("flutter_assets"):
		rep.Framework = FrameworkFlutter
		signals = append(signals, "libflutter.so/flutter_assets")
	case has("index.android.bundle") || has("main.jsbundle") || has("libhermes.so") || has("libreactnative"):
		rep.Framework = FrameworkReactNative
		signals = append(signals, "react_native/hermes")
	case has("assemblies.blob") || has("libmonodroid.so") || has("xamarin"):
		rep.Framework = FrameworkXamarin
		signals = append(signals, "xamarin/mono assemblies.blob")
	case has("assets/public/capacitor") || has("capacitor.config.json"):
		rep.Framework = FrameworkCapacitor
		signals = append(signals, "capacitor.config.json")
	case has("assets/www/cordova.js") || has("cordova_plugins.js"):
		rep.Framework = FrameworkCordova
		signals = append(signals, "cordova.js")
	case rep.Platform == PlatformIOS:
		rep.Framework = FrameworkIOSNative
		signals = append(signals, "Payload/*.app")
	case rep.Platform == PlatformAndroid:
		rep.Framework = FrameworkAndroidNative
		signals = append(signals, "classes.dex")
	}
	rep.FrameworkSignals = signals
}

func finalizeReport(rep *MobileReport, a *scanAccumulator) {
	detectFramework(rep, a)
	for p := range a.permissions {
		rep.Permissions = append(rep.Permissions, p)
	}
	sort.Strings(rep.Permissions)
	for _, dl := range a.deepLinks {
		rep.DeepLinks = append(rep.DeepLinks, dl)
	}
	sort.Slice(rep.DeepLinks, func(i, j int) bool { return rep.DeepLinks[i].Scheme+rep.DeepLinks[i].Host < rep.DeepLinks[j].Scheme+rep.DeepLinks[j].Host })
	for _, f := range a.findings {
		rep.Findings = append(rep.Findings, f)
	}
	sort.Slice(rep.Findings, func(i, j int) bool { return rep.Findings[i].Kind+rep.Findings[i].Title < rep.Findings[j].Kind+rep.Findings[j].Title })
	for _, s := range a.secrets {
		rep.Secrets = append(rep.Secrets, s)
	}
	sort.Slice(rep.Secrets, func(i, j int) bool { return rep.Secrets[i].Kind+rep.Secrets[i].Fingerprint < rep.Secrets[j].Kind+rep.Secrets[j].Fingerprint })
	for u := range a.endpoints {
		rep.APIEndpoints = append(rep.APIEndpoints, u)
	}
	sort.Strings(rep.APIEndpoints)
	for h := range a.headers {
		rep.CustomHeaders = append(rep.CustomHeaders, h)
	}
	sort.Strings(rep.CustomHeaders)
	rep.Counts = map[string]int{
		"split_apks":          len(rep.SplitAPKs),
		"permissions":         len(rep.Permissions),
		"exported_components": len(rep.ExportedComponents),
		"deep_links":          len(rep.DeepLinks),
		"findings":            len(rep.Findings),
		"secrets":             len(rep.Secrets),
		"api_endpoints":       len(rep.APIEndpoints),
		"custom_headers":      len(rep.CustomHeaders),
		"js_bundles":          len(rep.JSBundles),
	}
}

func cleanZipName(name string) string {
	clean := filepath.ToSlash(filepath.Clean(strings.ReplaceAll(name, "\\", "/")))
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
		return ""
	}
	return clean
}

func readZipEntryBounded(zf *zip.File, maxBytes int64) ([]byte, error) {
	rc, err := zf.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(io.LimitReader(rc, maxBytes))
}
