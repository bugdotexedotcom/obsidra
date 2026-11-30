package notify

import (
	"fmt"
	"net/url"
	"slices"
	"strings"
	"unicode"
)

// This file holds what sets a bounty program alert apart from a finding: its wording, the
// platform names, and the helpers the channel renderers share to print one.

// Bounty platform identifiers carried in Snapshot.Platform and Filter.ProgramPlatforms. They
// mirror the programs package; notify is a leaf package and cannot import it.
const (
	PlatformHackerOne   = "hackerone"
	PlatformHackenProof = "hackenproof"
	PlatformBugcrowd    = "bugcrowd"
)

var programPlatforms = []string{PlatformHackerOne, PlatformHackenProof, PlatformBugcrowd}

const (
	// maxProgramAssetLines bounds the asset list in a message; AssetsAdded carries the rest
	// as "and N more".
	maxProgramAssetLines = 8
	// Names, types and identifiers come from the platform, so each is capped: one
	// pathological scope entry must not stretch a message past a channel's limit.
	maxProgramNameRunes       = 80
	maxProgramTypeRunes       = 40
	maxProgramIdentifierRunes = 100
	// maxProgramLineRunes is the render-time cap on one body line, for items that were not
	// built by ProgramItem.
	maxProgramLineRunes = 200
)

func normalizePlatform(p string) string { return strings.ToLower(strings.TrimSpace(p)) }

// ValidProgramPlatform reports whether p names a supported bounty platform, ignoring case
// and surrounding space.
func ValidProgramPlatform(p string) bool {
	return slices.Contains(programPlatforms, normalizePlatform(p))
}

// platformLabel is the display name of a platform. An unknown platform is echoed back
// rather than invented, and an empty one stays empty.
func platformLabel(platform string) string {
	switch normalizePlatform(platform) {
	case PlatformHackerOne:
		return "HackerOne"
	case PlatformHackenProof:
		return "HackenProof"
	case PlatformBugcrowd:
		return "Bugcrowd"
	}
	return OneLine(platform, 30)
}

// IsProgram reports whether this item is a bounty program alert rather than a finding.
func (i Item) IsProgram() bool { return IsProgramEvent(i.Kind) }

// ProgramItem renders a program snapshot into an Item the channel renderers print without
// knowing more about programs than Item.IsProgram: the headline goes in Name and the asset
// lines in Summary, while FindingID, VulnClass and Assets stay empty. Assets is left empty on
// purpose because Summary already lists the assets; filling both would print each twice.
func ProgramItem(snap Snapshot, detailURL string) Item {
	return Item{
		Kind:       snap.Kind,
		Name:       ProgramHeadline(snap),
		Severity:   normalizeSeverity(snap.Severity),
		Summary:    programSummary(snap),
		DetailURL:  detailURL,
		Program:    programLabel(snap),
		Platform:   snap.Platform,
		ProgramURL: snap.ProgramURL,
	}
}

// ProgramHeadline is the one-line headline of a program alert, for example
// "3 new assets in Lachain (HackenProof)". It is built from the structured fields at render
// time, so a snapshot stays valid when the wording changes.
func ProgramHeadline(s Snapshot) string {
	where := programLabel(s)
	if where == "" {
		where = "unnamed program"
	}
	if p := platformLabel(s.Platform); p != "" {
		where += " (" + p + ")"
	}
	switch s.Kind {
	case EventProgramNew:
		return "New program: " + where
	case EventProgramReopened:
		return "Program reopened: " + where
	case EventProgramAssetsAdded:
		switch n := assetCount(s); n {
		case 0:
			return "New assets in " + where
		case 1:
			return "1 new asset in " + where
		default:
			return fmt.Sprintf("%d new assets in %s", n, where)
		}
	}
	return "Program update: " + where
}

// programLabel names the program: its display name, else its handle, else "".
func programLabel(s Snapshot) string {
	for _, v := range []string{s.ProgramName, s.ProgramHandle} {
		if v = OneLine(v, maxProgramNameRunes); v != "" {
			return v
		}
	}
	return ""
}

// assetCount is how many new assets the alert covers. AssetsAdded is the authoritative total
// and may exceed the listed assets; the list length is the floor for a producer that left
// the total unset.
func assetCount(s Snapshot) int { return max(s.AssetsAdded, len(s.ProgramAssets)) }

// programSummary builds the body of a program alert: one line per asset, then a count of the
// rest. A new or reopened program leads with whether it pays, since that decides at a glance
// whether the alert is worth a look.
func programSummary(s Snapshot) string {
	var lines []string
	if s.Kind == EventProgramNew || s.Kind == EventProgramReopened {
		if s.Bounty {
			lines = append(lines, "Pays bounties")
		} else {
			lines = append(lines, "Does not pay bounties")
		}
	}
	lines = append(lines, programAssetLines(s)...)
	return strings.Join(lines, "\n")
}

func programAssetLines(s Snapshot) []string {
	var lines []string
	for _, a := range s.ProgramAssets {
		if len(lines) == maxProgramAssetLines {
			break
		}
		if line := programAssetLine(a); line != "" {
			lines = append(lines, line)
		}
	}
	// "and N more" only follows lines, so a bare count never appears under an empty list;
	// the headline already states the count.
	if len(lines) > 0 {
		if more := assetCount(s) - len(lines); more > 0 {
			lines = append(lines, fmt.Sprintf("and %d more", more))
		}
	}
	return lines
}

// programAssetLine renders one asset as "Type  identifier  severity, bounty eligible". Each
// part is flattened separately because OneLine would also collapse the two-space column gap.
func programAssetLine(a ProgramAsset) string {
	ident := OneLine(a.Identifier, maxProgramIdentifierRunes)
	if ident == "" {
		return ""
	}
	parts := make([]string, 0, 3)
	if typ := assetTypeLabel(a.Type); typ != "" {
		parts = append(parts, typ)
	}
	parts = append(parts, ident)
	var attrs []string
	if sev := normalizeSeverity(a.Severity); sev != "" {
		attrs = append(attrs, sev)
	}
	if a.Bounty {
		attrs = append(attrs, "bounty eligible")
	}
	if len(attrs) > 0 {
		parts = append(parts, strings.Join(attrs, ", "))
	}
	return strings.Join(parts, "  ")
}

// typeAcronyms stay upper case when assetTypeLabel lowers a platform's asset type.
var typeAcronyms = map[string]bool{
	"url": true, "cidr": true, "api": true, "ip": true, "apk": true,
	"ipa": true, "id": true, "ai": true, "ios": true,
}

// assetTypeLabel makes a platform's asset type readable: HackerOne sends upper snake case such
// as SMART_CONTRACT, which a chat message should not shout. A type that is not all upper case
// already reads as written and passes through.
func assetTypeLabel(t string) string {
	t = OneLine(t, maxProgramTypeRunes)
	if t != strings.ToUpper(t) {
		return t
	}
	words := strings.FieldsFunc(strings.ToLower(t), func(r rune) bool { return r == '_' || r == '-' || r == ' ' })
	for i, w := range words {
		switch {
		case typeAcronyms[w]:
			words[i] = strings.ToUpper(w)
		case i == 0:
			r := []rune(w)
			r[0] = unicode.ToUpper(r[0])
			words[i] = string(r)
		}
	}
	return strings.Join(words, " ")
}

// programBody returns the body lines of a program alert as the renderers print them: one per
// line of Summary, each flattened and capped. Summary arrives as text, and every renderer
// flattens text to one line, so a multi-line list needs this split to survive.
func programBody(it Item) []string {
	var out []string
	for _, line := range strings.Split(it.Summary, "\n") {
		if line = OneLine(line, maxProgramLineRunes); line != "" {
			out = append(out, line)
		}
	}
	return out
}

// programPageLink returns the label and address of the program's public page, or empty
// strings when there is none or it is not a plain http(s) address.
//
// Unlike DetailURL, which the administrator configures, this URL is derived from platform
// data, so it is checked rather than trusted: a parenthesis, quote or space in it would end a
// markdown destination or an HTML attribute early. A URL with any of those is dropped, not
// repaired.
func programPageLink(it Item) (label, link string) {
	raw := strings.TrimSpace(it.ProgramURL)
	if raw == "" {
		return "", ""
	}
	for _, r := range raw {
		if unicode.IsSpace(r) || unicode.IsControl(r) || strings.ContainsRune("\"'<>\\`()[]", r) {
			return "", ""
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", ""
	}
	label = "View program page"
	if p := platformLabel(it.Platform); p != "" {
		label = "View on " + p
	}
	return label, raw
}

// Nouns for the digest headers. The findings noun is what every digest said before program
// alerts existed and must not change.
const (
	nounFindings      = "findings"
	nounProgramAlerts = "program alerts"
	nounAlerts        = "alerts"
)

// digestNoun names what a batch holds, so a digest of program alerts never calls itself a
// list of findings. plural completes "N new ..."; heading starts the digest title.
func digestNoun(items []Item) (plural, heading string) {
	programs := 0
	for _, it := range items {
		if it.IsProgram() {
			programs++
		}
	}
	switch programs {
	case 0:
		return nounFindings, "Finding"
	case len(items):
		return nounProgramAlerts, "Program alert"
	}
	return nounAlerts, "Alert"
}
