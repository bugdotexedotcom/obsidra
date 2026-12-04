package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"

	actool "obsidra-sdk/tool"
	"obsidra/agent"
	"obsidra/netguard"
	"obsidra/runctx"
)

const hiddenGemReconToolName = "hidden_gem_recon"

var defaultNonStandardWebPorts = "8080,8443,8000,8008,8888,9000,9090,9443,3000,4000,5000,7001,7443,10443"

var defaultVhostPrefixes = []string{
	"admin", "internal", "staging", "stg", "dev", "qa", "uat", "preprod",
	"backoffice", "ops", "portal", "api-internal", "api-dev", "api-stg",
	"console", "grafana", "kibana", "swagger", "jenkins", "argocd",
	"legacy", "old", "beta", "v2", "partner", "b2b",
}

var defaultSpecPaths = []string{
	"/.well-known/openid-configuration",
	"/swagger.json",
	"/swagger/v1/swagger.json",
	"/v2/api-docs",
	"/v3/api-docs",
	"/openapi.json",
	"/api/openapi.json",
	"/graphql",
	"/actuator",
	"/actuator/env",
	"/metrics",
	"/api/docs",
	"/robots.txt",
	"/sitemap.xml",
}

var takeoverCNAMESuffixes = []string{
	".s3.amazonaws.com", ".s3-website", ".cloudfront.net",
	".azurewebsites.net", ".cloudapp.azure.com", ".trafficmanager.net",
	".github.io", ".herokudns.com", ".herokuapp.com", ".fastly.net",
	".zendesk.com", ".pantheonsite.io", ".netlify.app", ".vercel.app",
	".myshopify.com", ".readme.io", ".bitbucket.io", ".surge.sh",
}

// shodanFaviconMMH3 computes the exact signed 32-bit MurmurHash3 value that
// Shodan (`http.favicon.hash:<val>`) and FOFA (`icon_hash="<val>"`) index:
// standard base64 with '\n' inserted every 76 characters plus a trailing '\n'
// (matching Python's codecs.encode(raw, "base64")).
func shodanFaviconMMH3(raw []byte) int32 {
	b64 := base64.StdEncoding.EncodeToString(raw)
	var wrapped bytes.Buffer
	for i := 0; i < len(b64); i += 76 {
		end := i + 76
		if end > len(b64) {
			end = len(b64)
		}
		wrapped.WriteString(b64[i:end])
		wrapped.WriteByte('\n')
	}
	return int32(murmurHash3_32(wrapped.Bytes(), 0))
}

// murmurHash3_32 implements standard MurmurHash3 x86 32-bit (Austin Appleby).
func murmurHash3_32(data []byte, seed uint32) uint32 {
	const (
		c1 uint32 = 0xcc9e2d51
		c2 uint32 = 0x1b873593
	)
	h1 := seed
	nblocks := len(data) / 4
	for i := 0; i < nblocks; i++ {
		k1 := binary.LittleEndian.Uint32(data[i*4:])
		k1 *= c1
		k1 = bits.RotateLeft32(k1, 15)
		k1 *= c2
		h1 ^= k1
		h1 = bits.RotateLeft32(h1, 13)
		h1 = h1*5 + 0xe6546b64
	}
	tail := data[nblocks*4:]
	var k1 uint32
	switch len(tail) {
	case 3:
		k1 ^= uint32(tail[2]) << 16
		fallthrough
	case 2:
		k1 ^= uint32(tail[1]) << 8
		fallthrough
	case 1:
		k1 ^= uint32(tail[0])
		k1 *= c1
		k1 = bits.RotateLeft32(k1, 15)
		k1 *= c2
		h1 ^= k1
	}
	h1 ^= uint32(len(data))
	h1 ^= h1 >> 16
	h1 *= 0x85ebca6b
	h1 ^= h1 >> 13
	h1 *= 0xc2b2ae35
	h1 ^= h1 >> 16
	return h1
}

type dnsxRecord struct {
	Host  string   `json:"host"`
	A     []string `json:"a"`
	CNAME []string `json:"cname"`
}

type danglingCNAMEHit struct {
	Host     string `json:"host"`
	CNAME    string `json:"cname"`
	Provider string `json:"provider"`
	HasA     bool   `json:"has_a"`
}

func classifyDanglingCNAME(host string, cnames, addrs []string) *danglingCNAMEHit {
	if len(cnames) == 0 {
		return nil
	}
	for _, cn := range cnames {
		low := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(cn), "."))
		for _, suf := range takeoverCNAMESuffixes {
			if strings.HasSuffix(low, suf) || strings.Contains(low, suf) {
				if len(addrs) == 0 {
					return &danglingCNAMEHit{
						Host:     host,
						CNAME:    low,
						Provider: strings.TrimPrefix(suf, "."),
						HasA:     false,
					}
				}
			}
		}
	}
	return nil
}

func randomCanaryLabel() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return "obsidra-wc-" + hex.EncodeToString(b[:])
}

func detectWildcardDNSIPs(ctx context.Context, rootDomain string) map[string]bool {
	rootDomain = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(rootDomain), "*."))
	if rootDomain == "" {
		return nil
	}
	wc := map[string]bool{}
	res := net.DefaultResolver
	for i := 0; i < 2; i++ {
		cctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		ips, err := res.LookupHost(cctx, randomCanaryLabel()+"."+rootDomain)
		cancel()
		if err == nil {
			for _, ip := range ips {
				wc[ip] = true
			}
		}
	}
	return wc
}

func filterWildcardDNSRecords(records []dnsxRecord, wildcardIPs map[string]bool) (live []dnsxRecord, dangling []danglingCNAMEHit, wildcardDropped int) {
	seen := map[string]bool{}
	for _, r := range records {
		h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.Host), "."))
		if h == "" || seen[h] {
			continue
		}
		seen[h] = true
		if hit := classifyDanglingCNAME(h, r.CNAME, r.A); hit != nil {
			dangling = append(dangling, *hit)
		}
		if len(r.A) == 0 {
			continue
		}
		allWC := len(wildcardIPs) > 0
		for _, ip := range r.A {
			if !wildcardIPs[ip] {
				allWC = false
				break
			}
		}
		if allWC {
			wildcardDropped++
			continue
		}
		r.Host = h
		live = append(live, r)
	}
	return live, dangling, wildcardDropped
}

// --- Action 1: Pattern-Learned DNS Permutations (alterx + dnsx) -------------

func (s *Server) reconActionPermute(ctx context.Context, taskID int64, rootDomain string, seeds []string, maxCandidates int) (map[string]any, error) {
	rootDomain = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(rootDomain), "*."))
	if rootDomain == "" {
		return nil, errors.New("root_domain is required for action=permute")
	}
	if maxCandidates <= 0 || maxCandidates > 2500 {
		maxCandidates = 1200
	}
	// Pull existing known subdomains for this task so we learn the org's naming grammar
	// AND explicitly tag brand-new discoveries not already in assets.
	known := map[string]bool{}
	seedSet := map[string]bool{}
	addSeed := func(h string) {
		h = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(h), "*."))
		if h == "" || strings.ContainsAny(h, " /\\*") {
			return
		}
		if h == rootDomain || strings.HasSuffix(h, "."+rootDomain) {
			seedSet[h] = true
		}
	}
	for _, sd := range seeds {
		addSeed(sd)
	}
	if taskID > 0 && s != nil && s.m != nil && s.m.pg != nil {
		rows, err := s.m.pg.QueryContext(ctx, `
SELECT DISTINCT lower(COALESCE(NULLIF(a.domain,''), ''))
FROM task_asset_links l JOIN assets a ON a.id = l.asset_id
WHERE l.task_id = $1 AND a.type IN ('root_domain','subdomain') AND a.domain <> ''
LIMIT 400`, taskID)
		if err == nil {
			for rows.Next() {
				var d string
				if rows.Scan(&d) == nil && d != "" {
					known[d] = true
					addSeed(d)
				}
			}
			rows.Close()
		}
	}
	// Always include a minimal high-value seed grammar if the task only has the apex so far.
	if len(seedSet) < 3 {
		for _, p := range []string{"api", "app", "admin", "dev", "stg", "staging", "portal", "internal", "auth", "b2b"} {
			seedSet[p+"."+rootDomain] = true
		}
	}
	seedLines := make([]string, 0, len(seedSet))
	for h := range seedSet {
		seedLines = append(seedLines, h)
	}
	sort.Strings(seedLines)

	wildcardIPs := detectWildcardDNSIPs(ctx, rootDomain)

	// Generate permutations with alterx (fallback to deterministic high-value matrix if alterx unavailable).
	candSet := map[string]bool{}
	if alterxBin, err := exec.LookPath("alterx"); err == nil {
		actx, cancel := context.WithTimeout(ctx, 25*time.Second)
		cmd := exec.CommandContext(actx, alterxBin, "-silent", "-limit", strconv.Itoa(maxCandidates))
		cmd.Stdin = strings.NewReader(strings.Join(seedLines, "\n") + "\n")
		out, _ := cmd.Output()
		cancel()
		sc := bufio.NewScanner(bytes.NewReader(out))
		for sc.Scan() {
			h := strings.ToLower(strings.TrimSpace(sc.Text()))
			if h != "" && strings.HasSuffix(h, "."+rootDomain) && !known[h] {
				candSet[h] = true
			}
		}
	}
	// Supplement with high-value non-CT staging/dev/internal/v2/partner prefixes on the root.
	for _, p := range defaultVhostPrefixes {
		h := p + "." + rootDomain
		if !known[h] {
			candSet[h] = true
		}
	}
	candidates := make([]string, 0, len(candSet))
	for h := range candSet {
		// Enforce task scope authorization before resolving.
		if taskID > 0 && s != nil && s.m != nil && s.m.Assets() != nil {
			if ok, err := s.m.Assets().TaskAllowsHostAuthorized(taskID, h); err == nil && !ok {
				continue
			}
		}
		candidates = append(candidates, h)
		if len(candidates) >= maxCandidates {
			break
		}
	}
	sort.Strings(candidates)

	var records []dnsxRecord
	if len(candidates) > 0 {
		if dnsxBin, err := exec.LookPath("dnsx"); err == nil {
			dctx, cancel := context.WithTimeout(ctx, 60*time.Second)
			cmd := exec.CommandContext(dctx, dnsxBin, "-silent", "-a", "-cname", "-resp", "-json", "-t", "50", "-retry", "1")
			cmd.Stdin = strings.NewReader(strings.Join(candidates, "\n") + "\n")
			out, _ := cmd.Output()
			cancel()
			sc := bufio.NewScanner(bytes.NewReader(out))
			sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
			for sc.Scan() {
				var rec dnsxRecord
				if json.Unmarshal(sc.Bytes(), &rec) == nil && rec.Host != "" {
					records = append(records, rec)
				}
			}
		}
	}

	live, dangling, wcDropped := filterWildcardDNSRecords(records, wildcardIPs)
	wcList := make([]string, 0, len(wildcardIPs))
	for ip := range wildcardIPs {
		wcList = append(wcList, ip)
	}
	sort.Strings(wcList)

	return map[string]any{
		"action":                  "permute",
		"root_domain":             rootDomain,
		"seeds_used":              len(seedLines),
		"candidates_generated":    len(candidates),
		"wildcard_ips_detected":   wcList,
		"wildcard_hosts_filtered": wcDropped,
		"novel_live_hosts":        live,
		"dangling_cnames":         dangling,
	}, nil
}

// --- Action 2: Non-Standard Ports + Live TLS SAN Extraction -----------------

func extractTLSSANs(ctx context.Context, host string, port int) []string {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil
	}
	defer rawConn.Close()
	_ = rawConn.SetDeadline(time.Now().Add(6 * time.Second))
	tlsConn := tls.Client(rawConn, &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true, // passive cert inspection only
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return nil
	}
	state := tlsConn.ConnectionState()
	seen := map[string]bool{}
	var sans []string
	for _, cert := range state.PeerCertificates {
		for _, n := range cert.DNSNames {
			n = strings.ToLower(strings.TrimSpace(n))
			if n != "" && !seen[n] {
				seen[n] = true
				sans = append(sans, n)
			}
		}
		if cn := strings.ToLower(strings.TrimSpace(cert.Subject.CommonName)); cn != "" && strings.Contains(cn, ".") && !seen[cn] {
			seen[cn] = true
			sans = append(sans, cn)
		}
	}
	sort.Strings(sans)
	return sans
}

func (s *Server) reconActionPortsAndTLS(ctx context.Context, taskID int64, hosts []string, ports string) (map[string]any, error) {
	if len(hosts) == 0 {
		return nil, errors.New("hosts array is required for action=ports_and_tls")
	}
	if strings.TrimSpace(ports) == "" {
		ports = defaultNonStandardWebPorts
	}
	var allowedHosts []string
	var skipped []string
	for _, h := range hosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" {
			continue
		}
		if taskID > 0 && s != nil && s.m != nil && s.m.Assets() != nil {
			if ok, err := s.m.Assets().TaskAllowsHostAuthorized(taskID, h); err == nil && !ok {
				skipped = append(skipped, h)
				continue
			}
		}
		allowedHosts = append(allowedHosts, h)
		if len(allowedHosts) >= 25 {
			break
		}
	}
	if len(allowedHosts) == 0 {
		return nil, errors.New("no authorized hosts provided for ports_and_tls")
	}

	var openHostPorts []string
	if naabuBin, err := exec.LookPath("naabu"); err == nil {
		nctx, cancel := context.WithTimeout(ctx, 50*time.Second)
		cmd := exec.CommandContext(nctx, naabuBin, "-silent", "-p", ports, "-rate", "200", "-timeout", "3000", "-retries", "1")
		cmd.Stdin = strings.NewReader(strings.Join(allowedHosts, "\n") + "\n")
		out, _ := cmd.Output()
		cancel()
		sc := bufio.NewScanner(bytes.NewReader(out))
		for sc.Scan() {
			if line := strings.TrimSpace(sc.Text()); line != "" {
				openHostPorts = append(openHostPorts, line)
			}
		}
	}

	var liveHTTP []map[string]any
	if len(openHostPorts) > 0 {
		if httpxBin, err := exec.LookPath("httpx"); err == nil {
			hctx, cancel := context.WithTimeout(ctx, 40*time.Second)
			cmd := exec.CommandContext(hctx, httpxBin, "-silent", "-json", "-title", "-status-code", "-tech-detect", "-follow-redirects=false", "-timeout", "6")
			cmd.Stdin = strings.NewReader(strings.Join(openHostPorts, "\n") + "\n")
			out, _ := cmd.Output()
			cancel()
			sc := bufio.NewScanner(bytes.NewReader(out))
			for sc.Scan() {
				var row map[string]any
				if json.Unmarshal(sc.Bytes(), &row) == nil {
					liveHTTP = append(liveHTTP, map[string]any{
						"url":         row["url"],
						"status_code": row["status_code"],
						"title":       row["title"],
						"tech":        row["tech"],
						"webserver":   row["webserver"],
					})
				}
			}
		}
	}

	// Extract TLS SANs on port 443 across up to 12 authorized hosts.
	tlsSANs := map[string][]string{}
	for i, h := range allowedHosts {
		if i >= 12 || ctx.Err() != nil {
			break
		}
		if sans := extractTLSSANs(ctx, h, 443); len(sans) > 0 {
			tlsSANs[h] = sans
		}
	}

	return map[string]any{
		"action":             "ports_and_tls",
		"hosts_probed":       len(allowedHosts),
		"skipped_out_scope":  skipped,
		"ports_scanned":      ports,
		"open_host_ports":    openHostPorts,
		"live_http_services": liveHTTP,
		"tls_sans":           tlsSANs,
	}, nil
}

// --- Action 3: MMH3 Favicon + 7-Provider Intel + Postman Public Network -----

func queryPostmanPublicNetwork(ctx context.Context, client *http.Client, query string) []map[string]any {
	query = strings.TrimSpace(query)
	if query == "" {
		return nil
	}
	payload := map[string]any{
		"service": "search",
		"method":  "POST",
		"path":    "/search-all",
		"body": map[string]any{
			"queryIndices": []string{"runtime.request", "runtime.collection", "collaboration.workspace"},
			"queryText":    query,
			"size":         12,
			"from":         0,
			"domain":       "public",
		},
	}
	bodyBytes, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://www.postman.com/_api/ws/proxy", bytes.NewReader(bodyBytes))
	if err != nil {
		return nil
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/134.0.0.0 Safari/537.36")
	cctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	resp, err := client.Do(req.WithContext(cctx))
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512<<10))
	var parsed struct {
		Data []struct {
			Document struct {
				Name          string `json:"name"`
				ID            string `json:"id"`
				URL           string `json:"url"`
				PublisherName string `json:"publisherName"`
				EntityType    string `json:"entityType"`
			} `json:"document"`
		} `json:"data"`
	}
	if json.Unmarshal(raw, &parsed) != nil {
		return nil
	}
	out := make([]map[string]any, 0, len(parsed.Data))
	for _, item := range parsed.Data {
		d := item.Document
		if d.Name == "" && d.URL == "" {
			continue
		}
		out = append(out, map[string]any{
			"type":      d.EntityType,
			"name":      d.Name,
			"publisher": d.PublisherName,
			"url":       d.URL,
		})
	}
	return out
}

func (s *Server) reconActionIntelPivot(ctx context.Context, taskID int64, domain, targetURL, orgQuery string) (map[string]any, error) {
	domain = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(domain), "*."))
	if domain == "" && strings.TrimSpace(targetURL) == "" && strings.TrimSpace(orgQuery) == "" {
		return nil, errors.New("provide at least one of domain, target_url, or org_query for action=intel_pivot")
	}
	client := s.buildWorkbenchHTTPClient(taskID, nil, true, 12*time.Second)

	// 1. Compute Shodan/FOFA exact MMH3 favicon hash when target_url or domain is given.
	var faviconHash *int32
	faviconURL := ""
	if strings.TrimSpace(targetURL) != "" {
		if u, err := url.Parse(strings.TrimSpace(targetURL)); err == nil && u.Host != "" {
			faviconURL = u.Scheme + "://" + u.Host + "/favicon.ico"
		}
	} else if domain != "" {
		faviconURL = "https://" + domain + "/favicon.ico"
	}
	if faviconURL != "" && netguard.Policy(faviconURL) == nil {
		if req, err := http.NewRequestWithContext(ctx, http.MethodGet, faviconURL, nil); err == nil {
			if resp, rerr := client.Do(req); rerr == nil {
				rawIcon, _ := io.ReadAll(io.LimitReader(resp.Body, 512<<10))
				_ = resp.Body.Close()
				if resp.StatusCode == 200 && len(rawIcon) > 0 {
					h := shodanFaviconMMH3(rawIcon)
					faviconHash = &h
				}
			}
		}
	}

	// 2. Passive multi-provider pivots using Obsidra's already-configured 7 recon API keys!
	providerHits := map[string]any{}
	providerNotes := map[string]string{}
	runProvider := func(name, query string) {
		if strings.TrimSpace(query) == "" || s == nil || s.m == nil || s.m.pg == nil {
			return
		}
		out, err := s.serviceIntelQuery(ctx, name, query, 25)
		if err != nil {
			providerNotes[name] = err.Error()
			return
		}
		providerHits[name] = out.Sample
	}

	if faviconHash != nil {
		runProvider("shodan", fmt.Sprintf("http.favicon.hash:%d", *faviconHash))
		runProvider("fofa", fmt.Sprintf(`icon_hash="%d"`, *faviconHash))
	} else if domain != "" {
		runProvider("shodan", fmt.Sprintf(`ssl.cert.subject.cn:"%s"`, domain))
		runProvider("fofa", fmt.Sprintf(`cert="%s"`, domain))
	}
	if domain != "" {
		runProvider("securitytrails", domain)
		runProvider("urlscan", "domain:"+domain)
		runProvider("netlas", "domain:"+domain)
		runProvider("leakix", domain)
		runProvider("virustotal", domain)
	}

	// 3. Postman Public Network search for leaked org/domain collections & staging APIs.
	pmQuery := strings.TrimSpace(orgQuery)
	if pmQuery == "" {
		pmQuery = domain
	}
	postmanHits := queryPostmanPublicNetwork(ctx, &http.Client{Timeout: 12 * time.Second}, pmQuery)

	res := map[string]any{
		"action":           "intel_pivot",
		"domain":           domain,
		"provider_hits":    providerHits,
		"provider_notes":   providerNotes,
		"postman_public":   postmanHits,
		"scope_compliance": "Passive intelligence only: verify every discovered host/IP against task scope before active probing.",
	}
	if faviconHash != nil {
		res["favicon_url"] = faviconURL
		res["favicon_mmh3"] = *faviconHash
	}
	return res, nil
}

// --- Action 4: Baseline-Calibrated Virtual-Host Discovery + CNAME Check -----

type vhostProbeFingerprint struct {
	Status int
	Length int
	SHA256 string
}

func probeVhostOne(ctx context.Context, client *http.Client, targetURL, hostHeader string) (vhostProbeFingerprint, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return vhostProbeFingerprint{}, "", err
	}
	req.Host = hostHeader
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/134.0.0.0 Safari/537.36")
	resp, err := client.Do(req)
	if err != nil {
		return vhostProbeFingerprint{}, "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 32<<10))
	sum := sha256.Sum256(body)
	loc := resp.Header.Get("Location")
	return vhostProbeFingerprint{
		Status: resp.StatusCode,
		Length: len(body),
		SHA256: hex.EncodeToString(sum[:8]),
	}, loc, nil
}

func vhostDiffersFromBaseline(fp vhostProbeFingerprint, baselines []vhostProbeFingerprint) bool {
	if len(baselines) == 0 {
		return true
	}
	for _, b := range baselines {
		if fp.SHA256 == b.SHA256 && fp.Status == b.Status {
			return false
		}
		// Treat near-identical body length (±48 bytes for dynamic nonces/timestamps) + same status as baseline.
		diff := fp.Length - b.Length
		if diff < 0 {
			diff = -diff
		}
		if fp.Status == b.Status && diff <= 48 {
			return false
		}
	}
	return true
}

func (s *Server) reconActionVhostAndCNAME(ctx context.Context, taskID int64, targetURL, rootDomain string, prefixes []string) (map[string]any, error) {
	targetURL = strings.TrimSpace(targetURL)
	rootDomain = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(rootDomain), "*."))
	if targetURL == "" || rootDomain == "" {
		return nil, errors.New("target_url and root_domain are required for action=vhost_and_cname")
	}
	if err := netguard.Policy(targetURL); err != nil {
		return nil, fmt.Errorf("blocked by SSRF/network guard: %w", err)
	}
	if len(prefixes) == 0 {
		prefixes = defaultVhostPrefixes
	}
	client := s.buildWorkbenchHTTPClient(taskID, nil, false, 10*time.Second)

	// Calibrate default vhost baseline using 2 random nonexistent Host headers.
	var baselines []vhostProbeFingerprint
	for i := 0; i < 2; i++ {
		if fp, _, err := probeVhostOne(ctx, client, targetURL, randomCanaryLabel()+"."+rootDomain); err == nil {
			baselines = append(baselines, fp)
		}
	}

	var discovered []map[string]any
	for _, pref := range prefixes {
		if ctx.Err() != nil {
			break
		}
		pref = strings.ToLower(strings.TrimSpace(pref))
		if pref == "" {
			continue
		}
		candHost := pref + "." + rootDomain
		if taskID > 0 && s != nil && s.m != nil && s.m.Assets() != nil {
			if ok, err := s.m.Assets().TaskAllowsHostAuthorized(taskID, candHost); err == nil && !ok {
				continue
			}
		}
		fp, loc, err := probeVhostOne(ctx, client, targetURL, candHost)
		if err != nil {
			continue
		}
		if vhostDiffersFromBaseline(fp, baselines) {
			discovered = append(discovered, map[string]any{
				"host":     candHost,
				"status":   fp.Status,
				"bytes":    fp.Length,
				"sha256":   fp.SHA256,
				"location": loc,
			})
		}
	}
	return map[string]any{
		"action":           "vhost_and_cname",
		"target_url":       targetURL,
		"root_domain":      rootDomain,
		"baselines":        baselines,
		"prefixes_tested":  len(prefixes),
		"discovered_vhost": discovered,
	}, nil
}

// --- Action 5: Soft-404-Calibrated API Spec / Debug / Metadata Prober -------

func (s *Server) reconActionSpecsAndHistory(ctx context.Context, taskID int64, baseURL string) (map[string]any, error) {
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	u, err := url.Parse(baseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return nil, errors.New("valid http(s) base_url is required for action=specs_and_history")
	}
	if err := netguard.Policy(baseURL); err != nil {
		return nil, fmt.Errorf("blocked by SSRF/network guard: %w", err)
	}
	if taskID > 0 && s != nil && s.m != nil && s.m.Assets() != nil {
		if ok, aerr := s.m.Assets().TaskAllowsHostAuthorized(taskID, u.Hostname()); aerr == nil && !ok {
			return nil, fmt.Errorf("host %q is outside authorized task scope", u.Hostname())
		}
	}
	client := s.buildWorkbenchHTTPClient(taskID, nil, false, 10*time.Second)

	// Calibrate soft-404 baseline on a random nonexistent path.
	var soft404 []vhostProbeFingerprint
	if fp, _, berr := probeVhostOne(ctx, client, baseURL+"/"+randomCanaryLabel(), u.Host); berr == nil {
		soft404 = append(soft404, fp)
	}

	var hits []map[string]any
	for _, p := range defaultSpecPaths {
		if ctx.Err() != nil {
			break
		}
		full := baseURL + p
		req, rerr := http.NewRequestWithContext(ctx, http.MethodGet, full, nil)
		if rerr != nil {
			continue
		}
		resp, derr := client.Do(req)
		if derr != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<10))
		_ = resp.Body.Close()
		if resp.StatusCode == 404 || resp.StatusCode == 410 || resp.StatusCode == 429 || resp.StatusCode >= 500 {
			continue
		}
		sum := sha256.Sum256(body)
		fp := vhostProbeFingerprint{Status: resp.StatusCode, Length: len(body), SHA256: hex.EncodeToString(sum[:8])}
		if !vhostDiffersFromBaseline(fp, soft404) {
			continue
		}
		snippet := string(body)
		if len(snippet) > 400 {
			snippet = snippet[:400]
		}
		hits = append(hits, map[string]any{
			"url":          full,
			"status":       resp.StatusCode,
			"content_type": resp.Header.Get("Content-Type"),
			"bytes":        len(body),
			"preview":      agent.WrapUntrustedTargetData("hidden_gem_recon:"+full, snippet),
		})
	}
	return map[string]any{
		"action":        "specs_and_history",
		"base_url":      baseURL,
		"paths_checked": len(defaultSpecPaths),
		"hits":          hits,
	}, nil
}

// --- CoreTool Registration --------------------------------------------------

func (s *Server) toolHiddenGemRecon() actool.CoreTool {
	return wrTool(hiddenGemReconToolName,
		"Deterministic hidden-gem recon engine for wide-scope/wildcard programs (goes beyond crt.sh/subfinder). Actions:\n"+
			"- permute: pattern-learned alterx + wildcard-filtered dnsx resolution + dangling CNAME takeover detection (finds non-CT staging/dev/internal/v2 hosts)\n"+
			"- ports_and_tls: naabu non-standard web/API ports (8080,8443,9443,3000,9090,...) + httpx + live TLS SAN extraction\n"+
			"- intel_pivot: Shodan/FOFA exact MMH3 favicon hash + 7-provider service_intel pivot (Shodan, FOFA, URLScan, SecurityTrails, VirusTotal, LeakIX, Netlas) + Postman Public Network search\n"+
			"- vhost_and_cname: baseline-calibrated Host: virtual-host discovery on shared ALB/Nginx IPs\n"+
			"- specs_and_history: soft-404-calibrated probe for OpenAPI/Swagger, GraphQL, Actuator, OIDC discovery, metrics, robots/sitemap",
		objSchema(map[string]any{
			"action":         map[string]any{"type": "string", "enum": []string{"permute", "ports_and_tls", "intel_pivot", "vhost_and_cname", "specs_and_history"}},
			"root_domain":    strParam("Target root domain (for permute, intel_pivot, vhost_and_cname)"),
			"seeds":          map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional known subdomains to learn naming grammar from (for permute)"},
			"hosts":          map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Authorized hosts/IPs to scan non-standard ports and TLS SANs (for ports_and_tls)"},
			"ports":          strParam("Optional comma-separated ports for ports_and_tls (default: 8080,8443,8000,8008,8888,9000,9090,9443,3000,4000,5000,7001,7443,10443)"),
			"target_url":     strParam("Full http(s) URL (for intel_pivot favicon fetch, vhost_and_cname IP/ALB endpoint, or specs_and_history base_url)"),
			"org_query":      strParam("Optional organization/brand search term for Postman Public Network (for intel_pivot)"),
			"prefixes":       map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional custom vhost prefixes for vhost_and_cname"},
			"max_candidates": map[string]any{"type": "integer", "description": "Max permutation candidates for permute (default 1200, max 2500)"},
		}, "action"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Action        string   `json:"action"`
				RootDomain    string   `json:"root_domain"`
				Seeds         []string `json:"seeds"`
				Hosts         []string `json:"hosts"`
				Ports         string   `json:"ports"`
				TargetURL     string   `json:"target_url"`
				OrgQuery      string   `json:"org_query"`
				Prefixes      []string `json:"prefixes"`
				MaxCandidates int      `json:"max_candidates"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(fmt.Sprintf("invalid input: %v", err)), nil
			}
			taskID := runctx.From(ctx).TaskID
			var (
				res map[string]any
				err error
			)
			switch strings.ToLower(strings.TrimSpace(a.Action)) {
			case "permute":
				res, err = s.reconActionPermute(ctx, taskID, a.RootDomain, a.Seeds, a.MaxCandidates)
			case "ports_and_tls":
				res, err = s.reconActionPortsAndTLS(ctx, taskID, a.Hosts, a.Ports)
			case "intel_pivot":
				res, err = s.reconActionIntelPivot(ctx, taskID, a.RootDomain, a.TargetURL, a.OrgQuery)
			case "vhost_and_cname":
				res, err = s.reconActionVhostAndCNAME(ctx, taskID, a.TargetURL, a.RootDomain, a.Prefixes)
			case "specs_and_history":
				res, err = s.reconActionSpecsAndHistory(ctx, taskID, a.TargetURL)
			default:
				return actool.Errorf("action must be one of permute, ports_and_tls, intel_pivot, vhost_and_cname, specs_and_history"), nil
			}
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			b, _ := json.Marshal(res)
			return actool.Text(string(b)), nil
		})
}
