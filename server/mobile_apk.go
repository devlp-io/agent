package server

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"html"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/Autumn-27/artex/db"
)

type apkManifestMeta struct {
	PackageName           string              `json:"package_name"`
	VersionName           string              `json:"version_name"`
	VersionCode           string              `json:"version_code"`
	AppLabel              string              `json:"app_label"`
	MinSDK                int                 `json:"min_sdk"`
	TargetSDK             int                 `json:"target_sdk"`
	Debuggable            bool                `json:"debuggable"`
	AllowBackup           bool                `json:"allow_backup"`
	AllowBackupExplicit   bool                `json:"allow_backup_explicit"`
	UsesCleartextTraffic  bool                `json:"uses_cleartext_traffic"`
	NetworkSecurityConfig string              `json:"network_security_config,omitempty"`
	Permissions           []string            `json:"permissions"`
	CustomPermissions     []string            `json:"custom_permissions"`
	DecodedXML            string              `json:"decoded_xml,omitempty"`
	DeepLinks             []apkDeepLink       `json:"deep_links"`
	Activities            []apkComponent      `json:"activities"`
	Services              []apkComponent      `json:"services"`
	Receivers             []apkComponent      `json:"receivers"`
	Providers             []apkComponent      `json:"providers"`
	NativeLibs            []string            `json:"native_libs"`
	ABIs                  []string            `json:"abis"`
	DEXCount              int                 `json:"dex_count"`
	ResourceCount         int                 `json:"resource_count"`
	AssetCount            int                 `json:"asset_count"`
	FileHashes            map[string]string   `json:"file_hashes,omitempty"`
	Secrets               []apkSecretFinding  `json:"secrets,omitempty"`
	Endpoints             []db.MobileEndpoint `json:"endpoints,omitempty"`
	Signing               apkSigningMeta      `json:"signing"`
	MASVSChecks           []apkStaticIssue    `json:"masvs_checks"`
}

type apkComponent struct {
	Type         string   `json:"type"`
	Name         string   `json:"name"`
	Exported     *bool    `json:"exported,omitempty"`
	Permission   string   `json:"permission,omitempty"`
	HasFilter    bool     `json:"has_filter,omitempty"`
	Actions      []string `json:"actions,omitempty"`
	Schemes      []string `json:"schemes,omitempty"`
	ImplicitRisk bool     `json:"implicit_risk,omitempty"`
}

type apkDeepLink struct {
	Component string `json:"component"`
	Scheme    string `json:"scheme"`
	Host      string `json:"host,omitempty"`
	Path      string `json:"path,omitempty"`
}

type apkSecretFinding struct {
	Kind       string `json:"kind"`
	File       string `json:"file"`
	Match      string `json:"match"`
	Severity   string `json:"severity"`
	Confidence string `json:"confidence"`
}

type apkSigningMeta struct {
	V1Present    bool     `json:"v1_present"`
	V2Present    bool     `json:"v2_present"`
	CertFiles    []string `json:"cert_files,omitempty"`
	CertDetails  string   `json:"cert_details,omitempty"`
	IsDebugCert  bool     `json:"is_debug_cert"`
	SHA256Digest string   `json:"sha256_digest,omitempty"`
}

type apkStaticIssue struct {
	MASVSID     string `json:"masvs_id"`
	CWE         string `json:"cwe"`
	Title       string `json:"title"`
	Severity    string `json:"severity"`
	Component   string `json:"component,omitempty"`
	Endpoint    string `json:"endpoint,omitempty"`
	Summary     string `json:"summary"`
	Evidence    string `json:"evidence"`
	Remediation string `json:"remediation"`
}

var (
	apkURLRe      = regexp.MustCompile(`https?://[a-zA-Z0-9._-]+(?::\d+)?(?:/[a-zA-Z0-9._~:/?#\[\]@!$&'()*+,;=%-]*)?|wss?://[a-zA-Z0-9._-]+(?::\d+)?(?:/[a-zA-Z0-9._~:/?#\[\]@!$&'()*+,;=%-]*)?`)
	apkGoogleKey  = regexp.MustCompile(`AIza[0-9A-Za-z\-_]{35}`)
	apkAWSKey     = regexp.MustCompile(`AKIA[0-9A-Z]{16}`)
	apkPrivateKey = regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----`)
	apkFirebaseRe = regexp.MustCompile(`https://[a-zA-Z0-9-]+\.firebaseio\.com|https://[a-zA-Z0-9-]+\.cloudfunctions\.net|https://firestore\.googleapis\.com[^\s"'<>]*`)
)

// analyzeAndUnpackAPK inspects an APK ZIP archive using pure Go (and optionally apksigner/keytool)
// without executing untrusted code, writes readable unpacked artifacts to unpackDir, and returns full metadata.
func analyzeAndUnpackAPK(apkPath, unpackDir string) (*apkManifestMeta, string, error) {
	rawAPK, err := os.ReadFile(apkPath)
	if err != nil {
		return nil, "", fmt.Errorf("read apk: %w", err)
	}
	h := sha256.Sum256(rawAPK)
	apkSHA := hex.EncodeToString(h[:])

	zr, err := zip.NewReader(bytes.NewReader(rawAPK), int64(len(rawAPK)))
	if err != nil {
		return nil, apkSHA, fmt.Errorf("invalid apk zip: %w", err)
	}

	meta := &apkManifestMeta{
		FileHashes: map[string]string{},
		AllowBackup: true, // Android default prior to SDK 31 unless explicit allowBackup="false"
	}
	abiSet := map[string]bool{}
	seenURLs := map[string]bool{}
	seenSecrets := map[string]bool{}

	if unpackDir != "" {
		_ = os.MkdirAll(unpackDir, 0o755)
	}

	for _, f := range zr.File {
		name := filepath.ToSlash(f.Name)
		lower := strings.ToLower(name)
		// Guard zip slip & absurdly large single entry extraction
		cleanRel := filepath.Clean(name)
		if strings.HasPrefix(cleanRel, "..") || filepath.IsAbs(cleanRel) {
			continue
		}

		if strings.HasPrefix(name, "lib/") && strings.HasSuffix(lower, ".so") {
			meta.NativeLibs = append(meta.NativeLibs, name)
			parts := strings.Split(name, "/")
			if len(parts) >= 2 {
				abiSet[parts[1]] = true
			}
		} else if strings.HasSuffix(lower, ".dex") {
			meta.DEXCount++
		} else if strings.HasPrefix(name, "res/") {
			meta.ResourceCount++
		} else if strings.HasPrefix(name, "assets/") {
			meta.AssetCount++
		} else if strings.HasPrefix(name, "META-INF/") && (strings.HasSuffix(lower, ".rsa") || strings.HasSuffix(lower, ".dsa") || strings.HasSuffix(lower, ".ec") || strings.HasSuffix(lower, ".sf")) {
			meta.Signing.V1Present = true
			meta.Signing.CertFiles = append(meta.Signing.CertFiles, name)
		}

		if f.FileInfo().IsDir() || f.UncompressedSize64 > 32*1024*1024 {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			continue
		}
		content, _ := io.ReadAll(io.LimitReader(rc, 32*1024*1024))
		_ = rc.Close()

		eh := sha256.Sum256(content)
		if len(meta.FileHashes) < 800 {
			meta.FileHashes[name] = hex.EncodeToString(eh[:8])
		}

		if unpackDir != "" && (strings.HasSuffix(lower, ".xml") || strings.HasSuffix(lower, ".json") ||
			strings.HasSuffix(lower, ".properties") || strings.HasPrefix(name, "assets/") ||
			name == "AndroidManifest.xml" || strings.HasPrefix(name, "META-INF/")) {
			dst := filepath.Join(unpackDir, filepath.FromSlash(cleanRel))
			_ = os.MkdirAll(filepath.Dir(dst), 0o755)
			_ = os.WriteFile(dst, content, 0o644)
		}

		if name == "AndroidManifest.xml" {
			parseAXMLManifest(content, meta)
			if unpackDir != "" && meta.DecodedXML != "" {
				_ = os.WriteFile(filepath.Join(unpackDir, "AndroidManifest.decoded.xml"), []byte(meta.DecodedXML), 0o644)
			}
			continue
		}

		// Scan DEX, XML resources, JSON configs, JS bundles, and native libs for endpoints & secrets
		if strings.HasSuffix(lower, ".dex") || strings.HasSuffix(lower, ".xml") ||
			strings.HasSuffix(lower, ".json") || strings.HasSuffix(lower, ".js") ||
			strings.HasSuffix(lower, ".properties") || strings.HasSuffix(lower, ".so") {
			sourceType := "resource"
			switch {
			case strings.HasSuffix(lower, ".dex"):
				sourceType = "dex"
			case strings.HasSuffix(lower, ".so"):
				sourceType = "native"
			case strings.HasPrefix(name, "assets/"):
				sourceType = "asset"
			}
			text := extractPrintableStrings(content, strings.HasSuffix(lower, ".dex") || strings.HasSuffix(lower, ".so") || strings.HasSuffix(lower, ".xml"))
			scanAPKContentForIntel(text, name, sourceType, meta, seenURLs, seenSecrets)
		}
	}

	// Check APK Signature Scheme v2/v3 magic header in archive ("APK Sig Block 42")
	if bytes.Contains(rawAPK, []byte("APK Sig Block 42")) {
		meta.Signing.V2Present = true
	}
	meta.Signing.SHA256Digest = apkSHA

	for abi := range abiSet {
		meta.ABIs = append(meta.ABIs, abi)
	}
	sort.Strings(meta.ABIs)
	sort.Strings(meta.NativeLibs)
	sort.Strings(meta.Permissions)

	// Extract endpoints from manifest deep links too
	for _, dl := range meta.DeepLinks {
		if dl.Host != "" && (dl.Scheme == "http" || dl.Scheme == "https") {
			u := fmt.Sprintf("%s://%s%s", dl.Scheme, dl.Host, dl.Path)
			addExtractedEndpoint(u, "AndroidManifest.xml ("+dl.Component+")", "manifest", meta, seenURLs)
		}
	}

	// Populate deterministic OWASP MASVS static findings
	evaluateStaticMASVSChecks(meta)

	return meta, apkSHA, nil
}

func extractPrintableStrings(data []byte, binaryStream bool) string {
	if !binaryStream {
		return string(data)
	}
	var b strings.Builder
	cur := make([]byte, 0, 128)
	flush := func() {
		if len(cur) >= 6 {
			b.Write(cur)
			b.WriteByte('\n')
		}
		cur = cur[:0]
	}
	for _, c := range data {
		if c >= 0x20 && c <= 0x7e {
			cur = append(cur, c)
		} else {
			flush()
		}
	}
	flush()
	return b.String()
}

func scanAPKContentForIntel(text, file, sourceType string, meta *apkManifestMeta, seenURLs, seenSecrets map[string]bool) {
	if len(meta.Endpoints) < 500 {
		for _, raw := range apkURLRe.FindAllString(text, 200) {
			u := strings.TrimRight(raw, `.,;:'")]}\`)
			if isNoiseURL(u) {
				continue
			}
			addExtractedEndpoint(u, file, sourceType, meta, seenURLs)
			if len(meta.Endpoints) >= 500 {
				break
			}
		}
		for _, fb := range apkFirebaseRe.FindAllString(text, 40) {
			u := strings.TrimRight(fb, `.,;:'")]}\`)
			addExtractedEndpoint(u, file, sourceType, meta, seenURLs)
		}
	}

	checkSecret := func(kind, sev, conf string, re *regexp.Regexp) {
		for _, m := range re.FindAllString(text, 10) {
			k := kind + ":" + m
			if seenSecrets[k] {
				continue
			}
			seenSecrets[k] = true
			masked := m
			if len(masked) > 16 {
				masked = masked[:6] + "..." + masked[len(masked)-4:]
			}
			meta.Secrets = append(meta.Secrets, apkSecretFinding{
				Kind: kind, File: file, Match: masked, Severity: sev, Confidence: conf,
			})
		}
	}
	checkSecret("Google / Firebase API Key", "info", "high", apkGoogleKey)
	checkSecret("AWS Access Key ID", "high", "high", apkAWSKey)
	checkSecret("Embedded Private Key", "critical", "high", apkPrivateKey)
}

func isNoiseURL(u string) bool {
	lu := strings.ToLower(u)
	noiseHosts := []string{
		"schemas.android.com",
		"www.w3.org",
		"xmlpull.org",
		"ns.adobe.com",
		"purl.org",
		"apache.org/licenses",
		"opensource.org",
		"example.com",
		"localhost",
	}
	for _, nh := range noiseHosts {
		if strings.Contains(lu, nh) {
			return true
		}
	}
	return len(u) < 10 || len(u) > 512
}

func addExtractedEndpoint(rawURL, file, sourceType string, meta *apkManifestMeta, seen map[string]bool) {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Host == "" {
		return
	}
	norm := strings.TrimSpace(rawURL)
	if seen[norm] {
		return
	}
	seen[norm] = true
	meta.Endpoints = append(meta.Endpoints, db.MobileEndpoint{
		URL:            norm,
		Scheme:         strings.ToLower(parsed.Scheme),
		Host:           strings.ToLower(parsed.Host),
		Path:           parsed.Path,
		SourceFile:     file,
		SourceType:     sourceType,
		Classification: classifyMobileEndpoint(norm, parsed.Host, parsed.Path),
		Confidence:     "high",
	})
}

func classifyMobileEndpoint(rawURL, host, path string) string {
	l := strings.ToLower(rawURL)
	lh := strings.ToLower(host)
	lp := strings.ToLower(path)
	switch {
	case strings.Contains(lh, "firebase") || strings.Contains(lh, "cloudfunctions.net") || strings.Contains(lh, "appspot.com"):
		return "firebase"
	case strings.Contains(l, "staging") || strings.Contains(l, "uat.") || strings.Contains(l, "sandbox"):
		return "staging_api"
	case strings.Contains(lh, "dev.") || strings.Contains(lh, "-dev.") || strings.Contains(l, "local"):
		return "dev_api"
	case strings.Contains(lp, "/auth") || strings.Contains(lp, "/login") || strings.Contains(lp, "/oauth") || strings.Contains(lp, "/token"):
		return "authentication"
	case strings.Contains(lp, "/pay") || strings.Contains(lp, "/checkout") || strings.Contains(lp, "/wallet") || strings.Contains(lp, "/billing"):
		return "payment"
	case strings.Contains(lp, "/admin") || strings.Contains(lh, "admin."):
		return "administration"
	case strings.Contains(lh, "s3.") || strings.Contains(lh, "storage.googleapis.com") || strings.Contains(lh, "blob.core"):
		return "storage"
	case strings.Contains(lh, "analytics") || strings.Contains(lh, "crashlytics") || strings.Contains(lh, "sentry") || strings.Contains(lh, "mixpanel"):
		return "analytics"
	case strings.Contains(lh, "cdn.") || strings.Contains(lh, "cloudflare") || strings.Contains(lh, "cloudfront"):
		return "cdn"
	case strings.Contains(lh, "api.") || strings.Contains(lp, "/api") || strings.Contains(lp, "/v1") || strings.Contains(lp, "/v2") || strings.Contains(lp, "/graphql"):
		return "production_api"
	default:
		return "third_party"
	}
}

func evaluateStaticMASVSChecks(meta *apkManifestMeta) {
	if meta.Debuggable {
		meta.MASVSChecks = append(meta.MASVSChecks, apkStaticIssue{
			MASVSID:     "MASVS-RESILIENCE-2",
			CWE:         "CWE-489",
			Title:       "Application Is Debuggable (android:debuggable=\"true\")",
			Severity:    "high",
			Component:   "AndroidManifest.xml",
			Summary:     "android:debuggable is explicitly set to true, allowing arbitrary runtime attachment via JDWP/ADB and memory/heap extraction.",
			Evidence:    `<application android:debuggable="true">`,
			Remediation: `Set android:debuggable="false" (or omit it in release builds).`,
		})
	}
	if meta.AllowBackup {
		sev := "medium"
		note := "android:allowBackup defaults to true when omitted (SDK < 31) or is explicitly enabled, exposing app Private Data via adb backup."
		if meta.AllowBackupExplicit {
			note = `android:allowBackup="true" is explicitly enabled in AndroidManifest.xml.`
		}
		meta.MASVSChecks = append(meta.MASVSChecks, apkStaticIssue{
			MASVSID:     "MASVS-STORAGE-2",
			CWE:         "CWE-921",
			Title:       "Application Backup Enabled (android:allowBackup)",
			Severity:    sev,
			Component:   "AndroidManifest.xml",
			Summary:     note,
			Evidence:    fmt.Sprintf("allowBackup=%v targetSdk=%d", meta.AllowBackup, meta.TargetSDK),
			Remediation: `Set android:allowBackup="false" and configure android:dataExtractionRules for Android 12+.`,
		})
	}
	if meta.UsesCleartextTraffic {
		meta.MASVSChecks = append(meta.MASVSChecks, apkStaticIssue{
			MASVSID:     "MASVS-NETWORK-1",
			CWE:         "CWE-319",
			Title:       "Cleartext HTTP Traffic Allowed (usesCleartextTraffic=\"true\")",
			Severity:    "medium",
			Component:   "AndroidManifest.xml",
			Summary:     "The application explicitly permits plaintext HTTP connections, exposing credentials and tokens to on-path interception.",
			Evidence:    `<application android:usesCleartextTraffic="true">`,
			Remediation: `Set android:usesCleartextTraffic="false" and enforce HTTPS via networkSecurityConfig.`,
		})
	}
	checkExported := func(comps []apkComponent) {
		for _, c := range comps {
			exp := false
			if c.Exported != nil {
				exp = *c.Exported
			} else if c.HasFilter {
				exp = true
			}
			if exp && c.Permission == "" && (c.Type != "activity" || !hasLauncherAction(c.Actions)) {
				sev := "low"
				if c.Type == "provider" || c.Type == "service" || c.Type == "receiver" {
					sev = "medium"
				}
				meta.MASVSChecks = append(meta.MASVSChecks, apkStaticIssue{
					MASVSID:     "MASVS-PLATFORM-1",
					CWE:         "CWE-926",
					Title:       fmt.Sprintf("Exported %s Without Permission Protection (%s)", strings.Title(c.Type), c.Name),
					Severity:    sev,
					Component:   c.Name,
					Summary:     fmt.Sprintf("Exported Android %s %q can be invoked by external apps on the device without requiring a custom signature/normal permission.", c.Type, c.Name),
					Evidence:    fmt.Sprintf("type=%s name=%s exported=%v permission=%q actions=%v", c.Type, c.Name, exp, c.Permission, c.Actions),
					Remediation: `Set android:exported="false" if internal-only, or enforce a signature-level android:permission.`,
				})
			}
		}
	}
	checkExported(meta.Activities)
	checkExported(meta.Services)
	checkExported(meta.Receivers)
	checkExported(meta.Providers)

	for _, sec := range meta.Secrets {
		if sec.Severity == "info" {
			continue
		}
		meta.MASVSChecks = append(meta.MASVSChecks, apkStaticIssue{
			MASVSID:     "MASVS-STORAGE-1",
			CWE:         "CWE-798",
			Title:       fmt.Sprintf("Hardcoded Credential Detected: %s", sec.Kind),
			Severity:    sec.Severity,
			Component:   sec.File,
			Summary:     fmt.Sprintf("Static scan detected a %s pattern (%s) embedded inside %s.", sec.Kind, sec.Match, sec.File),
			Evidence:    fmt.Sprintf("file=%s match=%s", sec.File, sec.Match),
			Remediation: "Remove embedded private keys/credentials from the client APK and issue scoped short-lived tokens server-side.",
		})
	}
}

func hasLauncherAction(actions []string) bool {
	for _, a := range actions {
		if strings.HasSuffix(a, ".MAIN") {
			return true
		}
	}
	return false
}

// =====================================================================
// Pure-Go Android Binary XML (AXML) Decoder
// =====================================================================

const (
	resStringPoolType  = 0x0001
	resXMLType         = 0x0003
	resXMLResourceMap  = 0x0180
	resXMLStartNS      = 0x0100
	resXMLEndNS        = 0x0101
	resXMLStartElement = 0x0102
	resXMLEndElement   = 0x0103
)

func parseAXMLManifest(data []byte, meta *apkManifestMeta) {
	if len(data) < 8 {
		return
	}
	// Already plain-text XML (rare/uncompiled)?
	if bytes.HasPrefix(bytes.TrimSpace(data), []byte("<")) {
		meta.DecodedXML = string(data)
		return
	}
	if binary.LittleEndian.Uint16(data[0:2]) != resXMLType {
		return
	}
	totalSize := int(binary.LittleEndian.Uint32(data[4:8]))
	if totalSize > len(data) {
		totalSize = len(data)
	}
	off := int(binary.LittleEndian.Uint16(data[2:4]))
	var pool []string

	var xmlBuf strings.Builder
	xmlBuf.WriteString("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n")
	indent := 0
	var currentComp *apkComponent

	for off+8 <= totalSize {
		cType := binary.LittleEndian.Uint16(data[off : off+2])
		hSize := int(binary.LittleEndian.Uint16(data[off+2 : off+4]))
		cSize := int(binary.LittleEndian.Uint32(data[off+4 : off+8]))
		if cSize < 8 || off+cSize > totalSize {
			break
		}
		chunk := data[off : off+cSize]
		switch cType {
		case resStringPoolType:
			pool = parseAXMLStringPool(chunk)
		case resXMLStartElement:
			if len(chunk) >= 36 {
				nameIdx := int32(binary.LittleEndian.Uint32(chunk[20:24]))
				attrCount := int(binary.LittleEndian.Uint16(chunk[28:30]))
				tagName := poolStr(pool, nameIdx)
				attrs := parseAXMLAttrs(chunk[36:], attrCount, pool)

				xmlBuf.WriteString(strings.Repeat("  ", indent))
				xmlBuf.WriteByte('<')
				xmlBuf.WriteString(tagName)
				for _, a := range attrs {
					xmlBuf.WriteString(fmt.Sprintf(` %s="%s"`, a.qname, html.EscapeString(a.val)))
				}
				xmlBuf.WriteString(">\n")
				indent++

				attrVal := func(name string) (string, bool) {
					for _, a := range attrs {
						if a.name == name {
							return a.val, true
						}
					}
					return "", false
				}

				switch tagName {
				case "manifest":
					if v, ok := attrVal("package"); ok {
						meta.PackageName = v
					}
					if v, ok := attrVal("versionName"); ok {
						meta.VersionName = v
					}
					if v, ok := attrVal("versionCode"); ok {
						meta.VersionCode = v
					}
				case "uses-sdk":
					if v, ok := attrVal("minSdkVersion"); ok {
						meta.MinSDK, _ = strconv.Atoi(v)
					}
					if v, ok := attrVal("targetSdkVersion"); ok {
						meta.TargetSDK, _ = strconv.Atoi(v)
					}
				case "uses-permission", "uses-permission-sdk-23":
					if v, ok := attrVal("name"); ok && v != "" {
						meta.Permissions = append(meta.Permissions, v)
					}
				case "permission":
					if v, ok := attrVal("name"); ok && v != "" {
						meta.CustomPermissions = append(meta.CustomPermissions, v)
					}
				case "application":
					if v, ok := attrVal("label"); ok && !strings.HasPrefix(v, "@") {
						meta.AppLabel = v
					}
					if v, ok := attrVal("debuggable"); ok {
						meta.Debuggable = v == "true"
					}
					if v, ok := attrVal("allowBackup"); ok {
						meta.AllowBackupExplicit = true
						meta.AllowBackup = v == "true"
					}
					if v, ok := attrVal("usesCleartextTraffic"); ok {
						meta.UsesCleartextTraffic = v == "true"
					}
					if v, ok := attrVal("networkSecurityConfig"); ok {
						meta.NetworkSecurityConfig = v
					}
				case "activity", "activity-alias", "service", "receiver", "provider":
					name, _ := attrVal("name")
					perm, _ := attrVal("permission")
					var expPtr *bool
					if ev, ok := attrVal("exported"); ok {
						b := ev == "true"
						expPtr = &b
					}
					tName := tagName
					if tName == "activity-alias" {
						tName = "activity"
					}
					currentComp = &apkComponent{
						Type:       tName,
						Name:       name,
						Exported:   expPtr,
						Permission: perm,
					}
				case "intent-filter":
					if currentComp != nil {
						currentComp.HasFilter = true
					}
				case "action":
					if currentComp != nil {
						if an, ok := attrVal("name"); ok {
							currentComp.Actions = append(currentComp.Actions, an)
						}
					}
				case "data":
					if currentComp != nil {
						s, _ := attrVal("scheme")
						h, _ := attrVal("host")
						p, _ := attrVal("pathPrefix")
						if p == "" {
							p, _ = attrVal("path")
						}
						if s != "" || h != "" {
							if s != "" {
								currentComp.Schemes = append(currentComp.Schemes, s)
							}
							meta.DeepLinks = append(meta.DeepLinks, apkDeepLink{
								Component: currentComp.Name,
								Scheme:    s,
								Host:      h,
								Path:      p,
							})
						}
					}
				}
				_ = hSize
			}
		case resXMLEndElement:
			if len(chunk) >= 24 {
				if indent > 0 {
					indent--
				}
				nameIdx := int32(binary.LittleEndian.Uint32(chunk[20:24]))
				tagName := poolStr(pool, nameIdx)
				xmlBuf.WriteString(strings.Repeat("  ", indent))
				xmlBuf.WriteString("</")
				xmlBuf.WriteString(tagName)
				xmlBuf.WriteString(">\n")

				if (tagName == "activity" || tagName == "activity-alias" || tagName == "service" || tagName == "receiver" || tagName == "provider") && currentComp != nil {
					switch currentComp.Type {
					case "activity":
						meta.Activities = append(meta.Activities, *currentComp)
					case "service":
						meta.Services = append(meta.Services, *currentComp)
					case "receiver":
						meta.Receivers = append(meta.Receivers, *currentComp)
					case "provider":
						meta.Providers = append(meta.Providers, *currentComp)
					}
					currentComp = nil
				}
			}
		}
		off += cSize
	}
	meta.DecodedXML = xmlBuf.String()
}

type axmlAttr struct {
	name, qname, val string
}

func parseAXMLAttrs(data []byte, count int, pool []string) []axmlAttr {
	var out []axmlAttr
	for i := 0; i < count && (i+1)*20 <= len(data); i++ {
		rec := data[i*20 : (i+1)*20]
		nsIdx := int32(binary.LittleEndian.Uint32(rec[0:4]))
		nameIdx := int32(binary.LittleEndian.Uint32(rec[4:8]))
		rawValIdx := int32(binary.LittleEndian.Uint32(rec[8:12]))
		valType := rec[15]
		valData := binary.LittleEndian.Uint32(rec[16:20])

		attrName := poolStr(pool, nameIdx)
		if attrName == "" {
			continue
		}
		qname := attrName
		if nsStr := poolStr(pool, nsIdx); strings.Contains(nsStr, "android") {
			qname = "android:" + attrName
		}
		var val string
		if rawValIdx >= 0 {
			val = poolStr(pool, rawValIdx)
		} else {
			switch valType {
			case 0x03: // STRING
				val = poolStr(pool, int32(valData))
			case 0x10, 0x11: // DEC / HEX INT
				val = strconv.Itoa(int(int32(valData)))
			case 0x12: // BOOLEAN
				if valData == 0 {
					val = "false"
				} else {
					val = "true"
				}
			case 0x01: // REFERENCE
				val = fmt.Sprintf("@0x%08x", valData)
			default:
				val = fmt.Sprintf("0x%x", valData)
			}
		}
		out = append(out, axmlAttr{name: attrName, qname: qname, val: val})
	}
	return out
}

func parseAXMLStringPool(chunk []byte) []string {
	if len(chunk) < 28 {
		return nil
	}
	strCount := int(binary.LittleEndian.Uint32(chunk[8:12]))
	flags := binary.LittleEndian.Uint32(chunk[16:20])
	stringsStart := int(binary.LittleEndian.Uint32(chunk[20:24]))
	isUTF8 := (flags & 0x0100) != 0
	if 28+strCount*4 > len(chunk) || stringsStart > len(chunk) {
		return nil
	}
	out := make([]string, strCount)
	for i := 0; i < strCount; i++ {
		relOff := int(binary.LittleEndian.Uint32(chunk[28+i*4 : 32+i*4]))
		pos := stringsStart + relOff
		if pos < 0 || pos+2 > len(chunk) {
			continue
		}
		if isUTF8 {
			// skip utf16 char len + utf8 byte len
			_, p1 := decodeLen8(chunk, pos)
			bLen, p2 := decodeLen8(chunk, p1)
			if p2+bLen <= len(chunk) {
				out[i] = string(chunk[p2 : p2+bLen])
			}
		} else {
			charLen, p1 := decodeLen16(chunk, pos)
			if p1+charLen*2 <= len(chunk) {
				u16 := make([]uint16, charLen)
				for k := 0; k < charLen; k++ {
					u16[k] = binary.LittleEndian.Uint16(chunk[p1+k*2 : p1+k*2+2])
				}
				out[i] = string(utf16.Decode(u16))
			}
		}
	}
	return out
}

func decodeLen8(b []byte, pos int) (int, int) {
	if pos >= len(b) {
		return 0, pos
	}
	v := int(b[pos])
	pos++
	if (v & 0x80) != 0 && pos < len(b) {
		v = ((v & 0x7f) << 8) | int(b[pos])
		pos++
	}
	return v, pos
}

func decodeLen16(b []byte, pos int) (int, int) {
	if pos+2 > len(b) {
		return 0, pos
	}
	v := int(binary.LittleEndian.Uint16(b[pos : pos+2]))
	pos += 2
	if (v & 0x8000) != 0 && pos+2 <= len(b) {
		v = ((v & 0x7fff) << 16) | int(binary.LittleEndian.Uint16(b[pos:pos+2]))
		pos += 2
	}
	return v, pos
}

func poolStr(pool []string, idx int32) string {
	if idx < 0 || int(idx) >= len(pool) {
		return ""
	}
	return pool[idx]
}
