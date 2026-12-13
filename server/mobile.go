package server

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	pgdb "github.com/Autumn-27/artex/db"
)

const maxAPKUploadBytes = 512 << 20 // 512 MiB

func (s *Server) mobileBaseDir() string {
	return filepath.Join(s.m.dir, "mobile")
}

func (s *Server) mobileToolchainStatus() []ToolkitItemStatus {
	want := map[string]bool{
		"adb": true, "apktool": true, "jadx": true, "apksigner": true,
		"zipalign": true, "aapt": true, "keytool": true, "frida": true,
		"objection": true, "androguard": true, "mobsfscan": true, "semgrep": true,
		"mitmdump": true, "trufflehog": true, "jwt_tool": true,
	}
	prependUserToolDirs()
	var out []ToolkitItemStatus
	for _, item := range DefaultToolkit {
		if !want[item.Binary] {
			continue
		}
		st := ToolkitItemStatus{
			Binary:      item.Binary,
			Category:    item.Category,
			Description: item.Description,
		}
		if resolved, err := exec.LookPath(item.Binary); err == nil {
			st.Installed = true
			st.Source = "PATH"
			st.ResolvedPath = resolved
		} else if item.Path != "" {
			if _, statErr := os.Stat(item.Path); statErr == nil {
				st.Installed = true
				st.Source = "filesystem"
				st.ResolvedPath = item.Path
			}
		}
		out = append(out, st)
	}
	return out
}

func (s *Server) mobileOverview(w http.ResponseWriter, r *http.Request) {
	if s.m.pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	owner := requestUserID(r)
	apps, _ := s.m.pg.ListMobileApplications(owner)
	versions, _ := s.m.pg.ListMobileVersions(0, owner)
	devices, _ := s.m.pg.ListMobileDeviceSessions(owner)
	tools := s.mobileToolchainStatus()

	var totalFindings, totalEndpoints, sharedEndpoints int
	for _, v := range versions {
		fls, _ := s.m.pg.ListMobileFindingsByVersion(v.ID, owner)
		totalFindings += len(fls)
		eps, _ := s.m.pg.ListMobileEndpoints(v.ID, owner)
		totalEndpoints += len(eps)
		for _, ep := range eps {
			if ep.ApprovedForWeb {
				sharedEndpoints++
			}
		}
	}

	writeJSON(w, 200, map[string]any{
		"beta":             true,
		"apps_count":       len(apps),
		"versions_count":   len(versions),
		"findings_count":   totalFindings,
		"endpoints_count":  totalEndpoints,
		"shared_endpoints": sharedEndpoints,
		"devices_count":    len(devices),
		"tools":            tools,
	})
}

func (s *Server) mobileListApps(w http.ResponseWriter, r *http.Request) {
	if s.m.pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	owner := requestUserID(r)
	apps, err := s.m.pg.ListMobileApplications(owner)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	versions, err := s.m.pg.ListMobileVersions(0, owner)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"applications": apps, "versions": versions})
}

func (s *Server) mobileDeleteApp(w http.ResponseWriter, r *http.Request) {
	if s.m.pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid app id")
		return
	}
	if err := s.m.pg.DeleteMobileApplication(id, requestUserID(r)); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": id})
}

func (s *Server) mobileUploadAPK(w http.ResponseWriter, r *http.Request) {
	if s.m.pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxAPKUploadBytes)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		writeErr(w, 400, "invalid multipart upload: "+err.Error())
		return
	}
	file, header, err := r.FormFile("file")
	if err != nil {
		writeErr(w, 400, "file field required")
		return
	}
	defer file.Close()

	ext := strings.ToLower(filepath.Ext(header.Filename))
	if ext != ".apk" && ext != ".xapk" && ext != ".apks" && ext != ".aab" {
		writeErr(w, 400, "supported formats: .apk, .xapk, .apks, .aab")
		return
	}

	owner := requestUserID(r)
	tmpDir := filepath.Join(s.mobileBaseDir(), "tmp")
	_ = os.MkdirAll(tmpDir, 0o755)
	tmpFile, err := os.CreateTemp(tmpDir, "upload-*"+ext)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	tmpPath := tmpFile.Name()
	size, copyErr := io.Copy(tmpFile, file)
	_ = tmpFile.Close()
	if copyErr != nil {
		_ = os.Remove(tmpPath)
		writeErr(w, 500, copyErr.Error())
		return
	}
	defer os.Remove(tmpPath)

	// Handle split-APK bundle (.xapk / .apks): extract base APK inside if present
	apkSourcePath := tmpPath
	if ext == ".xapk" || ext == ".apks" {
		if extracted, err := extractBaseAPKFromBundle(tmpPath, tmpDir); err == nil && extracted != "" {
			apkSourcePath = extracted
			defer os.Remove(extracted)
		}
	}

	appNameOverride := strings.TrimSpace(r.FormValue("app_name"))
	desc := strings.TrimSpace(r.FormValue("description"))
	ver, app, meta, err := s.onboardAPKFile(owner, apkSourcePath, header.Filename, appNameOverride, desc, size)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 201, map[string]any{
		"application": app,
		"version":     ver,
		"meta":        meta,
	})
}

func extractBaseAPKFromBundle(bundlePath, tmpDir string) (string, error) {
	zr, err := zip.OpenReader(bundlePath)
	if err != nil {
		return "", err
	}
	defer zr.Close()
	var fallback *zip.File
	for _, f := range zr.File {
		lower := strings.ToLower(f.Name)
		if !strings.HasSuffix(lower, ".apk") {
			continue
		}
		if strings.Contains(lower, "base.apk") || !strings.Contains(lower, "split_") {
			fallback = f
			break
		}
		if fallback == nil {
			fallback = f
		}
	}
	if fallback == nil {
		return "", fmt.Errorf("no base apk found inside bundle")
	}
	rc, err := fallback.Open()
	if err != nil {
		return "", err
	}
	defer rc.Close()
	outFile, err := os.CreateTemp(tmpDir, "bundle-base-*.apk")
	if err != nil {
		return "", err
	}
	defer outFile.Close()
	if _, err := io.Copy(outFile, rc); err != nil {
		return "", err
	}
	return outFile.Name(), nil
}

func (s *Server) onboardAPKFile(owner, srcAPKPath, origName, appNameOverride, description string, fileSize int64) (*db.MobileAppVersion, *db.MobileApplication, *apkManifestMeta, error) {
	raw, err := os.ReadFile(srcAPKPath)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("read uploaded apk: %w", err)
	}
	if fileSize <= 0 {
		fileSize = int64(len(raw))
	}
	sum := sha256.Sum256(raw)
	sha := hex.EncodeToString(sum[:])

	safeOwner := sanitizeMobilePathSegment(owner)
	if safeOwner == "" {
		safeOwner = "default"
	}
	verDir := filepath.Join(s.mobileBaseDir(), safeOwner, sha[:16])
	unpackDir := filepath.Join(verDir, "unpacked")
	origAPKPath := filepath.Join(verDir, "original.apk")
	if err := os.MkdirAll(unpackDir, 0o755); err != nil {
		return nil, nil, nil, err
	}
	// Immutable original APK: only write if absent
	if _, err := os.Stat(origAPKPath); os.IsNotExist(err) {
		if err := os.WriteFile(origAPKPath, raw, 0o644); err != nil {
			return nil, nil, nil, err
		}
	}

	meta, _, err := analyzeAndUnpackAPK(origAPKPath, unpackDir)
	if err != nil {
		return nil, nil, nil, err
	}
	// Enrich signing details with apksigner if available
	prependUserToolDirs()
	if _, lookErr := exec.LookPath("apksigner"); lookErr == nil {
		out, _ := runShortCmd(15*time.Second, "apksigner", "verify", "--verbose", "--print-certs", origAPKPath)
		if out != "" {
			meta.Signing.CertDetails = out
			if strings.Contains(strings.ToLower(out), "android debug") {
				meta.Signing.IsDebugCert = true
			}
		}
	}

	pkgName := strings.TrimSpace(meta.PackageName)
	if pkgName == "" {
		base := strings.TrimSuffix(filepath.Base(origName), filepath.Ext(origName))
		pkgName = "apk." + sanitizeMobilePathSegment(base)
	}
	appName := appNameOverride
	if appName == "" {
		appName = meta.AppLabel
	}
	if appName == "" {
		appName = pkgName
	}

	app, err := s.m.pg.UpsertMobileApplication(owner, pkgName, appName, description, nil)
	if err != nil {
		return nil, nil, nil, err
	}

	mJSON, _ := json.Marshal(map[string]any{
		"package_name":            meta.PackageName,
		"app_label":               meta.AppLabel,
		"debuggable":              meta.Debuggable,
		"allow_backup":            meta.AllowBackup,
		"uses_cleartext_traffic":  meta.UsesCleartextTraffic,
		"network_security_config": meta.NetworkSecurityConfig,
		"permissions":             meta.Permissions,
		"custom_permissions":      meta.CustomPermissions,
		"decoded_xml":             meta.DecodedXML,
	})
	cJSON, _ := json.Marshal(map[string]any{
		"activities":  meta.Activities,
		"services":    meta.Services,
		"receivers":   meta.Receivers,
		"providers":   meta.Providers,
		"deep_links":  meta.DeepLinks,
		"native_libs": meta.NativeLibs,
		"abis":        meta.ABIs,
	})
	sJSON, _ := json.Marshal(meta.Signing)
	stJSON, _ := json.Marshal(map[string]any{
		"dex_count":      meta.DEXCount,
		"resource_count": meta.ResourceCount,
		"asset_count":    meta.AssetCount,
		"secrets":        meta.Secrets,
		"masvs_checks":   meta.MASVSChecks,
		"file_hashes":    meta.FileHashes,
	})

	ver, err := s.m.pg.CreateMobileVersion(db.MobileAppVersion{
		AppID:             app.ID,
		OwnerUserID:       owner,
		VersionName:       nonEmptyStr(meta.VersionName, "1.0"),
		VersionCode:       nonEmptyStr(meta.VersionCode, "1"),
		MinSDK:            meta.MinSDK,
		TargetSDK:         meta.TargetSDK,
		SHA256:            sha,
		FileSize:          fileSize,
		OriginalAPKPath:   origAPKPath,
		UnpackedDir:       unpackDir,
		ManifestJSON:      mJSON,
		ComponentsJSON:    cJSON,
		SigningJSON:       sJSON,
		StaticSummaryJSON: stJSON,
		Status:            "analyzed",
	})
	if err != nil {
		return nil, nil, nil, err
	}
	ver.PackageName = app.PackageName
	ver.AppName = app.AppName

	if len(meta.Endpoints) > 0 {
		_ = s.m.pg.UpsertMobileEndpoints(ver.ID, app.ID, owner, meta.Endpoints)
	}

	// Record real static MASVS findings directly into shared SOM-SCAN findings table
	for _, issue := range meta.MASVSChecks {
		fid, err := s.m.pg.AddFinding(0, 0, issue.MASVSID, fmt.Sprintf("[%s] %s", app.PackageName, issue.Title), issue.Severity, issue.Summary, issue.Evidence, "apk-static-analyzer", nil)
		if err == nil && fid > 0 {
			evJSON, _ := json.Marshal(map[string]any{
				"evidence":    issue.Evidence,
				"remediation": issue.Remediation,
				"cwe":         issue.CWE,
				"masvs":       issue.MASVSID,
			})
			_ = s.m.pg.LinkMobileFinding(ver.ID, app.ID, owner, fid, issue.MASVSID, issue.CWE, issue.Component, issue.Endpoint, "static", evJSON)
		}
	}

	return ver, app, meta, nil
}

func (s *Server) mobileImportFromDevice(w http.ResponseWriter, r *http.Request) {
	if s.m.pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	var req struct {
		Serial      string `json:"serial"`
		PackageName string `json:"package_name"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	req.Serial = strings.TrimSpace(req.Serial)
	req.PackageName = strings.TrimSpace(req.PackageName)
	if req.Serial == "" || req.PackageName == "" {
		writeErr(w, 400, "serial and package_name required")
		return
	}
	prependUserToolDirs()
	if _, err := exec.LookPath("adb"); err != nil {
		writeErr(w, 400, "adb is not installed in PATH")
		return
	}
	pmOut, err := runShortCmd(10*time.Second, "adb", "-s", req.Serial, "shell", "pm", "path", req.PackageName)
	if err != nil {
		writeErr(w, 500, "adb pm path failed: "+pmOut)
		return
	}
	var remotePath string
	for _, line := range strings.Split(pmOut, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "package:") {
			p := strings.TrimPrefix(line, "package:")
			if remotePath == "" || strings.HasSuffix(p, "base.apk") {
				remotePath = p
			}
		}
	}
	if remotePath == "" {
		writeErr(w, 404, "APK path not found on device for package "+req.PackageName)
		return
	}
	tmpDir := filepath.Join(s.mobileBaseDir(), "tmp")
	_ = os.MkdirAll(tmpDir, 0o755)
	pulled := filepath.Join(tmpDir, sanitizeMobilePathSegment(req.PackageName)+".apk")
	defer os.Remove(pulled)
	pullOut, err := runShortCmd(60*time.Second, "adb", "-s", req.Serial, "pull", remotePath, pulled)
	if err != nil {
		writeErr(w, 500, "adb pull failed: "+pullOut)
		return
	}
	ver, app, meta, err := s.onboardAPKFile(requestUserID(r), pulled, req.PackageName+".apk", "", "Imported via ADB from "+req.Serial, 0)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 201, map[string]any{"application": app, "version": ver, "meta": meta})
}

func (s *Server) mobileGetVersion(w http.ResponseWriter, r *http.Request) {
	if s.m.pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	vid, err := strconv.ParseInt(r.PathValue("vid"), 10, 64)
	if err != nil || vid <= 0 {
		writeErr(w, 400, "invalid version id")
		return
	}
	owner := requestUserID(r)
	ver, err := s.m.pg.GetMobileVersion(vid, owner)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if ver == nil {
		writeErr(w, 404, "version not found")
		return
	}
	app, _ := s.m.pg.GetMobileApplication(ver.AppID, owner)
	eps, _ := s.m.pg.ListMobileEndpoints(vid, owner)
	mods, _ := s.m.pg.ListMobileModifications(vid, owner)
	findings, _ := s.m.pg.ListMobileFindingsByVersion(vid, owner)
	writeJSON(w, 200, map[string]any{
		"application":   app,
		"version":       ver,
		"endpoints":     eps,
		"modifications": mods,
		"findings":      findings,
	})
}

func (s *Server) mobileRunDecompileTools(w http.ResponseWriter, r *http.Request) {
	if s.m.pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	vid, err := strconv.ParseInt(r.PathValue("vid"), 10, 64)
	if err != nil || vid <= 0 {
		writeErr(w, 400, "invalid version id")
		return
	}
	owner := requestUserID(r)
	ver, err := s.m.pg.GetMobileVersion(vid, owner)
	if err != nil || ver == nil {
		writeErr(w, 404, "version not found")
		return
	}
	prependUserToolDirs()
	verDir := filepath.Dir(ver.OriginalAPKPath)
	decodedDir := filepath.Join(verDir, "decoded")
	jadxDir := filepath.Join(verDir, "jadx")
	logs := []string{}
	statusOut := map[string]any{}

	if _, err := exec.LookPath("apktool"); err == nil {
		out, runErr := runShortCmd(120*time.Second, "apktool", "d", "-f", "-o", decodedDir, ver.OriginalAPKPath)
		logs = append(logs, "[apktool] "+out)
		if runErr == nil {
			statusOut["apktool"] = "ok"
		} else {
			statusOut["apktool"] = "error: " + runErr.Error()
			decodedDir = ver.UnpackedDir
		}
	} else {
		logs = append(logs, "[apktool] not installed — using built-in unpacked artifacts; install apktool under Tools for Smali disassembly")
		decodedDir = ver.UnpackedDir
		statusOut["apktool"] = "missing"
	}

	if _, err := exec.LookPath("jadx"); err == nil {
		out, runErr := runShortCmd(150*time.Second, "jadx", "-d", jadxDir, ver.OriginalAPKPath)
		logs = append(logs, "[jadx] "+out)
		if runErr == nil {
			statusOut["jadx"] = "ok"
		} else {
			statusOut["jadx"] = "error: " + runErr.Error()
		}
	} else {
		logs = append(logs, "[jadx] not installed — install jadx under Tools for Java/Kotlin decompilation")
		jadxDir = ver.JADXDir
		statusOut["jadx"] = "missing"
	}

	_ = s.m.pg.UpdateMobileVersionAnalysis(ver.ID, decodedDir, jadxDir, "decompiled", nil, nil, nil, nil)
	writeJSON(w, 200, map[string]any{
		"status":       statusOut,
		"unpacked_dir": decodedDir,
		"jadx_dir":     jadxDir,
		"log":          strings.Join(logs, "\n"),
	})
}

func (s *Server) mobileVersionRootForScope(ver *db.MobileAppVersion, scope string) string {
	switch scope {
	case "jadx":
		if ver.JADXDir != "" {
			return ver.JADXDir
		}
	case "decoded":
		dec := filepath.Join(filepath.Dir(ver.OriginalAPKPath), "decoded")
		if _, err := os.Stat(dec); err == nil {
			return dec
		}
	}
	if ver.UnpackedDir != "" {
		return ver.UnpackedDir
	}
	return filepath.Dir(ver.OriginalAPKPath)
}

func (s *Server) mobileListFiles(w http.ResponseWriter, r *http.Request) {
	if s.m.pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	vid, _ := strconv.ParseInt(r.PathValue("vid"), 10, 64)
	ver, err := s.m.pg.GetMobileVersion(vid, requestUserID(r))
	if err != nil || ver == nil {
		writeErr(w, 404, "version not found")
		return
	}
	scope := r.URL.Query().Get("scope")
	query := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	root := s.mobileVersionRootForScope(ver, scope)

	type fileEntry struct {
		Path string `json:"path"`
		Size int64  `json:"size"`
	}
	files := make([]fileEntry, 0, 128)
	_ = filepath.Walk(root, func(p string, info os.FileInfo, walkErr error) error {
		if walkErr != nil || info == nil || info.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		if query != "" && !strings.Contains(strings.ToLower(relSlash), query) {
			return nil
		}
		files = append(files, fileEntry{Path: relSlash, Size: info.Size()})
		if len(files) >= 600 {
			return io.EOF
		}
		return nil
	})
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	writeJSON(w, 200, map[string]any{"root": root, "scope": scope, "files": files})
}

func (s *Server) mobileReadFile(w http.ResponseWriter, r *http.Request) {
	if s.m.pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	vid, _ := strconv.ParseInt(r.PathValue("vid"), 10, 64)
	ver, err := s.m.pg.GetMobileVersion(vid, requestUserID(r))
	if err != nil || ver == nil {
		writeErr(w, 404, "version not found")
		return
	}
	rel := strings.TrimSpace(r.URL.Query().Get("path"))
	scope := r.URL.Query().Get("scope")
	root := s.mobileVersionRootForScope(ver, scope)
	target, ok := confineSubPath(root, rel)
	if !ok {
		writeErr(w, 400, "invalid path")
		return
	}
	raw, err := os.ReadFile(target)
	if err != nil {
		writeErr(w, 404, "file not found")
		return
	}
	if len(raw) > 256*1024 {
		raw = raw[:256*1024]
	}
	writeJSON(w, 200, map[string]any{"path": filepath.ToSlash(rel), "content": string(raw)})
}

func (s *Server) mobileAIAnalyzeCode(w http.ResponseWriter, r *http.Request) {
	if s.m.pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	vid, _ := strconv.ParseInt(r.PathValue("vid"), 10, 64)
	ver, err := s.m.pg.GetMobileVersion(vid, requestUserID(r))
	if err != nil || ver == nil {
		writeErr(w, 404, "version not found")
		return
	}
	var req struct {
		FilePath string `json:"file_path"`
		Code     string `json:"code"`
		Question string `json:"question"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if code, creditErr := s.enforcePositiveCredits(r.Context()); code != 0 {
		writeErr(w, code, creditErr)
		return
	}
	ca := s.chatAgentRef()
	if ca == nil {
		writeErr(w, 503, s.chatUnavailableReason())
		return
	}
	snippet := req.Code
	if len(snippet) > 24000 {
		snippet = snippet[:24000]
	}
	prompt := fmt.Sprintf(`Analyze this Android APK file (%s) from package %s (version %s):

File: %s
Question: %s

Code / Content:
%s

Explain concisely:
1. What the code/config does.
2. Any security-sensitive operations (crypto, storage, IPC, intents, WebView, cert validation, hardcoded secrets).
3. External endpoints or services referenced.
4. Real security weaknesses (if any) & MASVS control.
5. Recommended verification tests.`, req.FilePath, ver.PackageName, ver.VersionName, req.FilePath, nonEmptyStr(req.Question, "Full security review"), snippet)

	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	ctx = pgdb.WithOwnerUserID(ctx, requestUserID(r))
	text, err := ca.Chat(ctx, "auto", fmt.Sprintf("mobile-re-%d-%d", ver.ID, time.Now().UnixNano()), prompt, 3, 60*time.Second, false, nil)
	if err != nil {
		writeErr(w, 500, "AI analysis failed: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"analysis": text})
}

func (s *Server) mobileCreateModification(w http.ResponseWriter, r *http.Request) {
	if s.m.pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	vid, _ := strconv.ParseInt(r.PathValue("vid"), 10, 64)
	owner := requestUserID(r)
	ver, err := s.m.pg.GetMobileVersion(vid, owner)
	if err != nil || ver == nil {
		writeErr(w, 404, "version not found")
		return
	}
	var req struct {
		Name  string `json:"name"`
		Notes string `json:"notes"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	mod, err := s.m.pg.CreateMobileModification(db.MobileModification{
		VersionID:     ver.ID,
		AppID:         ver.AppID,
		OwnerUserID:   owner,
		Name:          nonEmptyStr(req.Name, "Patch-"+time.Now().Format("150405")),
		Notes:         req.Notes,
		RebuildStatus: "draft",
	})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// Prepare isolated modification workspace directory (never mutating original.apk)
	prependUserToolDirs()
	modSrc := filepath.Join(filepath.Dir(ver.OriginalAPKPath), "mods", strconv.FormatInt(mod.ID, 10), "src")
	_ = os.MkdirAll(modSrc, 0o755)
	if _, err := exec.LookPath("apktool"); err == nil {
		out, _ := runShortCmd(120*time.Second, "apktool", "d", "-f", "-o", modSrc, ver.OriginalAPKPath)
		mod.RebuildLog = "[workspace decoded via apktool]\n" + out
	} else {
		_ = copyDirTree(ver.UnpackedDir, modSrc)
		mod.RebuildLog = "[workspace copied unpacked artifacts; install apktool for Smali rebuilds]"
	}
	_ = s.m.pg.UpdateMobileModification(*mod)
	writeJSON(w, 201, mod)
}

func (s *Server) mobileApplyPatch(w http.ResponseWriter, r *http.Request) {
	if s.m.pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	mid, _ := strconv.ParseInt(r.PathValue("mid"), 10, 64)
	owner := requestUserID(r)
	mod, err := s.m.pg.GetMobileModification(mid, owner)
	if err != nil || mod == nil {
		writeErr(w, 404, "modification not found")
		return
	}
	ver, _ := s.m.pg.GetMobileVersion(mod.VersionID, owner)
	if ver == nil {
		writeErr(w, 404, "version not found")
		return
	}
	var req struct {
		FilePath string `json:"file_path"`
		Content  string `json:"content"`
		Summary  string `json:"summary"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	modSrc := filepath.Join(filepath.Dir(ver.OriginalAPKPath), "mods", strconv.FormatInt(mod.ID, 10), "src")
	target, ok := confineSubPath(modSrc, req.FilePath)
	if !ok {
		writeErr(w, 400, "invalid patch path")
		return
	}
	_ = os.MkdirAll(filepath.Dir(target), 0o755)
	oldBytes, _ := os.ReadFile(target)
	if err := os.WriteFile(target, []byte(req.Content), 0o644); err != nil {
		writeErr(w, 500, err.Error())
		return
	}

	var patches []map[string]any
	_ = json.Unmarshal(mod.PatchesJSON, &patches)
	patches = append(patches, map[string]any{
		"file":       filepath.ToSlash(req.FilePath),
		"summary":    nonEmptyStr(req.Summary, "Manual patch"),
		"old_len":    len(oldBytes),
		"new_len":    len(req.Content),
		"updated_at": time.Now().Format(time.RFC3339),
	})
	mod.PatchCount = len(patches)
	mod.PatchesJSON, _ = json.Marshal(patches)
	mod.RebuildStatus = "modified"
	_ = s.m.pg.UpdateMobileModification(*mod)
	writeJSON(w, 200, mod)
}

func (s *Server) mobileRebuildModification(w http.ResponseWriter, r *http.Request) {
	if s.m.pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	mid, _ := strconv.ParseInt(r.PathValue("mid"), 10, 64)
	owner := requestUserID(r)
	mod, err := s.m.pg.GetMobileModification(mid, owner)
	if err != nil || mod == nil {
		writeErr(w, 404, "modification not found")
		return
	}
	ver, _ := s.m.pg.GetMobileVersion(mod.VersionID, owner)
	if ver == nil {
		writeErr(w, 404, "version not found")
		return
	}
	prependUserToolDirs()
	if _, err := exec.LookPath("apktool"); err != nil {
		writeErr(w, 400, "apktool is not installed in PATH — install apktool & default-jdk-headless from Tools")
		return
	}
	modBase := filepath.Join(filepath.Dir(ver.OriginalAPKPath), "mods", strconv.FormatInt(mod.ID, 10))
	modSrc := filepath.Join(modBase, "src")
	unsignedAPK := filepath.Join(modBase, "rebuilt-unsigned.apk")
	alignedAPK := filepath.Join(modBase, "rebuilt-aligned.apk")

	out, runErr := runShortCmd(180*time.Second, "apktool", "b", modSrc, "-o", unsignedAPK)
	mod.RebuildLog = out
	if runErr != nil {
		mod.RebuildStatus = "build_failed"
		_ = s.m.pg.UpdateMobileModification(*mod)
		writeErr(w, 500, "apktool rebuild failed: "+out)
		return
	}

	finalOut := unsignedAPK
	if _, zErr := exec.LookPath("zipalign"); zErr == nil {
		zOut, zRunErr := runShortCmd(60*time.Second, "zipalign", "-f", "-p", "4", unsignedAPK, alignedAPK)
		mod.RebuildLog += "\n[zipalign]\n" + zOut
		if zRunErr == nil {
			finalOut = alignedAPK
		}
	}
	b, _ := os.ReadFile(finalOut)
	h := sha256.Sum256(b)
	mod.OutputAPKPath = finalOut
	mod.OutputSHA256 = hex.EncodeToString(h[:])
	mod.RebuildStatus = "rebuilt"
	_ = s.m.pg.UpdateMobileModification(*mod)
	writeJSON(w, 200, mod)
}

func (s *Server) mobileSignModification(w http.ResponseWriter, r *http.Request) {
	if s.m.pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	mid, _ := strconv.ParseInt(r.PathValue("mid"), 10, 64)
	owner := requestUserID(r)
	mod, err := s.m.pg.GetMobileModification(mid, owner)
	if err != nil || mod == nil {
		writeErr(w, 404, "modification not found")
		return
	}
	if mod.OutputAPKPath == "" {
		writeErr(w, 400, "rebuild the APK before signing")
		return
	}
	prependUserToolDirs()
	if _, err := exec.LookPath("apksigner"); err != nil {
		writeErr(w, 400, "apksigner is not installed in PATH — install apksigner from Tools")
		return
	}
	ksDir := filepath.Join(s.mobileBaseDir(), "keystores")
	_ = os.MkdirAll(ksDir, 0o700)
	ksPath := filepath.Join(ksDir, "somscan-test-debug.p12")
	ksPass := "somscan-test-keystore"
	if _, err := os.Stat(ksPath); os.IsNotExist(err) {
		if _, kErr := exec.LookPath("keytool"); kErr != nil {
			writeErr(w, 400, "keytool is not installed in PATH — install default-jdk-headless from Tools")
			return
		}
		kOut, kRunErr := runShortCmd(30*time.Second, "keytool", "-genkeypair", "-v",
			"-keystore", ksPath, "-storetype", "PKCS12", "-storepass", ksPass,
			"-alias", "somscan-test", "-keyalg", "RSA", "-keysize", "2048", "-validity", "3650",
			"-dname", "CN=SOM-SCAN Authorized Test Key,O=SOM-SCAN SecOps,C=US")
		if kRunErr != nil {
			writeErr(w, 500, "keytool keystore generation failed: "+kOut)
			return
		}
	}

	signedAPK := filepath.Join(filepath.Dir(mod.OutputAPKPath), "rebuilt-signed.apk")
	sOut, sErr := runShortCmd(60*time.Second, "apksigner", "sign",
		"--ks", ksPath, "--ks-pass", "pass:"+ksPass, "--ks-key-alias", "somscan-test",
		"--out", signedAPK, mod.OutputAPKPath)
	if sErr != nil {
		writeErr(w, 500, "apksigner sign failed: "+sOut)
		return
	}
	vOut, _ := runShortCmd(30*time.Second, "apksigner", "verify", "--verbose", "--print-certs", signedAPK)
	b, _ := os.ReadFile(signedAPK)
	h := sha256.Sum256(b)

	ver, _ := s.m.pg.GetMobileVersion(mod.VersionID, owner)
	origMeta, _, _ := analyzeAndUnpackAPK(ver.OriginalAPKPath, "")
	modMeta, _, _ := analyzeAndUnpackAPK(signedAPK, "")
	diffSummary := computeAPKDiff(ver.SHA256, origMeta, hex.EncodeToString(h[:]), modMeta)

	mod.SignedAPKPath = signedAPK
	mod.SignedSHA256 = hex.EncodeToString(h[:])
	mod.RebuildStatus = "signed"
	mod.SigningInfoJSON, _ = json.Marshal(map[string]any{
		"alias":  "somscan-test",
		"verify": vOut,
		"note":   "Signed with isolated SOM-SCAN test certificate. Uninstall existing original APK on target test device if signatures differ before installing.",
	})
	mod.DiffSummaryJSON, _ = json.Marshal(diffSummary)
	_ = s.m.pg.UpdateMobileModification(*mod)
	writeJSON(w, 200, mod)
}

func computeAPKDiff(origSHA string, orig *apkManifestMeta, modSHA string, mod *apkManifestMeta) map[string]any {
	res := map[string]any{
		"original_sha256": origSHA,
		"modified_sha256": modSHA,
		"hash_changed":    origSHA != modSHA,
	}
	if orig == nil || mod == nil {
		return res
	}
	origPerms := map[string]bool{}
	for _, p := range orig.Permissions {
		origPerms[p] = true
	}
	modPerms := map[string]bool{}
	for _, p := range mod.Permissions {
		modPerms[p] = true
	}
	var addedPerms, removedPerms []string
	for p := range modPerms {
		if !origPerms[p] {
			addedPerms = append(addedPerms, p)
		}
	}
	for p := range origPerms {
		if !modPerms[p] {
			removedPerms = append(removedPerms, p)
		}
	}
	var changedFiles []string
	for k, h := range mod.FileHashes {
		if oh, ok := orig.FileHashes[k]; !ok || oh != h {
			changedFiles = append(changedFiles, k)
		}
	}
	sort.Strings(changedFiles)
	res["added_permissions"] = addedPerms
	res["removed_permissions"] = removedPerms
	res["debuggable_changed"] = orig.Debuggable != mod.Debuggable
	res["allow_backup_changed"] = orig.AllowBackup != mod.AllowBackup
	res["cleartext_changed"] = orig.UsesCleartextTraffic != mod.UsesCleartextTraffic
	res["changed_files"] = changedFiles
	return res
}

func (s *Server) mobileShareEndpointWeb(w http.ResponseWriter, r *http.Request) {
	if s.m.pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	eid, _ := strconv.ParseInt(r.PathValue("eid"), 10, 64)
	owner := requestUserID(r)
	var req struct {
		VersionID  int64 `json:"version_id"`
		LaunchTask bool  `json:"launch_task"`
	}
	_ = decode(w, r, &req)
	eps, err := s.m.pg.ListMobileEndpoints(req.VersionID, owner)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	var targetEp *db.MobileEndpoint
	for i := range eps {
		if eps[i].ID == eid {
			targetEp = &eps[i]
			break
		}
	}
	if targetEp == nil {
		writeErr(w, 404, "endpoint not found")
		return
	}
	ver, _ := s.m.pg.GetMobileVersion(req.VersionID, owner)
	appName := targetEp.Host
	if ver != nil && ver.AppName != "" {
		appName = fmt.Sprintf("%s (%s)", ver.AppName, ver.PackageName)
	}

	// Create/link scoped company & asset in existing SOM-SCAN Assets system
	cs := s.companyStore()
	if cs == nil {
		writeErr(w, 503, "company store unavailable")
		return
	}
	compName := "Mobile: " + nonEmptyStr(ver.PackageName, targetEp.Host)
	compID, _, _, _, _, err := cs.CreateCompanyWithScopeOwned(compName, "", []pgdb.ScopeInput{{Value: targetEp.Host}}, "mobile", owner)
	if err != nil {
		// Look up existing company by owner if already created
		list, _ := cs.ListCompaniesOwned(owner)
		for _, c := range list {
			if c.Name == compName {
				compID = c.ID
				break
			}
		}
	}

	var taskIDPtr *int64
	if req.LaunchTask {
		desc := "Mobile Backend API: " + targetEp.Host
		goal := fmt.Sprintf("Authorized Web & API Security Assessment for mobile backend endpoint discovered in %s: %s (classification: %s). Correlate findings back to the originating APK version.", appName, targetEp.URL, targetEp.Classification)
		t, tErr := s.m.CreateTaskWithOptions(desc, goal, pgdb.TaskCreateOptions{
			CompanyIDs: []int64{compID},
		})
		if tErr == nil && t != nil {
			if parsed, pErr := strconv.ParseInt(t.ID, 10, 64); pErr == nil {
				taskIDPtr = &parsed
				if owner != "" {
					_, _ = s.m.pg.Exec(`UPDATE tasks SET owner_user_id = $1 WHERE id = $2`, owner, parsed)
				}
			}
			s.launchTask(t, desc+" "+goal, true)
		}
	}
	_ = s.m.pg.MarkMobileEndpointShared(targetEp.ID, owner, nil, taskIDPtr)
	writeJSON(w, 200, map[string]any{
		"shared":     true,
		"company_id": compID,
		"task_id":    taskIDPtr,
		"host":       targetEp.Host,
	})
}

func (s *Server) mobileLaunchAssessment(w http.ResponseWriter, r *http.Request) {
	if s.m.pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	vid, _ := strconv.ParseInt(r.PathValue("vid"), 10, 64)
	owner := requestUserID(r)
	ver, err := s.m.pg.GetMobileVersion(vid, owner)
	if err != nil || ver == nil {
		writeErr(w, 404, "version not found")
		return
	}
	var req struct {
		ScopeNotes string `json:"scope_notes"`
		Device     string `json:"device"`
	}
	_ = decode(w, r, &req)
	desc := fmt.Sprintf("APK Pentest: %s (%s)", ver.AppName, ver.PackageName)
	goal := fmt.Sprintf(`Autonomous Android APK Penetration Test for %s (%s v%s):
Workspace path: %s
Original APK: %s
Device/Emulator: %s
Scope & Instructions: %s

Execute OWASP MASVS / MASTG methodology using available Android & Web toolkits (apktool, jadx, adb, frida, trufflehog, jwt_tool, sqlmap, nuclei). Focus on authentication, authorization, exported components, storage, network security, hardcoded secrets, business logic, and backend API verification.`,
		ver.AppName, ver.PackageName, ver.VersionName, ver.UnpackedDir, ver.OriginalAPKPath,
		nonEmptyStr(req.Device, "static + host analysis"), nonEmptyStr(req.ScopeNotes, "Full authorized APK & approved endpoint audit"))

	t, err := s.m.CreateTaskWithOptions(desc, goal, pgdb.TaskCreateOptions{})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if parsed, pErr := strconv.ParseInt(t.ID, 10, 64); pErr == nil && owner != "" {
		_, _ = s.m.pg.Exec(`UPDATE tasks SET owner_user_id = $1 WHERE id = $2`, owner, parsed)
	}
	s.launchTask(t, desc+" "+goal, true)
	writeJSON(w, 201, map[string]any{"task": t})
}

func (s *Server) mobileExportReport(w http.ResponseWriter, r *http.Request) {
	if s.m.pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	vid, _ := strconv.ParseInt(r.PathValue("vid"), 10, 64)
	owner := requestUserID(r)
	ver, err := s.m.pg.GetMobileVersion(vid, owner)
	if err != nil || ver == nil {
		writeErr(w, 404, "version not found")
		return
	}
	eps, _ := s.m.pg.ListMobileEndpoints(vid, owner)
	mods, _ := s.m.pg.ListMobileModifications(vid, owner)
	findings, _ := s.m.pg.ListMobileFindingsByVersion(vid, owner)

	var md strings.Builder
	md.WriteString(fmt.Sprintf("# SOM-SCAN APK Penetration Test Report (Beta)\n\n"))
	md.WriteString(fmt.Sprintf("- **Application**: %s (`%s`)\n", ver.AppName, ver.PackageName))
	md.WriteString(fmt.Sprintf("- **Version**: %s (`code=%s`, `minSdk=%d`, `targetSdk=%d`)\n", ver.VersionName, ver.VersionCode, ver.MinSDK, ver.TargetSDK))
	md.WriteString(fmt.Sprintf("- **SHA-256**: `%s`\n", ver.SHA256))
	md.WriteString(fmt.Sprintf("- **Generated**: %s\n\n", time.Now().Format(time.RFC3339)))

	md.WriteString("## Executive & Vulnerability Summary\n\n")
	md.WriteString(fmt.Sprintf("Detected **%d findings** across static OWASP MASVS checks and linked assessments, and extracted **%d network endpoints**.\n\n", len(findings), len(eps)))

	md.WriteString("## Detailed Findings (MASVS)\n\n")
	for _, f := range findings {
		md.WriteString(fmt.Sprintf("### [%s] %s (%s)\n- **Control**: %s / %s\n- **Component**: `%s`\n- **Summary**: %s\n\n",
			strings.ToUpper(f.Severity), f.Name, f.Status, f.MASVSID, f.CWE, nonEmptyStr(f.Component, "app"), f.Summary))
	}

	md.WriteString("## Extracted URLs & Backend Services\n\n")
	for _, ep := range eps {
		md.WriteString(fmt.Sprintf("- `%s` — %s (source: `%s`, shared: %v)\n", ep.URL, ep.Classification, ep.SourceFile, ep.ApprovedForWeb))
	}

	if len(mods) > 0 {
		md.WriteString("\n## Original vs Modified APK Analysis\n\n")
		for _, m := range mods {
			md.WriteString(fmt.Sprintf("- **%s** (`status=%s`, patches=%d, signedSHA=`%s`)\n", m.Name, m.RebuildStatus, m.PatchCount, nonEmptyStr(m.SignedSHA256, "unsigned")))
		}
	}

	writeJSON(w, 200, map[string]any{"markdown": md.String(), "filename": fmt.Sprintf("somscan-apk-report-%s.md", sanitizeMobilePathSegment(ver.PackageName))})
}

func (s *Server) mobileListDevices(w http.ResponseWriter, r *http.Request) {
	owner := requestUserID(r)
	prependUserToolDirs()
	adbPath, err := exec.LookPath("adb")
	type liveDevice struct {
		Serial         string `json:"serial"`
		State          string `json:"state"`
		Model          string `json:"model"`
		AndroidVersion string `json:"android_version"`
		ABI            string `json:"abi"`
		IsRooted       bool   `json:"is_rooted"`
		FridaAvailable bool   `json:"frida_available"`
	}
	var live []liveDevice
	adbInstalled := err == nil && adbPath != ""
	if adbInstalled {
		out, _ := runShortCmd(8*time.Second, "adb", "devices", "-l")
		for _, line := range strings.Split(out, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "List of devices") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			d := liveDevice{Serial: fields[0], State: fields[1]}
			if d.State == "device" {
				mOut, _ := runShortCmd(4*time.Second, "adb", "-s", d.Serial, "shell", "getprop", "ro.product.model")
				vOut, _ := runShortCmd(4*time.Second, "adb", "-s", d.Serial, "shell", "getprop", "ro.build.version.release")
				aOut, _ := runShortCmd(4*time.Second, "adb", "-s", d.Serial, "shell", "getprop", "ro.product.cpu.abi")
				idOut, _ := runShortCmd(4*time.Second, "adb", "-s", d.Serial, "shell", "su", "-c", "id")
				d.Model = strings.TrimSpace(mOut)
				d.AndroidVersion = strings.TrimSpace(vOut)
				d.ABI = strings.TrimSpace(aOut)
				d.IsRooted = strings.Contains(idOut, "uid=0(root)")
				if _, fErr := exec.LookPath("frida-ps"); fErr == nil {
					if _, fpErr := runShortCmd(4*time.Second, "frida-ps", "-D", d.Serial); fpErr == nil {
						d.FridaAvailable = true
					}
				}
				if s.m.pg != nil {
					_, _ = s.m.pg.UpsertMobileDeviceSession(db.MobileDeviceSession{
						OwnerUserID:    owner,
						DeviceSerial:   d.Serial,
						DeviceModel:    d.Model,
						AndroidVersion: d.AndroidVersion,
						ABI:            d.ABI,
						IsRooted:       d.IsRooted,
						ProfileType:    map[bool]string{true: "rooted", false: "non_rooted"}[d.IsRooted],
						FridaAvailable: d.FridaAvailable,
					})
				}
			}
			live = append(live, d)
		}
	}
	var sessions []db.MobileDeviceSession
	if s.m.pg != nil {
		sessions, _ = s.m.pg.ListMobileDeviceSessions(owner)
	}
	writeJSON(w, 200, map[string]any{
		"adb_installed": adbInstalled,
		"live_devices":  live,
		"sessions":      sessions,
	})
}

func (s *Server) mobileDeviceAction(w http.ResponseWriter, r *http.Request) {
	serial := strings.TrimSpace(r.PathValue("serial"))
	if serial == "" {
		writeErr(w, 400, "device serial required")
		return
	}
	prependUserToolDirs()
	if _, err := exec.LookPath("adb"); err != nil {
		writeErr(w, 400, "adb is not installed in PATH")
		return
	}
	var req struct {
		Action         string `json:"action"`
		PackageName    string `json:"package_name"`
		VersionID      int64  `json:"version_id"`
		ModificationID int64  `json:"modification_id"`
		ProxyHost      string `json:"proxy_host"`
		ProxyPort      int    `json:"proxy_port"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	owner := requestUserID(r)
	switch req.Action {
	case "packages":
		out, err := runShortCmd(12*time.Second, "adb", "-s", serial, "shell", "pm", "list", "packages", "-3")
		if err != nil {
			writeErr(w, 500, out)
			return
		}
		var pkgs []string
		for _, line := range strings.Split(out, "\n") {
			line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "package:"))
			if line != "" {
				pkgs = append(pkgs, line)
			}
		}
		sort.Strings(pkgs)
		writeJSON(w, 200, map[string]any{"packages": pkgs})
	case "install":
		apkPath := ""
		if req.ModificationID > 0 && s.m.pg != nil {
			mod, _ := s.m.pg.GetMobileModification(req.ModificationID, owner)
			if mod != nil && mod.SignedAPKPath != "" {
				apkPath = mod.SignedAPKPath
			}
		} else if req.VersionID > 0 && s.m.pg != nil {
			ver, _ := s.m.pg.GetMobileVersion(req.VersionID, owner)
			if ver != nil {
				apkPath = ver.OriginalAPKPath
			}
		}
		if apkPath == "" {
			writeErr(w, 400, "no APK artifact found for installation")
			return
		}
		out, err := runShortCmd(60*time.Second, "adb", "-s", serial, "install", "-r", apkPath)
		if err != nil {
			writeErr(w, 500, "adb install failed: "+out)
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "output": out})
	case "launch":
		out, err := runShortCmd(10*time.Second, "adb", "-s", serial, "shell", "monkey", "-p", req.PackageName, "-c", "android.intent.category.LAUNCHER", "1")
		if err != nil {
			writeErr(w, 500, out)
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "output": out})
	case "stop":
		out, err := runShortCmd(10*time.Second, "adb", "-s", serial, "shell", "am", "force-stop", req.PackageName)
		writeJSON(w, 200, map[string]any{"ok": err == nil, "output": out})
	case "logcat":
		out, err := runShortCmd(10*time.Second, "adb", "-s", serial, "logcat", "-d", "-t", "200")
		writeJSON(w, 200, map[string]any{"ok": err == nil, "logcat": out})
	case "proxy":
		val := ":0"
		if strings.TrimSpace(req.ProxyHost) != "" && req.ProxyPort > 0 {
			val = fmt.Sprintf("%s:%d", strings.TrimSpace(req.ProxyHost), req.ProxyPort)
		}
		out, err := runShortCmd(10*time.Second, "adb", "-s", serial, "shell", "settings", "put", "global", "http_proxy", val)
		writeJSON(w, 200, map[string]any{"ok": err == nil, "proxy": val, "output": out})
	case "screenshot":
		ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
		defer cancel()
		rawPNG, err := exec.CommandContext(ctx, "adb", "-s", serial, "exec-out", "screencap", "-p").Output()
		if err != nil {
			writeErr(w, 500, "screenshot failed: "+err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"png_base64": base64.StdEncoding.EncodeToString(rawPNG)})
	case "frida-ps":
		if _, err := exec.LookPath("frida-ps"); err != nil {
			writeErr(w, 400, "frida-tools is not installed in PATH")
			return
		}
		out, err := runShortCmd(10*time.Second, "frida-ps", "-D", serial)
		writeJSON(w, 200, map[string]any{"ok": err == nil, "output": out})
	default:
		writeErr(w, 400, "unsupported device action: "+req.Action)
	}
}

func runShortCmd(timeout time.Duration, bin string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, args...).CombinedOutput()
	return string(out), err
}

func sanitizeMobilePathSegment(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteRune('_')
		}
	}
	return strings.Trim(b.String(), "._")
}

func confineSubPath(root, rel string) (string, bool) {
	if root == "" || rel == "" {
		return "", false
	}
	clean := filepath.Clean(filepath.FromSlash(rel))
	if filepath.IsAbs(clean) || strings.HasPrefix(clean, "..") {
		return "", false
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", false
	}
	absTarget, err := filepath.Abs(filepath.Join(absRoot, clean))
	if err != nil {
		return "", false
	}
	if absTarget != absRoot && !strings.HasPrefix(absTarget, absRoot+string(filepath.Separator)) {
		return "", false
	}
	return absTarget, true
}

func copyDirTree(src, dst string) error {
	return filepath.Walk(src, func(p string, info os.FileInfo, err error) error {
		if err != nil || info == nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if info.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		_ = os.MkdirAll(filepath.Dir(target), 0o755)
		return os.WriteFile(target, raw, 0o644)
	})
}

func nonEmptyStr(v, fallback string) string {
	if strings.TrimSpace(v) != "" {
		return v
	}
	return fallback
}

var _ = url.Parse
