package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

type monitorImageItem struct {
	Label  string `json:"label"`
	Source string `json:"source"` // remote | workspace | bucket
	URL    string `json:"url,omitempty"`
	Path   string `json:"path,omitempty"`
}

type monitorAccountItem struct {
	Username string `json:"username"`
	Password string `json:"password,omitempty"`
	Role     string `json:"role,omitempty"`
	LoginURL string `json:"login_url,omitempty"`
	Source   string `json:"source"`
	Masked   bool   `json:"masked,omitempty"`
	Note     string `json:"note,omitempty"`
}

type monitorTokenItem struct {
	Kind       string         `json:"kind"` // jwt | api_key | bearer | secret
	Value      string         `json:"value"`
	Label      string         `json:"label,omitempty"`
	HeaderJSON map[string]any `json:"header,omitempty"`
	ClaimsJSON map[string]any `json:"claims,omitempty"`
	Source     string         `json:"source"`
}

type monitorCurlCommand struct {
	Raw     string            `json:"raw"`
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`
}

type monitorBucketRef struct {
	Provider string `json:"provider"` // firebase | gcs | s3
	Name     string `json:"name"`
	ListURL  string `json:"list_url"`
}

type monitorPayload struct {
	Finding      FindingDTO           `json:"finding"`
	Images       []monitorImageItem   `json:"images"`
	Accounts     []monitorAccountItem `json:"accounts"`
	Tokens       []monitorTokenItem   `json:"tokens"`
	URLs         []string             `json:"urls"`
	LoginURLs    []string             `json:"login_urls"`
	Buckets      []monitorBucketRef   `json:"buckets"`
	CurLs        []monitorCurlCommand `json:"curl_commands"`
	Emails       []string             `json:"emails"`
	JSONSnippets []string             `json:"json_snippets"`
}

var (
	monURLRe         = regexp.MustCompile(`https?://[^\s"'<>` + "`" + `)\]]+`)
	monEmailRe       = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	monJWTRe         = regexp.MustCompile(`eyJ[A-Za-z0-9_\-]{6,}\.eyJ[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]*`)
	monAPIKeyRe      = regexp.MustCompile(`(?:AIza[0-9A-Za-z_\-]{30,}|AKIA[0-9A-Z]{16}|(?:sk|pk|rk)_[A-Za-z0-9_\-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9\-]{10,})`)
	monHeaderTokRe   = regexp.MustCompile(`(?i)(?:authorization:\s*bearer|x-forwarded-token|x-api-key|x-auth-token)\s*[:=]\s*["']?([A-Za-z0-9._\-+/=]{8,})["']?`)
	monFirebaseRe    = regexp.MustCompile(`([a-z0-9\-]+\.appspot\.com|[a-z0-9\-]+\.firebasestorage\.app)`)
	monCredPairRe    = regexp.MustCompile(`(?i)(?:user(?:name)?|email|phone|login|account|uid|mobile)\s*[:=]\s*["']?([^\s"',;}{]{3,100})["']?[\s,;]+(?:pass(?:word|wd)?|pwd|pin)\s*[:=]\s*["']?([^\s"',;}{]{1,100})["']?`)
	monJSONCredRe    = regexp.MustCompile(`(?i)"(?:email|username|phone|phoneNumber|login|user)"\s*:\s*"([^"]{2,120})"[^}]{0,160}"(?:password|pass|pwd|pin)"\s*:\s*"([^"]{1,120})"`)
	monColonCredRe   = regexp.MustCompile(`([A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}):([^\s"',;<>]{3,64})`)
	monWorkspacePath = regexp.MustCompile(`(/[^\s"'<>` + "`" + `)\]]+\.(?:png|jpe?g|webp|gif|svg))`)
)

func (s *Server) registerFindingMonitor(mux *http.ServeMux) {
	base := "/api/exploration/findings/{id}/monitor"
	mux.HandleFunc("GET "+base, s.getFindingMonitor)
	mux.HandleFunc("GET "+base+"/image", s.proxyMonitorImage)
	mux.HandleFunc("POST "+base+"/bucket", s.browseMonitorBucket)
	mux.HandleFunc("POST "+base+"/request", s.executeMonitorRequest)
}

func (s *Server) resolveMonitorFinding(w http.ResponseWriter, r *http.Request) (*db.DBFinding, *FindingDTO, bool) {
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad finding id")
		return nil, nil, false
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return nil, nil, false
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return nil, nil, false
	}
	assets := s.resolveAssetIDs(f.AssetIDs)
	dto := findingFromDB(f, assets)
	if contextTaskID := strings.TrimSpace(r.URL.Query().Get("context_task")); contextTaskID != "" {
		contextTask := s.m.ResolveTask(contextTaskID)
		if contextTask == nil {
			writeErr(w, 404, "context task not found")
			return nil, nil, false
		}
		sourceTaskID, inherited, allowed := findingProvenanceInTask(contextTask, f.TaskID)
		if !allowed {
			writeErr(w, 404, "finding not available in task context")
			return nil, nil, false
		}
		dto.SourceTaskID = sourceTaskID
		dto.Inherited = inherited
	}
	return f, &dto, true
}

func (s *Server) getFindingMonitor(w http.ResponseWriter, r *http.Request) {
	f, dto, ok := s.resolveMonitorFinding(w, r)
	if !ok {
		return
	}

	var corpusParts []string
	corpusParts = append(corpusParts, f.Summary, f.Evidence, f.Report)

	// Pull bound traffic snapshots too so URLs, tokens, cookies, and images inside proofs are surfaced.
	var bindings []db.FindingTrafficBinding
	if ft, err := s.m.pg.GetFindingTraffic(r.Context(), f.ID); err == nil && ft != nil {
		bindings = ft.Bindings
		for _, b := range bindings {
			corpusParts = append(corpusParts,
				b.Snapshot.URL,
				b.Snapshot.ReqHead,
				b.Snapshot.RespHead,
				b.Note,
			)
		}
	}

	corpus := strings.Join(corpusParts, "\n")

	out := monitorPayload{
		Finding:      *dto,
		Images:       make([]monitorImageItem, 0),
		Accounts:     make([]monitorAccountItem, 0),
		Tokens:       make([]monitorTokenItem, 0),
		URLs:         make([]string, 0),
		LoginURLs:    make([]string, 0),
		Buckets:      make([]monitorBucketRef, 0),
		CurLs:        make([]monitorCurlCommand, 0),
		Emails:       make([]string, 0),
		JSONSnippets: make([]string, 0),
	}

	seenURL := map[string]bool{}
	seenLogin := map[string]bool{}
	seenImg := map[string]bool{}
	seenBucket := map[string]bool{}
	var hostOrigins []string
	seenOrigin := map[string]bool{}

	addOrigin := func(raw string) {
		if u, err := url.Parse(raw); err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" {
			orig := u.Scheme + "://" + u.Host
			if !seenOrigin[orig] {
				seenOrigin[orig] = true
				hostOrigins = append(hostOrigins, orig)
			}
		}
	}

	for _, a := range dto.Assets {
		v := strings.TrimSpace(a.Label)
		if v == "" {
			continue
		}
		if strings.HasPrefix(v, "http://") || strings.HasPrefix(v, "https://") {
			if !seenURL[v] {
				seenURL[v] = true
				out.URLs = append(out.URLs, v)
				addOrigin(v)
			}
		} else if strings.Contains(v, ".") && !strings.Contains(v, " ") {
			addOrigin("https://" + v)
		}
	}

	for _, m := range monURLRe.FindAllString(corpus, -1) {
		clean := strings.TrimRight(m, `.,;:'")]}\`)
		u, err := url.Parse(clean)
		if err != nil || u.Host == "" {
			continue
		}
		if !seenURL[clean] {
			seenURL[clean] = true
			out.URLs = append(out.URLs, clean)
		}
		addOrigin(clean)

		lowPath := strings.ToLower(u.Path + "?" + u.RawQuery)
		isImgExt := false
		for _, ext := range []string{".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".avif", ".bmp", ".ico"} {
			if strings.HasSuffix(strings.ToLower(u.Path), ext) {
				isImgExt = true
				break
			}
		}
		isFirebaseMedia := strings.Contains(strings.ToLower(u.Host), "firebasestorage.googleapis.com") &&
			strings.Contains(lowPath, "/o/") && (strings.Contains(lowPath, "alt=media") || isImgExt)
		if isImgExt || isFirebaseMedia {
			if !seenImg[clean] {
				seenImg[clean] = true
				lbl := filepath.Base(u.Path)
				if qName := u.Query().Get("name"); qName != "" {
					lbl = qName
				}
				out.Images = append(out.Images, monitorImageItem{
					Label:  lbl,
					Source: "remote",
					URL:    clean,
				})
			}
		}
		if strings.Contains(lowPath, "login") || strings.Contains(lowPath, "signin") ||
			strings.Contains(lowPath, "auth") || strings.Contains(lowPath, "session") ||
			strings.Contains(lowPath, "admin") || strings.Contains(lowPath, "token") {
			if !seenLogin[clean] {
				seenLogin[clean] = true
				out.LoginURLs = append(out.LoginURLs, clean)
			}
		}
	}

	for _, orig := range hostOrigins {
		if len(out.LoginURLs) < 6 && !seenLogin[orig] {
			seenLogin[orig] = true
			out.LoginURLs = append(out.LoginURLs, orig)
		}
	}
	defaultLogin := ""
	if len(out.LoginURLs) > 0 {
		defaultLogin = out.LoginURLs[0]
	}

	// Firebase storage / public buckets.
	for _, b := range monFirebaseRe.FindAllString(corpus, -1) {
		b = strings.ToLower(strings.TrimSpace(b))
		if b == "" || seenBucket[b] {
			continue
		}
		seenBucket[b] = true
		out.Buckets = append(out.Buckets, monitorBucketRef{
			Provider: "firebase",
			Name:     b,
			ListURL:  fmt.Sprintf("https://firebasestorage.googleapis.com/v0/b/%s/o", b),
		})
	}

	// Workspace images referenced directly or saved inside task directory.
	for _, m := range monWorkspacePath.FindAllString(corpus, -1) {
		if abs, ok := s.confineWorkspaceImagePath(m); ok && !seenImg[abs] {
			seenImg[abs] = true
			out.Images = append(out.Images, monitorImageItem{
				Label:  filepath.Base(abs),
				Source: "workspace",
				Path:   abs,
			})
		}
	}
	if f.TaskID != nil && *f.TaskID > 0 {
		taskDir := filepath.Join(s.m.dir, "tasks", strconv.FormatInt(*f.TaskID, 10))
		s.collectRecentWorkspaceImages(taskDir, seenImg, &out.Images, 12)
	}

	// Accounts & leaked credentials from evidence/report/traffic.
	seenCred := map[string]bool{}
	addCred := func(user, pass, loginURL, source, note string, masked bool) {
		user = strings.TrimSpace(user)
		if user == "" {
			return
		}
		k := strings.ToLower(user) + "|" + pass + "|" + source
		if seenCred[k] {
			return
		}
		seenCred[k] = true
		if loginURL == "" {
			loginURL = defaultLogin
		}
		out.Accounts = append(out.Accounts, monitorAccountItem{
			Username: user,
			Password: pass,
			LoginURL: loginURL,
			Source:   source,
			Masked:   masked,
			Note:     note,
		})
	}

	for _, match := range monJSONCredRe.FindAllStringSubmatch(corpus, 30) {
		addCred(match[1], match[2], defaultLogin, "evidence", "JSON payload match", false)
	}
	for _, match := range monCredPairRe.FindAllStringSubmatch(corpus, 30) {
		addCred(match[1], match[2], defaultLogin, "evidence", "Credential pair in evidence", false)
	}
	for _, match := range monColonCredRe.FindAllStringSubmatch(corpus, 30) {
		if !strings.Contains(match[2], "//") {
			addCred(match[1], match[2], defaultLogin, "evidence", "Email:password pair", false)
		}
	}
	if f.TaskID != nil && *f.TaskID > 0 {
		if creds, err := s.m.pg.TaskCredentials(*f.TaskID); err == nil {
			for _, c := range creds {
				dtoCred := taskCredentialDTO(c)
				login := defaultLogin
				if d := strings.TrimSpace(c.Domain); d != "" {
					if strings.HasPrefix(d, "http://") || strings.HasPrefix(d, "https://") {
						login = d
					} else {
						login = "https://" + d
					}
				}
				pass, _ := dtoCred["password"].(string)
				addCred(c.Username, pass, login, "task_credential", c.Note, pass != "")
			}
		}
	}

	// Tokens, JWTs & API keys.
	seenTok := map[string]bool{}
	for _, tok := range monJWTRe.FindAllString(corpus, 20) {
		if seenTok[tok] {
			continue
		}
		seenTok[tok] = true
		hdr, claims := decodeJWTParts(tok)
		out.Tokens = append(out.Tokens, monitorTokenItem{
			Kind:       "jwt",
			Value:      tok,
			Label:      "JWT",
			HeaderJSON: hdr,
			ClaimsJSON: claims,
			Source:     "evidence",
		})
	}
	for _, tok := range monAPIKeyRe.FindAllString(corpus, 25) {
		if seenTok[tok] {
			continue
		}
		seenTok[tok] = true
		lbl := "API Key"
		if strings.HasPrefix(tok, "AIza") {
			lbl = "Google / Firebase API Key"
		} else if strings.HasPrefix(tok, "AKIA") {
			lbl = "AWS Access Key"
		}
		out.Tokens = append(out.Tokens, monitorTokenItem{
			Kind:   "api_key",
			Value:  tok,
			Label:  lbl,
			Source: "evidence",
		})
	}
	for _, m := range monHeaderTokRe.FindAllStringSubmatch(corpus, 20) {
		val := strings.TrimSpace(m[1])
		if val == "" || seenTok[val] {
			continue
		}
		seenTok[val] = true
		out.Tokens = append(out.Tokens, monitorTokenItem{
			Kind:   "bearer",
			Value:  val,
			Label:  "Auth Token / Header",
			Source: "evidence",
		})
	}

	// Emails
	seenEmail := map[string]bool{}
	for _, em := range monEmailRe.FindAllString(corpus, 40) {
		low := strings.ToLower(em)
		if !seenEmail[low] {
			seenEmail[low] = true
			out.Emails = append(out.Emails, em)
		}
	}

	// Curl commands for 1-click PoC execution
	out.CurLs = extractCurlCommands(corpus)

	// Extract compact valid JSON blocks
	out.JSONSnippets = extractJSONSnippets(corpus, 8)

	writeJSON(w, 200, out)
}

func (s *Server) confineWorkspaceImagePath(raw string) (string, bool) {
	if s == nil || s.m == nil {
		return "", false
	}
	baseAbs, err := filepath.Abs(s.m.dir)
	if err != nil {
		return "", false
	}
	cand := filepath.Clean(raw)
	abs, err := filepath.Abs(cand)
	if err != nil {
		return "", false
	}
	if !strings.HasPrefix(abs, baseAbs+string(filepath.Separator)) {
		return "", false
	}
	st, err := os.Stat(abs)
	if err != nil || st.IsDir() || st.Size() <= 0 || st.Size() > 12<<20 {
		return "", false
	}
	return abs, true
}

func (s *Server) collectRecentWorkspaceImages(root string, seen map[string]bool, dst *[]monitorImageItem, limit int) {
	if len(*dst) >= limit {
		return
	}
	if _, err := os.Stat(root); err != nil {
		return
	}
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if len(*dst) >= limit {
			return filepath.SkipAll
		}
		ext := strings.ToLower(filepath.Ext(d.Name()))
		switch ext {
		case ".png", ".jpg", ".jpeg", ".webp", ".gif":
			if !seen[p] {
				if info, iErr := d.Info(); iErr == nil && info.Size() > 0 && info.Size() <= 10<<20 {
					seen[p] = true
					*dst = append(*dst, monitorImageItem{
						Label:  d.Name(),
						Source: "workspace",
						Path:   p,
					})
				}
			}
		}
		return nil
	})
}

func decodeJWTParts(tok string) (map[string]any, map[string]any) {
	parts := strings.Split(tok, ".")
	if len(parts) < 2 {
		return nil, nil
	}
	dec := func(seg string) map[string]any {
		b, err := base64.RawURLEncoding.DecodeString(seg)
		if err != nil {
			return nil
		}
		var out map[string]any
		if json.Unmarshal(b, &out) != nil {
			return nil
		}
		return out
	}
	return dec(parts[0]), dec(parts[1])
}

func extractCurlCommands(corpus string) []monitorCurlCommand {
	normalized := strings.ReplaceAll(corpus, "\\\r\n", " ")
	normalized = strings.ReplaceAll(normalized, "\\\n", " ")
	var cmds []monitorCurlCommand
	seen := map[string]bool{}
	for _, rawLine := range strings.Split(normalized, "\n") {
		line := strings.TrimSpace(rawLine)
		idx := strings.Index(line, "curl ")
		if idx < 0 {
			continue
		}
		cmd := strings.TrimSpace(strings.TrimSuffix(line[idx:], "`"))
		if cmd == "" || seen[cmd] {
			continue
		}
		seen[cmd] = true
		parsed := parseBasicCurl(cmd)
		if parsed.URL != "" {
			cmds = append(cmds, parsed)
			if len(cmds) >= 12 {
				break
			}
		}
	}
	return cmds
}

func parseBasicCurl(cmd string) monitorCurlCommand {
	res := monitorCurlCommand{
		Raw:     cmd,
		Method:  "GET",
		Headers: map[string]string{},
	}
	if u := monURLRe.FindString(cmd); u != "" {
		res.URL = strings.TrimRight(u, `.,;:'")]}\`)
	}
	mRe := regexp.MustCompile(`(?:-X|--request)\s+['"]?([A-Za-z]+)['"]?`)
	if m := mRe.FindStringSubmatch(cmd); len(m) > 1 {
		res.Method = strings.ToUpper(m[1])
	}
	hRe := regexp.MustCompile(`(?:-H|--header)\s+['"]([^'"]+)['"]`)
	for _, m := range hRe.FindAllStringSubmatch(cmd, -1) {
		if k, v, ok := strings.Cut(m[1], ":"); ok {
			res.Headers[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	dRe := regexp.MustCompile(`(?:--data-raw|--data|-d)\s+'([^']*)'`)
	if m := dRe.FindStringSubmatch(cmd); len(m) > 1 {
		res.Body = m[1]
		if res.Method == "GET" {
			res.Method = "POST"
		}
	} else {
		dRe2 := regexp.MustCompile(`(?:--data-raw|--data|-d)\s+"([^"]*)"`)
		if m := dRe2.FindStringSubmatch(cmd); len(m) > 1 {
			res.Body = m[1]
			if res.Method == "GET" {
				res.Method = "POST"
			}
		}
	}
	return res
}

func extractJSONSnippets(corpus string, limit int) []string {
	var out []string
	seen := map[string]bool{}
	for _, line := range strings.Split(corpus, "\n") {
		tr := strings.TrimSpace(line)
		if (strings.HasPrefix(tr, "{") && strings.HasSuffix(tr, "}")) ||
			(strings.HasPrefix(tr, "[") && strings.HasSuffix(tr, "]")) {
			if len(tr) < 12 || len(tr) > 12000 {
				continue
			}
			var tmp any
			if json.Unmarshal([]byte(tr), &tmp) == nil {
				pretty, err := json.MarshalIndent(tmp, "", "  ")
				if err == nil {
					s := string(pretty)
					if !seen[s] {
						seen[s] = true
						out = append(out, s)
						if len(out) >= limit {
							return out
						}
					}
				}
			}
		}
	}
	return out
}

// proxyMonitorImage serves workspace screenshots (confined inside s.m.dir) OR
// proxies remote leaked images (image/* MIME only, 8 MB limit) so the browser
// displays actual leaked images reliably across origins.
func (s *Server) proxyMonitorImage(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.resolveMonitorFinding(w, r); !ok {
		return
	}
	if p := strings.TrimSpace(r.URL.Query().Get("path")); p != "" {
		abs, ok := s.confineWorkspaceImagePath(p)
		if !ok {
			writeErr(w, 404, "workspace image not found")
			return
		}
		http.ServeFile(w, r, abs)
		return
	}
	rawURL := strings.TrimSpace(r.URL.Query().Get("url"))
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		writeErr(w, 400, "invalid image url")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	req.Header.Set("User-Agent", "SOM-SCAN-Monitor/1.0")
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		writeErr(w, 502, fmt.Sprintf("upstream returned %d", resp.StatusCode))
		return
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	ct := strings.TrimSpace(resp.Header.Get("Content-Type"))
	if ct == "" || !strings.HasPrefix(strings.ToLower(ct), "image/") {
		detected := http.DetectContentType(data)
		if !strings.HasPrefix(detected, "image/") {
			writeErr(w, 415, "upstream did not return an image")
			return
		}
		ct = detected
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Cache-Control", "private, max-age=120")
	_, _ = w.Write(data)
}

// browseMonitorBucket resolves live items from an exposed Firebase Storage / GCS / S3
// bucket URL discovered in a finding so operators can view actual leaked images & files.
func (s *Server) browseMonitorBucket(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.resolveMonitorFinding(w, r); !ok {
		return
	}
	var req struct {
		ListURL string `json:"list_url"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	u, err := url.Parse(strings.TrimSpace(req.ListURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		writeErr(w, 400, "invalid bucket URL")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(httpReq)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}

	type bucketObject struct {
		Name    string `json:"name"`
		URL     string `json:"url"`
		IsImage bool   `json:"is_image"`
	}
	var items []bucketObject

	var fb struct {
		Items []struct {
			Name   string `json:"name"`
			Bucket string `json:"bucket"`
		} `json:"items"`
	}
	if json.Unmarshal(body, &fb) == nil && len(fb.Items) > 0 {
		for _, it := range fb.Items {
			if it.Name == "" {
				continue
			}
			bkt := it.Bucket
			if bkt == "" {
				parts := strings.Split(strings.Trim(u.Path, "/"), "/")
				for i := range parts {
					if parts[i] == "b" && i+1 < len(parts) {
						bkt = parts[i+1]
						break
					}
				}
			}
			dlURL := fmt.Sprintf("https://firebasestorage.googleapis.com/v0/b/%s/o/%s?alt=media",
				url.PathEscape(bkt), url.PathEscape(it.Name))
			items = append(items, bucketObject{
				Name:    it.Name,
				URL:     dlURL,
				IsImage: hasImageSuffix(it.Name),
			})
			if len(items) >= 48 {
				break
			}
		}
	} else {
		var s3 struct {
			Contents []struct {
				Key string `xml:"Key"`
			} `xml:"Contents"`
		}
		if xml.Unmarshal(body, &s3) == nil && len(s3.Contents) > 0 {
			base := strings.TrimRight(u.String(), "/")
			for _, c := range s3.Contents {
				dlURL := base + "/" + strings.TrimLeft(c.Key, "/")
				items = append(items, bucketObject{
					Name:    c.Key,
					URL:     dlURL,
					IsImage: hasImageSuffix(c.Key),
				})
				if len(items) >= 48 {
					break
				}
			}
		}
	}
	writeJSON(w, 200, map[string]any{
		"status": resp.StatusCode,
		"count":  len(items),
		"items":  items,
	})
}

func hasImageSuffix(name string) bool {
	l := strings.ToLower(name)
	for _, ext := range []string{".png", ".jpg", ".jpeg", ".webp", ".gif", ".svg", ".bmp", ".ico"} {
		if strings.HasSuffix(l, ext) {
			return true
		}
	}
	return false
}

// executeMonitorRequest lets the operator manually test HTTP PoCs, logins, IDOR/auth
// checks directly from the Monitor without requiring an active proxy daemon.
func (s *Server) executeMonitorRequest(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.resolveMonitorFinding(w, r); !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
	var req struct {
		Method          string            `json:"method"`
		URL             string            `json:"url"`
		Headers         map[string]string `json:"headers"`
		Body            string            `json:"body"`
		FollowRedirects bool              `json:"follow_redirects"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = "GET"
	}
	u, err := url.Parse(strings.TrimSpace(req.URL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		writeErr(w, 400, "invalid target url (must be http/https)")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	var bodyReader io.Reader
	if req.Body != "" && method != "GET" && method != "HEAD" {
		bodyReader = bytes.NewBufferString(req.Body)
	}
	httpReq, err := http.NewRequestWithContext(ctx, method, u.String(), bodyReader)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	hasUA := false
	for k, v := range req.Headers {
		kt := strings.TrimSpace(k)
		if kt == "" || strings.EqualFold(kt, "Host") {
			continue
		}
		if strings.EqualFold(kt, "User-Agent") {
			hasUA = true
		}
		httpReq.Header.Set(kt, v)
	}
	if !hasUA {
		httpReq.Header.Set("User-Agent", "SOM-SCAN-Operator/1.0")
	}

	client := &http.Client{Timeout: 25 * time.Second}
	if !req.FollowRedirects {
		client.CheckRedirect = func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}

	start := time.Now()
	resp, err := client.Do(httpReq)
	durMS := time.Since(start).Milliseconds()
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	defer resp.Body.Close()

	rawBytes, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}

	respHeaders := make(map[string]string, len(resp.Header))
	for k, vals := range resp.Header {
		respHeaders[k] = strings.Join(vals, ", ")
	}
	ct := resp.Header.Get("Content-Type")
	isImg := strings.HasPrefix(strings.ToLower(ct), "image/")

	bodyStr := ""
	bodyB64 := ""
	if isImg || !utf8.Valid(rawBytes) {
		bodyB64 = base64.StdEncoding.EncodeToString(rawBytes)
	} else {
		bodyStr = string(rawBytes)
	}

	writeJSON(w, 200, map[string]any{
		"status":      resp.StatusCode,
		"status_text": resp.Status,
		"duration_ms": durMS,
		"headers":     respHeaders,
		"content_type": ct,
		"is_image":    isImg,
		"body":        bodyStr,
		"body_base64": bodyB64,
	})
}
