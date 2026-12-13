package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
)

// MobileApplication represents a logical Android application (by package name) scoped to a workspace owner.
type MobileApplication struct {
	ID           int64  `json:"id"`
	OwnerUserID  string `json:"owner_user_id,omitempty"`
	PackageName  string `json:"package_name"`
	AppName      string `json:"app_name"`
	CompanyID    *int64 `json:"company_id,omitempty"`
	Description  string `json:"description"`
	VersionCount int    `json:"version_count,omitempty"`
	FindingCount int    `json:"finding_count,omitempty"`
	CreatedAt    string `json:"created_at"`
	UpdatedAt    string `json:"updated_at"`
}

// MobileAppVersion stores an immutable uploaded/imported APK artifact and extracted metadata/analysis state.
type MobileAppVersion struct {
	ID                int64           `json:"id"`
	AppID             int64           `json:"app_id"`
	OwnerUserID       string          `json:"owner_user_id,omitempty"`
	PackageName       string          `json:"package_name,omitempty"`
	AppName           string          `json:"app_name,omitempty"`
	VersionName       string          `json:"version_name"`
	VersionCode       string          `json:"version_code"`
	MinSDK            int             `json:"min_sdk"`
	TargetSDK         int             `json:"target_sdk"`
	SHA256            string          `json:"sha256"`
	FileSize          int64           `json:"file_size"`
	OriginalAPKPath   string          `json:"original_apk_path"`
	UnpackedDir       string          `json:"unpacked_dir,omitempty"`
	JADXDir           string          `json:"jadx_dir,omitempty"`
	ManifestJSON      json.RawMessage `json:"manifest_json"`
	ComponentsJSON    json.RawMessage `json:"components_json"`
	SigningJSON       json.RawMessage `json:"signing_json"`
	StaticSummaryJSON json.RawMessage `json:"static_summary_json"`
	Status            string          `json:"status"`
	CreatedAt         string          `json:"created_at"`
	UpdatedAt         string          `json:"updated_at"`
}

// MobileEndpoint represents a URL or backend service endpoint discovered statically or dynamically inside an APK.
type MobileEndpoint struct {
	ID                int64  `json:"id"`
	VersionID         int64  `json:"version_id"`
	AppID             int64  `json:"app_id"`
	OwnerUserID       string `json:"owner_user_id,omitempty"`
	URL               string `json:"url"`
	Scheme            string `json:"scheme"`
	Host              string `json:"host"`
	Path              string `json:"path"`
	SourceFile        string `json:"source_file"`
	SourceType        string `json:"source_type"`
	Classification    string `json:"classification"`
	Confidence        string `json:"confidence"`
	ObservedInTraffic bool   `json:"observed_in_traffic"`
	ApprovedForWeb    bool   `json:"approved_for_web"`
	SharedAssetID     *int64 `json:"shared_asset_id,omitempty"`
	SharedTaskID      *int64 `json:"shared_task_id,omitempty"`
	CreatedAt         string `json:"created_at"`
}

// MobileModification tracks patch sets, rebuild logs, signed output APKs, and original-vs-modified diffs.
type MobileModification struct {
	ID              int64           `json:"id"`
	VersionID       int64           `json:"version_id"`
	AppID           int64           `json:"app_id"`
	OwnerUserID     string          `json:"owner_user_id,omitempty"`
	Name            string          `json:"name"`
	Notes           string          `json:"notes"`
	PatchCount      int             `json:"patch_count"`
	PatchesJSON     json.RawMessage `json:"patches_json"`
	RebuildStatus   string          `json:"rebuild_status"`
	RebuildLog      string          `json:"rebuild_log"`
	OutputAPKPath   string          `json:"output_apk_path"`
	OutputSHA256    string          `json:"output_sha256"`
	SignedAPKPath   string          `json:"signed_apk_path"`
	SignedSHA256    string          `json:"signed_sha256"`
	SigningInfoJSON json.RawMessage `json:"signing_info_json"`
	DiffSummaryJSON json.RawMessage `json:"diff_summary_json"`
	InstalledDevice string          `json:"installed_device"`
	CreatedAt       string          `json:"created_at"`
	UpdatedAt       string          `json:"updated_at"`
}

// MobileFindingLink joins a SOM-SCAN finding in the shared findings table to a specific APK version & MASVS control.
type MobileFindingLink struct {
	ID           int64           `json:"id"`
	VersionID    int64           `json:"version_id"`
	AppID        int64           `json:"app_id"`
	FindingID    int64           `json:"finding_id"`
	VulnClass    string          `json:"vuln_class"`
	Name         string          `json:"name"`
	Severity     string          `json:"severity"`
	Status       string          `json:"status"`
	Summary      string          `json:"summary"`
	MASVSID      string          `json:"masvs_id"`
	CWE          string          `json:"cwe"`
	Component    string          `json:"component"`
	Endpoint     string          `json:"endpoint"`
	Tool         string          `json:"tool"`
	EvidenceJSON json.RawMessage `json:"evidence_json"`
	CreatedAt    string          `json:"created_at"`
}

// MobileDeviceSession tracks connected ADB/emulator environments & active test profiles.
type MobileDeviceSession struct {
	ID              int64  `json:"id"`
	OwnerUserID     string `json:"owner_user_id,omitempty"`
	DeviceSerial    string `json:"device_serial"`
	DeviceModel     string `json:"device_model"`
	AndroidVersion  string `json:"android_version"`
	ABI             string `json:"abi"`
	IsRooted        bool   `json:"is_rooted"`
	ProfileType     string `json:"profile_type"`
	ProxyHost       string `json:"proxy_host"`
	ProxyPort       int    `json:"proxy_port"`
	FridaAvailable  bool   `json:"frida_available"`
	ActiveVersionID *int64 `json:"active_version_id,omitempty"`
	Notes           string `json:"notes"`
	CreatedAt       string `json:"created_at"`
	UpdatedAt       string `json:"updated_at"`
}

func jsonOrEmptyObj(raw []byte) json.RawMessage {
	if len(raw) == 0 {
		return json.RawMessage(`{}`)
	}
	return json.RawMessage(raw)
}

func jsonOrEmptyArr(raw []byte) json.RawMessage {
	if len(raw) == 0 {
		return json.RawMessage(`[]`)
	}
	return json.RawMessage(raw)
}

func (d *DB) UpsertMobileApplication(owner, pkg, appName, description string, companyID *int64) (*MobileApplication, error) {
	pkg = strings.TrimSpace(pkg)
	if pkg == "" {
		return nil, fmt.Errorf("package_name is required")
	}
	if strings.TrimSpace(appName) == "" {
		appName = pkg
	}
	var a MobileApplication
	var cid sql.NullInt64
	if companyID != nil && *companyID > 0 {
		cid = sql.NullInt64{Int64: *companyID, Valid: true}
	}
	err := d.QueryRow(`
INSERT INTO mobile_applications(owner_user_id, package_name, app_name, company_id, description)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (owner_user_id, package_name) DO UPDATE SET
  app_name = CASE WHEN EXCLUDED.app_name <> '' THEN EXCLUDED.app_name ELSE mobile_applications.app_name END,
  company_id = COALESCE(EXCLUDED.company_id, mobile_applications.company_id),
  description = CASE WHEN EXCLUDED.description <> '' THEN EXCLUDED.description ELSE mobile_applications.description END,
  updated_at = now()
RETURNING id, owner_user_id, package_name, app_name, company_id, description, created_at::text, updated_at::text`,
		owner, pkg, appName, cid, description,
	).Scan(&a.ID, &a.OwnerUserID, &a.PackageName, &a.AppName, &cid, &a.Description, &a.CreatedAt, &a.UpdatedAt)
	if err != nil {
		return nil, err
	}
	if cid.Valid {
		v := cid.Int64
		a.CompanyID = &v
	}
	return &a, nil
}

func (d *DB) ListMobileApplications(owner string) ([]MobileApplication, error) {
	rows, err := d.Query(`
SELECT a.id, a.owner_user_id, a.package_name, a.app_name, a.company_id, a.description,
  (SELECT count(*) FROM mobile_app_versions v WHERE v.app_id = a.id),
  (SELECT count(*) FROM mobile_finding_links fl WHERE fl.app_id = a.id),
  a.created_at::text, a.updated_at::text
FROM mobile_applications a
WHERE ($1 = '' OR a.owner_user_id = $1)
ORDER BY a.updated_at DESC, a.id DESC`, owner)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]MobileApplication, 0)
	for rows.Next() {
		var a MobileApplication
		var cid sql.NullInt64
		if err := rows.Scan(&a.ID, &a.OwnerUserID, &a.PackageName, &a.AppName, &cid, &a.Description, &a.VersionCount, &a.FindingCount, &a.CreatedAt, &a.UpdatedAt); err != nil {
			return nil, err
		}
		if cid.Valid {
			v := cid.Int64
			a.CompanyID = &v
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (d *DB) GetMobileApplication(id int64, owner string) (*MobileApplication, error) {
	var a MobileApplication
	var cid sql.NullInt64
	err := d.QueryRow(`
SELECT a.id, a.owner_user_id, a.package_name, a.app_name, a.company_id, a.description,
  (SELECT count(*) FROM mobile_app_versions v WHERE v.app_id = a.id),
  (SELECT count(*) FROM mobile_finding_links fl WHERE fl.app_id = a.id),
  a.created_at::text, a.updated_at::text
FROM mobile_applications a
WHERE a.id = $1 AND ($2 = '' OR a.owner_user_id = $2)`, id, owner).
		Scan(&a.ID, &a.OwnerUserID, &a.PackageName, &a.AppName, &cid, &a.Description, &a.VersionCount, &a.FindingCount, &a.CreatedAt, &a.UpdatedAt)
	if errorsIsNoRows(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if cid.Valid {
		v := cid.Int64
		a.CompanyID = &v
	}
	return &a, nil
}

func (d *DB) DeleteMobileApplication(id int64, owner string) error {
	_, err := d.Exec(`DELETE FROM mobile_applications WHERE id = $1 AND ($2 = '' OR owner_user_id = $2)`, id, owner)
	return err
}

func (d *DB) CreateMobileVersion(v MobileAppVersion) (*MobileAppVersion, error) {
	var out MobileAppVersion
	var mRaw, cRaw, sRaw, stRaw []byte
	err := d.QueryRow(`
INSERT INTO mobile_app_versions(
  app_id, owner_user_id, version_name, version_code, min_sdk, target_sdk,
  sha256, file_size, original_apk_path, unpacked_dir, jadx_dir,
  manifest_json, components_json, signing_json, static_summary_json, status
) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
RETURNING id, app_id, owner_user_id, version_name, version_code, min_sdk, target_sdk,
  sha256, file_size, original_apk_path, unpacked_dir, jadx_dir,
  manifest_json, components_json, signing_json, static_summary_json, status,
  created_at::text, updated_at::text`,
		v.AppID, v.OwnerUserID, v.VersionName, v.VersionCode, v.MinSDK, v.TargetSDK,
		v.SHA256, v.FileSize, v.OriginalAPKPath, v.UnpackedDir, v.JADXDir,
		[]byte(jsonOrEmptyObj(v.ManifestJSON)),
		[]byte(jsonOrEmptyObj(v.ComponentsJSON)),
		[]byte(jsonOrEmptyObj(v.SigningJSON)),
		[]byte(jsonOrEmptyObj(v.StaticSummaryJSON)),
		nonEmpty(v.Status, "analyzed"),
	).Scan(
		&out.ID, &out.AppID, &out.OwnerUserID, &out.VersionName, &out.VersionCode, &out.MinSDK, &out.TargetSDK,
		&out.SHA256, &out.FileSize, &out.OriginalAPKPath, &out.UnpackedDir, &out.JADXDir,
		&mRaw, &cRaw, &sRaw, &stRaw, &out.Status, &out.CreatedAt, &out.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	out.ManifestJSON = jsonOrEmptyObj(mRaw)
	out.ComponentsJSON = jsonOrEmptyObj(cRaw)
	out.SigningJSON = jsonOrEmptyObj(sRaw)
	out.StaticSummaryJSON = jsonOrEmptyObj(stRaw)
	return &out, nil
}

func (d *DB) ListMobileVersions(appID int64, owner string) ([]MobileAppVersion, error) {
	rows, err := d.Query(`
SELECT v.id, v.app_id, v.owner_user_id, a.package_name, a.app_name,
  v.version_name, v.version_code, v.min_sdk, v.target_sdk,
  v.sha256, v.file_size, v.original_apk_path, v.unpacked_dir, v.jadx_dir,
  v.manifest_json, v.components_json, v.signing_json, v.static_summary_json, v.status,
  v.created_at::text, v.updated_at::text
FROM mobile_app_versions v
JOIN mobile_applications a ON a.id = v.app_id
WHERE ($1 = 0 OR v.app_id = $1) AND ($2 = '' OR v.owner_user_id = $2)
ORDER BY v.created_at DESC, v.id DESC`, appID, owner)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]MobileAppVersion, 0)
	for rows.Next() {
		var v MobileAppVersion
		var mRaw, cRaw, sRaw, stRaw []byte
		if err := rows.Scan(
			&v.ID, &v.AppID, &v.OwnerUserID, &v.PackageName, &v.AppName,
			&v.VersionName, &v.VersionCode, &v.MinSDK, &v.TargetSDK,
			&v.SHA256, &v.FileSize, &v.OriginalAPKPath, &v.UnpackedDir, &v.JADXDir,
			&mRaw, &cRaw, &sRaw, &stRaw, &v.Status, &v.CreatedAt, &v.UpdatedAt,
		); err != nil {
			return nil, err
		}
		v.ManifestJSON = jsonOrEmptyObj(mRaw)
		v.ComponentsJSON = jsonOrEmptyObj(cRaw)
		v.SigningJSON = jsonOrEmptyObj(sRaw)
		v.StaticSummaryJSON = jsonOrEmptyObj(stRaw)
		out = append(out, v)
	}
	return out, rows.Err()
}

func (d *DB) GetMobileVersion(id int64, owner string) (*MobileAppVersion, error) {
	var v MobileAppVersion
	var mRaw, cRaw, sRaw, stRaw []byte
	err := d.QueryRow(`
SELECT v.id, v.app_id, v.owner_user_id, a.package_name, a.app_name,
  v.version_name, v.version_code, v.min_sdk, v.target_sdk,
  v.sha256, v.file_size, v.original_apk_path, v.unpacked_dir, v.jadx_dir,
  v.manifest_json, v.components_json, v.signing_json, v.static_summary_json, v.status,
  v.created_at::text, v.updated_at::text
FROM mobile_app_versions v
JOIN mobile_applications a ON a.id = v.app_id
WHERE v.id = $1 AND ($2 = '' OR v.owner_user_id = $2)`, id, owner).Scan(
		&v.ID, &v.AppID, &v.OwnerUserID, &v.PackageName, &v.AppName,
		&v.VersionName, &v.VersionCode, &v.MinSDK, &v.TargetSDK,
		&v.SHA256, &v.FileSize, &v.OriginalAPKPath, &v.UnpackedDir, &v.JADXDir,
		&mRaw, &cRaw, &sRaw, &stRaw, &v.Status, &v.CreatedAt, &v.UpdatedAt,
	)
	if errorsIsNoRows(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	v.ManifestJSON = jsonOrEmptyObj(mRaw)
	v.ComponentsJSON = jsonOrEmptyObj(cRaw)
	v.SigningJSON = jsonOrEmptyObj(sRaw)
	v.StaticSummaryJSON = jsonOrEmptyObj(stRaw)
	return &v, nil
}

func (d *DB) UpdateMobileVersionAnalysis(id int64, unpackedDir, jadxDir, status string, manifestJSON, componentsJSON, signingJSON, staticJSON json.RawMessage) error {
	_, err := d.Exec(`
UPDATE mobile_app_versions
SET unpacked_dir = COALESCE(NULLIF($2,''), unpacked_dir),
    jadx_dir = COALESCE(NULLIF($3,''), jadx_dir),
    status = COALESCE(NULLIF($4,''), status),
    manifest_json = COALESCE(NULLIF($5,'{}'::jsonb), manifest_json),
    components_json = COALESCE(NULLIF($6,'{}'::jsonb), components_json),
    signing_json = COALESCE(NULLIF($7,'{}'::jsonb), signing_json),
    static_summary_json = COALESCE(NULLIF($8,'{}'::jsonb), static_summary_json),
    updated_at = now()
WHERE id = $1`,
		id, unpackedDir, jadxDir, status,
		[]byte(jsonOrEmptyObj(manifestJSON)),
		[]byte(jsonOrEmptyObj(componentsJSON)),
		[]byte(jsonOrEmptyObj(signingJSON)),
		[]byte(jsonOrEmptyObj(staticJSON)),
	)
	return err
}

func (d *DB) UpsertMobileEndpoints(versionID, appID int64, owner string, eps []MobileEndpoint) error {
	for _, ep := range eps {
		if strings.TrimSpace(ep.URL) == "" {
			continue
		}
		if _, err := d.Exec(`
INSERT INTO mobile_endpoints(version_id, app_id, owner_user_id, url, scheme, host, path, source_file, source_type, classification, confidence, observed_in_traffic)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
ON CONFLICT (version_id, url) DO UPDATE SET
  observed_in_traffic = mobile_endpoints.observed_in_traffic OR EXCLUDED.observed_in_traffic,
  classification = CASE WHEN mobile_endpoints.classification = 'unknown' THEN EXCLUDED.classification ELSE mobile_endpoints.classification END`,
			versionID, appID, owner, ep.URL, ep.Scheme, ep.Host, ep.Path,
			ep.SourceFile, nonEmpty(ep.SourceType, "dex"),
			nonEmpty(ep.Classification, "unknown"), nonEmpty(ep.Confidence, "medium"), ep.ObservedInTraffic,
		); err != nil {
			return err
		}
	}
	return nil
}

func (d *DB) ListMobileEndpoints(versionID int64, owner string) ([]MobileEndpoint, error) {
	rows, err := d.Query(`
SELECT id, version_id, app_id, owner_user_id, url, scheme, host, path, source_file, source_type,
  classification, confidence, observed_in_traffic, approved_for_web, shared_asset_id, shared_task_id, created_at::text
FROM mobile_endpoints
WHERE version_id = $1 AND ($2 = '' OR owner_user_id = $2)
ORDER BY observed_in_traffic DESC, approved_for_web DESC, id ASC`, versionID, owner)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]MobileEndpoint, 0)
	for rows.Next() {
		var ep MobileEndpoint
		var aid, tid sql.NullInt64
		if err := rows.Scan(
			&ep.ID, &ep.VersionID, &ep.AppID, &ep.OwnerUserID, &ep.URL, &ep.Scheme, &ep.Host, &ep.Path,
			&ep.SourceFile, &ep.SourceType, &ep.Classification, &ep.Confidence,
			&ep.ObservedInTraffic, &ep.ApprovedForWeb, &aid, &tid, &ep.CreatedAt,
		); err != nil {
			return nil, err
		}
		if aid.Valid {
			v := aid.Int64
			ep.SharedAssetID = &v
		}
		if tid.Valid {
			v := tid.Int64
			ep.SharedTaskID = &v
		}
		out = append(out, ep)
	}
	return out, rows.Err()
}

func (d *DB) MarkMobileEndpointShared(id int64, owner string, assetID, taskID *int64) error {
	var aid, tid sql.NullInt64
	if assetID != nil && *assetID > 0 {
		aid = sql.NullInt64{Int64: *assetID, Valid: true}
	}
	if taskID != nil && *taskID > 0 {
		tid = sql.NullInt64{Int64: *taskID, Valid: true}
	}
	_, err := d.Exec(`
UPDATE mobile_endpoints
SET approved_for_web = true,
    shared_asset_id = COALESCE($3, shared_asset_id),
    shared_task_id = COALESCE($4, shared_task_id)
WHERE id = $1 AND ($2 = '' OR owner_user_id = $2)`, id, owner, aid, tid)
	return err
}

func (d *DB) CreateMobileModification(m MobileModification) (*MobileModification, error) {
	var out MobileModification
	var pRaw, sRaw, dRaw []byte
	err := d.QueryRow(`
INSERT INTO mobile_modifications(
  version_id, app_id, owner_user_id, name, notes, patch_count, patches_json,
  rebuild_status, rebuild_log, output_apk_path, output_sha256, signed_apk_path, signed_sha256,
  signing_info_json, diff_summary_json, installed_device
) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
RETURNING id, version_id, app_id, owner_user_id, name, notes, patch_count, patches_json,
  rebuild_status, rebuild_log, output_apk_path, output_sha256, signed_apk_path, signed_sha256,
  signing_info_json, diff_summary_json, installed_device, created_at::text, updated_at::text`,
		m.VersionID, m.AppID, m.OwnerUserID, m.Name, m.Notes, m.PatchCount, []byte(jsonOrEmptyArr(m.PatchesJSON)),
		nonEmpty(m.RebuildStatus, "draft"), m.RebuildLog, m.OutputAPKPath, m.OutputSHA256,
		m.SignedAPKPath, m.SignedSHA256, []byte(jsonOrEmptyObj(m.SigningInfoJSON)),
		[]byte(jsonOrEmptyObj(m.DiffSummaryJSON)), m.InstalledDevice,
	).Scan(
		&out.ID, &out.VersionID, &out.AppID, &out.OwnerUserID, &out.Name, &out.Notes, &out.PatchCount, &pRaw,
		&out.RebuildStatus, &out.RebuildLog, &out.OutputAPKPath, &out.OutputSHA256,
		&out.SignedAPKPath, &out.SignedSHA256, &sRaw, &dRaw, &out.InstalledDevice, &out.CreatedAt, &out.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	out.PatchesJSON = jsonOrEmptyArr(pRaw)
	out.SigningInfoJSON = jsonOrEmptyObj(sRaw)
	out.DiffSummaryJSON = jsonOrEmptyObj(dRaw)
	return &out, nil
}

func (d *DB) ListMobileModifications(versionID int64, owner string) ([]MobileModification, error) {
	rows, err := d.Query(`
SELECT id, version_id, app_id, owner_user_id, name, notes, patch_count, patches_json,
  rebuild_status, rebuild_log, output_apk_path, output_sha256, signed_apk_path, signed_sha256,
  signing_info_json, diff_summary_json, installed_device, created_at::text, updated_at::text
FROM mobile_modifications
WHERE version_id = $1 AND ($2 = '' OR owner_user_id = $2)
ORDER BY created_at DESC, id DESC`, versionID, owner)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]MobileModification, 0)
	for rows.Next() {
		var m MobileModification
		var pRaw, sRaw, dRaw []byte
		if err := rows.Scan(
			&m.ID, &m.VersionID, &m.AppID, &m.OwnerUserID, &m.Name, &m.Notes, &m.PatchCount, &pRaw,
			&m.RebuildStatus, &m.RebuildLog, &m.OutputAPKPath, &m.OutputSHA256,
			&m.SignedAPKPath, &m.SignedSHA256, &sRaw, &dRaw, &m.InstalledDevice, &m.CreatedAt, &m.UpdatedAt,
		); err != nil {
			return nil, err
		}
		m.PatchesJSON = jsonOrEmptyArr(pRaw)
		m.SigningInfoJSON = jsonOrEmptyObj(sRaw)
		m.DiffSummaryJSON = jsonOrEmptyObj(dRaw)
		out = append(out, m)
	}
	return out, rows.Err()
}

func (d *DB) GetMobileModification(id int64, owner string) (*MobileModification, error) {
	var m MobileModification
	var pRaw, sRaw, dRaw []byte
	err := d.QueryRow(`
SELECT id, version_id, app_id, owner_user_id, name, notes, patch_count, patches_json,
  rebuild_status, rebuild_log, output_apk_path, output_sha256, signed_apk_path, signed_sha256,
  signing_info_json, diff_summary_json, installed_device, created_at::text, updated_at::text
FROM mobile_modifications
WHERE id = $1 AND ($2 = '' OR owner_user_id = $2)`, id, owner).Scan(
		&m.ID, &m.VersionID, &m.AppID, &m.OwnerUserID, &m.Name, &m.Notes, &m.PatchCount, &pRaw,
		&m.RebuildStatus, &m.RebuildLog, &m.OutputAPKPath, &m.OutputSHA256,
		&m.SignedAPKPath, &m.SignedSHA256, &sRaw, &dRaw, &m.InstalledDevice, &m.CreatedAt, &m.UpdatedAt,
	)
	if errorsIsNoRows(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	m.PatchesJSON = jsonOrEmptyArr(pRaw)
	m.SigningInfoJSON = jsonOrEmptyObj(sRaw)
	m.DiffSummaryJSON = jsonOrEmptyObj(dRaw)
	return &m, nil
}

func (d *DB) UpdateMobileModification(m MobileModification) error {
	_, err := d.Exec(`
UPDATE mobile_modifications
SET patch_count = $2,
    patches_json = $3,
    rebuild_status = $4,
    rebuild_log = $5,
    output_apk_path = $6,
    output_sha256 = $7,
    signed_apk_path = $8,
    signed_sha256 = $9,
    signing_info_json = $10,
    diff_summary_json = $11,
    installed_device = $12,
    updated_at = now()
WHERE id = $1`,
		m.ID, m.PatchCount, []byte(jsonOrEmptyArr(m.PatchesJSON)), m.RebuildStatus, m.RebuildLog,
		m.OutputAPKPath, m.OutputSHA256, m.SignedAPKPath, m.SignedSHA256,
		[]byte(jsonOrEmptyObj(m.SigningInfoJSON)), []byte(jsonOrEmptyObj(m.DiffSummaryJSON)), m.InstalledDevice,
	)
	return err
}

func (d *DB) LinkMobileFinding(versionID, appID int64, owner string, findingID int64, masvsID, cwe, component, endpoint, tool string, evidence json.RawMessage) error {
	_, err := d.Exec(`
INSERT INTO mobile_finding_links(version_id, app_id, owner_user_id, finding_id, masvs_id, cwe, component, endpoint, tool, evidence_json)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
ON CONFLICT (version_id, finding_id) DO UPDATE SET
  masvs_id = COALESCE(NULLIF(EXCLUDED.masvs_id,''), mobile_finding_links.masvs_id),
  cwe = COALESCE(NULLIF(EXCLUDED.cwe,''), mobile_finding_links.cwe),
  component = COALESCE(NULLIF(EXCLUDED.component,''), mobile_finding_links.component),
  endpoint = COALESCE(NULLIF(EXCLUDED.endpoint,''), mobile_finding_links.endpoint),
  evidence_json = COALESCE(NULLIF(EXCLUDED.evidence_json,'{}'::jsonb), mobile_finding_links.evidence_json)`,
		versionID, appID, owner, findingID, masvsID, cwe, component, endpoint, nonEmpty(tool, "static"), []byte(jsonOrEmptyObj(evidence)),
	)
	return err
}

func (d *DB) ListMobileFindingsByVersion(versionID int64, owner string) ([]MobileFindingLink, error) {
	rows, err := d.Query(`
SELECT fl.id, fl.version_id, fl.app_id, fl.finding_id,
  f.vuln_class, f.name, f.severity, f.status, f.summary,
  fl.masvs_id, fl.cwe, fl.component, fl.endpoint, fl.tool, fl.evidence_json, fl.created_at::text
FROM mobile_finding_links fl
JOIN findings f ON f.id = fl.finding_id
WHERE fl.version_id = $1 AND ($2 = '' OR fl.owner_user_id = $2)
ORDER BY CASE f.severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 WHEN 'low' THEN 4 ELSE 5 END, fl.id DESC`,
		versionID, owner)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]MobileFindingLink, 0)
	for rows.Next() {
		var item MobileFindingLink
		var eRaw []byte
		if err := rows.Scan(
			&item.ID, &item.VersionID, &item.AppID, &item.FindingID,
			&item.VulnClass, &item.Name, &item.Severity, &item.Status, &item.Summary,
			&item.MASVSID, &item.CWE, &item.Component, &item.Endpoint, &item.Tool, &eRaw, &item.CreatedAt,
		); err != nil {
			return nil, err
		}
		item.EvidenceJSON = jsonOrEmptyObj(eRaw)
		out = append(out, item)
	}
	return out, rows.Err()
}

func (d *DB) UpsertMobileDeviceSession(ds MobileDeviceSession) (*MobileDeviceSession, error) {
	var out MobileDeviceSession
	var aid sql.NullInt64
	if ds.ActiveVersionID != nil && *ds.ActiveVersionID > 0 {
		aid = sql.NullInt64{Int64: *ds.ActiveVersionID, Valid: true}
	}
	err := d.QueryRow(`
INSERT INTO mobile_device_sessions(owner_user_id, device_serial, device_model, android_version, abi, is_rooted, profile_type, proxy_host, proxy_port, frida_available, active_version_id, notes)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
ON CONFLICT (owner_user_id, device_serial) DO UPDATE SET
  device_model = COALESCE(NULLIF(EXCLUDED.device_model,''), mobile_device_sessions.device_model),
  android_version = COALESCE(NULLIF(EXCLUDED.android_version,''), mobile_device_sessions.android_version),
  abi = COALESCE(NULLIF(EXCLUDED.abi,''), mobile_device_sessions.abi),
  is_rooted = EXCLUDED.is_rooted,
  profile_type = COALESCE(NULLIF(EXCLUDED.profile_type,''), mobile_device_sessions.profile_type),
  proxy_host = EXCLUDED.proxy_host,
  proxy_port = EXCLUDED.proxy_port,
  frida_available = EXCLUDED.frida_available,
  active_version_id = COALESCE(EXCLUDED.active_version_id, mobile_device_sessions.active_version_id),
  notes = COALESCE(NULLIF(EXCLUDED.notes,''), mobile_device_sessions.notes),
  updated_at = now()
RETURNING id, owner_user_id, device_serial, device_model, android_version, abi, is_rooted, profile_type, proxy_host, proxy_port, frida_available, active_version_id, notes, created_at::text, updated_at::text`,
		ds.OwnerUserID, ds.DeviceSerial, ds.DeviceModel, ds.AndroidVersion, ds.ABI, ds.IsRooted,
		nonEmpty(ds.ProfileType, "non_rooted"), ds.ProxyHost, ds.ProxyPort, ds.FridaAvailable, aid, ds.Notes,
	).Scan(
		&out.ID, &out.OwnerUserID, &out.DeviceSerial, &out.DeviceModel, &out.AndroidVersion, &out.ABI,
		&out.IsRooted, &out.ProfileType, &out.ProxyHost, &out.ProxyPort, &out.FridaAvailable, &aid, &out.Notes, &out.CreatedAt, &out.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	if aid.Valid {
		v := aid.Int64
		out.ActiveVersionID = &v
	}
	return &out, nil
}

func (d *DB) ListMobileDeviceSessions(owner string) ([]MobileDeviceSession, error) {
	rows, err := d.Query(`
SELECT id, owner_user_id, device_serial, device_model, android_version, abi, is_rooted, profile_type,
  proxy_host, proxy_port, frida_available, active_version_id, notes, created_at::text, updated_at::text
FROM mobile_device_sessions
WHERE ($1 = '' OR owner_user_id = $1)
ORDER BY updated_at DESC, id DESC`, owner)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]MobileDeviceSession, 0)
	for rows.Next() {
		var ds MobileDeviceSession
		var aid sql.NullInt64
		if err := rows.Scan(
			&ds.ID, &ds.OwnerUserID, &ds.DeviceSerial, &ds.DeviceModel, &ds.AndroidVersion, &ds.ABI,
			&ds.IsRooted, &ds.ProfileType, &ds.ProxyHost, &ds.ProxyPort, &ds.FridaAvailable, &aid, &ds.Notes, &ds.CreatedAt, &ds.UpdatedAt,
		); err != nil {
			return nil, err
		}
		if aid.Valid {
			v := aid.Int64
			ds.ActiveVersionID = &v
		}
		out = append(out, ds)
	}
	return out, rows.Err()
}

func errorsIsNoRows(err error) bool {
	return err == sql.ErrNoRows
}

func nonEmpty(v, fallback string) string {
	if strings.TrimSpace(v) != "" {
		return v
	}
	return fallback
}
