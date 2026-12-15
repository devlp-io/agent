package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

type FindingMonitorItem struct {
	ID        int64          `json:"id"`
	FindingID int64          `json:"finding_id"`
	ItemType  string         `json:"item_type"` // image | account | token | bucket | url | curl | record
	Label     string         `json:"label"`
	Data      map[string]any `json:"data"`
	Source    string         `json:"source"` // agent | operator
	CreatedBy string         `json:"created_by"`
	CreatedAt time.Time      `json:"created_at"`
	UpdatedAt time.Time      `json:"updated_at"`
}

func ValidMonitorItemType(t string) bool {
	switch strings.ToLower(strings.TrimSpace(t)) {
	case "image", "account", "token", "bucket", "url", "curl", "record":
		return true
	default:
		return false
	}
}

func (d *DB) ListFindingMonitorItems(ctx context.Context, findingID int64) ([]FindingMonitorItem, error) {
	rows, err := d.QueryContext(ctx, `
		SELECT id, finding_id, item_type, label, data, source, created_by, created_at, updated_at
		FROM finding_monitor_items
		WHERE finding_id = $1
		ORDER BY id ASC`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []FindingMonitorItem
	for rows.Next() {
		var it FindingMonitorItem
		var rawData []byte
		if err := rows.Scan(&it.ID, &it.FindingID, &it.ItemType, &it.Label, &rawData, &it.Source, &it.CreatedBy, &it.CreatedAt, &it.UpdatedAt); err != nil {
			return nil, err
		}
		it.Data = map[string]any{}
		if len(rawData) > 0 {
			_ = json.Unmarshal(rawData, &it.Data)
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

func (d *DB) AddFindingMonitorItem(ctx context.Context, findingID int64, itemType, label string, data map[string]any, source, createdBy string) (*FindingMonitorItem, error) {
	itemType = strings.ToLower(strings.TrimSpace(itemType))
	if !ValidMonitorItemType(itemType) {
		return nil, errors.New("invalid monitor item_type (expected image|account|token|bucket|url|curl|record)")
	}
	if data == nil {
		data = map[string]any{}
	}
	if strings.TrimSpace(source) == "" {
		source = "agent"
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return nil, err
	}
	var it FindingMonitorItem
	var rawOut []byte
	err = d.QueryRowContext(ctx, `
		INSERT INTO finding_monitor_items (finding_id, item_type, label, data, source, created_by)
		VALUES ($1, $2, $3, $4, $5, $6)
		RETURNING id, finding_id, item_type, label, data, source, created_by, created_at, updated_at`,
		findingID, itemType, strings.TrimSpace(label), raw, strings.TrimSpace(source), strings.TrimSpace(createdBy),
	).Scan(&it.ID, &it.FindingID, &it.ItemType, &it.Label, &rawOut, &it.Source, &it.CreatedBy, &it.CreatedAt, &it.UpdatedAt)
	if err != nil {
		return nil, err
	}
	it.Data = map[string]any{}
	if len(rawOut) > 0 {
		_ = json.Unmarshal(rawOut, &it.Data)
	}
	return &it, nil
}

func (d *DB) UpdateFindingMonitorItem(ctx context.Context, findingID, itemID int64, label *string, data map[string]any) (*FindingMonitorItem, error) {
	var curLabel string
	var curRaw []byte
	err := d.QueryRowContext(ctx, `SELECT label, data FROM finding_monitor_items WHERE id=$1 AND finding_id=$2`, itemID, findingID).
		Scan(&curLabel, &curRaw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	nextLabel := curLabel
	if label != nil {
		nextLabel = strings.TrimSpace(*label)
	}
	merged := map[string]any{}
	if len(curRaw) > 0 {
		_ = json.Unmarshal(curRaw, &merged)
	}
	for k, v := range data {
		merged[k] = v
	}
	raw, err := json.Marshal(merged)
	if err != nil {
		return nil, err
	}
	var it FindingMonitorItem
	var rawOut []byte
	err = d.QueryRowContext(ctx, `
		UPDATE finding_monitor_items
		SET label=$1, data=$2, updated_at=now()
		WHERE id=$3 AND finding_id=$4
		RETURNING id, finding_id, item_type, label, data, source, created_by, created_at, updated_at`,
		nextLabel, raw, itemID, findingID,
	).Scan(&it.ID, &it.FindingID, &it.ItemType, &it.Label, &rawOut, &it.Source, &it.CreatedBy, &it.CreatedAt, &it.UpdatedAt)
	if err != nil {
		return nil, err
	}
	it.Data = map[string]any{}
	if len(rawOut) > 0 {
		_ = json.Unmarshal(rawOut, &it.Data)
	}
	return &it, nil
}

func (d *DB) DeleteFindingMonitorItem(ctx context.Context, findingID, itemID int64) (bool, error) {
	res, err := d.ExecContext(ctx, `DELETE FROM finding_monitor_items WHERE id=$1 AND finding_id=$2`, itemID, findingID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}
