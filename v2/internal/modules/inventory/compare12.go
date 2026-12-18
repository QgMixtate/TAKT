package inventory

import (
	"bytes"
	"context"
	"encoding/json"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/QgMixtate/surveyscan/v2/contracts"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
)

// Итоговый макет 28 «Сравнение дат»: по каждому источнику хоста — его последнее наблюдение (профиль 1.2) не позже
// даты «Было» против последнего сейчас. Раздел сравнивается, только если источник собрал его в обоих наблюдениях:
// запись появилась — «добавлено», пропала — «удалено», поле записи поменялось — «изменено».

type Change12 struct {
	Kind    string          `json:"kind"` // added|changed|removed
	Section string          `json:"section"`
	Record  string          `json:"record"`
	Label   string          `json:"label"`
	Field   string          `json:"field"`
	Before  json.RawMessage `json:"before"`
	After   json.RawMessage `json:"after"`
	At      time.Time       `json:"at"`
	Source  string          `json:"source_id"`
}

type obs12 struct {
	o      contracts.Observation
	source string
}

func (Store) Compare12(ctx context.Context, tx pgx.Tx, tenant, asset string, from time.Time) ([]Change12, error) {
	out := []Change12{}
	if !identifier.Valid(asset) {
		return out, domain.Invalid
	}
	load := func(rows pgx.Rows, e error) (map[string]obs12, error) {
		if e != nil {
			return nil, e
		}
		defer rows.Close()
		m := map[string]obs12{}
		for rows.Next() {
			var raw []byte
			var src string
			if e = rows.Scan(&src, &raw); e != nil {
				return nil, e
			}
			var o contracts.Observation
			if json.Unmarshal(raw, &o) != nil || o.Version.Minor != 2 {
				continue
			}
			m[src] = obs12{o, src}
		}
		return m, rows.Err()
	}
	before, e := load(tx.Query(ctx, `SELECT DISTINCT ON (o.source_id) o.source_id::text,o.payload FROM assets.observation_links l
JOIN inventory.observations o ON o.tenant_id=l.tenant_id AND o.observation_id=l.observation_id
WHERE l.tenant_id=$1 AND l.asset_uid=$2 AND l.valid_to IS NULL AND o.collected_at<$3 ORDER BY o.source_id,o.collected_at DESC,o.source_sequence::numeric DESC`, tenant, asset, from))
	if e != nil {
		return nil, e
	}
	after, e := load(tx.Query(ctx, `SELECT DISTINCT ON (o.source_id) o.source_id::text,o.payload FROM assets.observation_links l
JOIN inventory.observations o ON o.tenant_id=l.tenant_id AND o.observation_id=l.observation_id
WHERE l.tenant_id=$1 AND l.asset_uid=$2 AND l.valid_to IS NULL ORDER BY o.source_id,o.collected_at DESC,o.source_sequence::numeric DESC`, tenant, asset))
	if e != nil {
		return nil, e
	}
	label := func(fields map[string]json.RawMessage) string {
		for _, k := range []string{"name", "display_name", "interface", "local_port", "destination", "kind"} {
			if v, ok := fields[k]; ok {
				var s string
				if json.Unmarshal(v, &s) == nil && s != "" {
					return s
				}
				return string(v)
			}
		}
		return ""
	}
	for src, b := range after {
		a, ok := before[src]
		if !ok || a.o.ID == b.o.ID {
			continue
		}
		ra, e1 := splitRecords12(a.o, false)
		rb, e2 := splitRecords12(b.o, false)
		if e1 != nil || e2 != nil {
			continue
		}
		collected := map[string]bool{}
		for _, s := range a.o.Sections {
			if s.Status == "partial" {
				collected[s.Name] = true
			}
		}
		for _, s := range b.o.Sections {
			if s.Status != "partial" || !collected[s.Name] {
				continue
			}
			old := map[string]record12{}
			for _, r := range ra[s.Name] {
				if !transient12(s.Name, r.fields) {
					old[r.key] = r
				}
			}
			seen := map[string]bool{}
			for _, r := range rb[s.Name] {
				if transient12(s.Name, r.fields) {
					continue
				}
				seen[r.key] = true
				p, had := old[r.key]
				if !had {
					out = append(out, Change12{Kind: "added", Section: s.Name, Record: r.key, Label: label(r.fields), After: pick(r.fields), At: s.CollectedAt, Source: src})
					continue
				}
				names := []string{}
				for f := range r.fields {
					names = append(names, f)
				}
				for f := range p.fields {
					if _, ok := r.fields[f]; !ok {
						names = append(names, f)
					}
				}
				sort.Strings(names)
				for _, f := range names {
					if f == "last" || f == "days" || f == "bytes_free" || f == "free_bytes" || f == "used_bytes" {
						continue // меняются при каждом сборе — не изменения конфигурации
					}
					if !bytes.Equal(p.fields[f], r.fields[f]) {
						out = append(out, Change12{Kind: "changed", Section: s.Name, Record: r.key, Label: label(r.fields), Field: f, Before: nz(p.fields[f]), After: nz(r.fields[f]), At: s.CollectedAt, Source: src})
					}
				}
			}
			for k, r := range old {
				if !seen[k] {
					out = append(out, Change12{Kind: "removed", Section: s.Name, Record: k, Label: label(r.fields), Before: pick(r.fields), At: s.CollectedAt, Source: src})
				}
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if !out[i].At.Equal(out[j].At) {
			return out[i].At.After(out[j].At)
		}
		return out[i].Section+out[i].Label+out[i].Field < out[j].Section+out[j].Label+out[j].Field
	})
	if len(out) > 2000 {
		out = out[:2000]
	}
	return out, nil
}

// transient12 — №182: TCP-соединения в любом состоянии, кроме LISTEN (ESTABLISHED, TIME_WAIT…), живут секунды и
// меняют локальный порт при каждом сборе — в сравнении дат это шум, а не изменение конфигурации; прослушиваемые
// порты, UDP и маршруты сравниваются.
func transient12(section string, fields map[string]json.RawMessage) bool {
	if section != "routes_ports" {
		return false
	}
	var state string
	if json.Unmarshal(fields["state"], &state) != nil || state == "" {
		return false
	}
	if !strings.EqualFold(state, "LISTEN") {
		return true
	}
	// №200: прослушивание на эфемерном порту (32768+: динамические диапазоны Linux и Windows) открывают
	// процессы на время работы, при каждом сборе на новом порту — это не изменение конфигурации.
	var port int
	return json.Unmarshal(fields["local_port"], &port) == nil && port >= 32768
}

// pick — краткое значение записи для «было/стало»: версия, состояние или адрес.
func pick(fields map[string]json.RawMessage) json.RawMessage {
	for _, k := range []string{"version", "state", "status", "enabled", "addresses", "group"} {
		if v, ok := fields[k]; ok {
			return v
		}
	}
	return json.RawMessage("null")
}

func nz(v json.RawMessage) json.RawMessage {
	if len(v) == 0 {
		return json.RawMessage("null")
	}
	return v
}
