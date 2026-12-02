package monitoring

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
)

// Store — модуль monitoring (C55.02): пороги, нарушения, тревоги. Пишет только в схему monitoring.
type Store struct{}

// Метрики порогов. service_down и unreachable — состояния (значение 1 — нарушение), задаётся только «дольше N мин».
var Metrics = []string{"cpu_pct", "memory_pct", "disk_used_pct", "service_down", "unreachable"}

var stateMetric = map[string]bool{"service_down": true, "unreachable": true}

// Threshold — правило порога. BuiltIn — встроенное значение по умолчанию (строки в БД нет).
type Threshold struct {
	RuleID      *string  `json:"rule_id"`
	Metric      string   `json:"metric"`
	ScopeKind   string   `json:"scope_kind"`
	ScopeID     *string  `json:"scope_id"`
	ScopeName   *string  `json:"scope_name"`
	Warn        *float64 `json:"warn_value"`
	WarnMinutes int      `json:"warn_minutes"`
	Crit        *float64 `json:"crit_value"`
	CritMinutes int      `json:"crit_minutes"`
	BuiltIn     bool     `json:"built_in"`
	Revision    *string  `json:"revision"`
}

func f(v float64) *float64 { return &v }

// Defaults — пороги по умолчанию (макет 19): ЦП 80/90 % 15 мин; память 90 % / 95 % 10 мин; диск 85/95 %;
// служба из эталона остановлена 3 мин; нет ответа 3 мин.
var Defaults = map[string]Threshold{
	"cpu_pct":       {Metric: "cpu_pct", ScopeKind: "default", Warn: f(80), WarnMinutes: 15, Crit: f(90), CritMinutes: 15, BuiltIn: true},
	"memory_pct":    {Metric: "memory_pct", ScopeKind: "default", Warn: f(90), Crit: f(95), CritMinutes: 10, BuiltIn: true},
	"disk_used_pct": {Metric: "disk_used_pct", ScopeKind: "default", Warn: f(85), Crit: f(95), BuiltIn: true},
	"service_down":  {Metric: "service_down", ScopeKind: "default", Crit: f(1), CritMinutes: 3, BuiltIn: true},
	"unreachable":   {Metric: "unreachable", ScopeKind: "default", Crit: f(1), CritMinutes: 3, BuiltIn: true},
}

var metricTitle = map[string]string{"cpu_pct": "ЦП", "memory_pct": "Память", "disk_used_pct": "Диск", "service_down": "Служба остановлена", "unreachable": "Нет ответа"}

// Rule — текст правила для тревоги: «ЦП > 90 % дольше 15 мин».
func Rule(t Threshold, severity string) string {
	v, m := t.Warn, t.WarnMinutes
	if severity == "crit" {
		v, m = t.Crit, t.CritMinutes
	}
	s := metricTitle[t.Metric]
	if !stateMetric[t.Metric] && v != nil {
		s += " > " + strconv.FormatFloat(*v, 'f', -1, 64) + " %"
	}
	if m > 0 {
		s += fmt.Sprintf(" дольше %d мин", m)
	}
	return s
}

func validThreshold(t Threshold) bool {
	if !valid(t.Metric) || t.WarnMinutes < 0 || t.WarnMinutes > 1440 || t.CritMinutes < 0 || t.CritMinutes > 1440 {
		return false
	}
	for _, v := range []*float64{t.Warn, t.Crit} {
		if v != nil && (*v < 0 || *v > 100 || math.IsNaN(*v)) {
			return false
		}
	}
	if t.Warn == nil && t.Crit == nil || t.Warn != nil && t.Crit != nil && *t.Warn > *t.Crit {
		return false
	}
	if stateMetric[t.Metric] && (t.Warn != nil || t.Crit == nil || *t.Crit != 1) {
		return false
	}
	switch t.ScopeKind {
	case "default":
		return t.ScopeID == nil
	case "component", "label":
		return t.ScopeID != nil && identifier.Valid(*t.ScopeID)
	}
	return false
}

func valid(metric string) bool {
	for _, m := range Metrics {
		if m == metric {
			return true
		}
	}
	return false
}

func scanThreshold(r pgx.Row) (Threshold, error) {
	var t Threshold
	e := r.Scan(&t.RuleID, &t.Metric, &t.ScopeKind, &t.ScopeID, &t.ScopeName, &t.Warn, &t.WarnMinutes, &t.Crit, &t.CritMinutes, &t.Revision)
	return t, e
}

// Thresholds — действующие пороги: по умолчанию (строка БД или встроенный) и переопределения на компонент/метку.
func (Store) Thresholds(ctx context.Context, tx pgx.Tx, tenant string) ([]Threshold, error) {
	rows, e := tx.Query(ctx, `SELECT t.rule_id::text,t.metric,t.scope_kind,t.scope_id::text,
 CASE t.scope_kind WHEN 'component' THEN (SELECT c.name FROM cmdb.components c WHERE c.tenant_id=t.tenant_id AND c.component_id=t.scope_id)
  WHEN 'label' THEN (SELECT l.name FROM cmdb.labels l WHERE l.tenant_id=t.tenant_id AND l.label_id=t.scope_id) END,
 t.warn_value,t.warn_minutes,t.crit_value,t.crit_minutes,t.revision::text FROM monitoring.thresholds t WHERE t.tenant_id=$1 AND t.retired_at IS NULL
ORDER BY array_position(ARRAY['cpu_pct','memory_pct','disk_used_pct','service_down','unreachable'],t.metric),t.scope_kind<>'default',t.scope_kind,t.scope_id`, tenant)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	stored := []Threshold{}
	have := map[string]bool{}
	for rows.Next() {
		t, e := scanThreshold(rows)
		if e != nil {
			return nil, e
		}
		if t.ScopeKind == "default" {
			have[t.Metric] = true
		}
		stored = append(stored, t)
	}
	if e = rows.Err(); e != nil {
		return nil, e
	}
	out := []Threshold{}
	for _, m := range Metrics {
		if !have[m] {
			out = append(out, Defaults[m])
		}
		for _, t := range stored {
			if t.Metric == m {
				out = append(out, t)
			}
		}
	}
	return out, nil
}

// SaveThreshold — задать порог (по умолчанию или переопределение); повтор для той же области заменяет значения.
func (Store) SaveThreshold(ctx context.Context, tx pgx.Tx, tenant, actor string, t Threshold) (Threshold, error) {
	if !validThreshold(t) {
		return t, domain.Invalid
	}
	if t.ScopeKind != "default" {
		var ok bool
		e := tx.QueryRow(ctx, `SELECT CASE $3 WHEN 'component' THEN EXISTS(SELECT 1 FROM cmdb.components WHERE tenant_id=$1 AND component_id=$2 AND retired_at IS NULL)
 ELSE EXISTS(SELECT 1 FROM cmdb.labels WHERE tenant_id=$1 AND label_id=$2 AND retired_at IS NULL) END`, tenant, *t.ScopeID, t.ScopeKind).Scan(&ok)
		if e != nil {
			return t, e
		}
		if !ok {
			return t, domain.NotFound
		}
	}
	var id string
	e := tx.QueryRow(ctx, `UPDATE monitoring.thresholds SET warn_value=$5,warn_minutes=$6,crit_value=$7,crit_minutes=$8,updated_by=$9,updated_at=now(),revision=revision+1
WHERE tenant_id=$1 AND metric=$2 AND scope_kind=$3 AND scope_id IS NOT DISTINCT FROM $4::uuid AND retired_at IS NULL RETURNING rule_id::text`,
		tenant, t.Metric, t.ScopeKind, t.ScopeID, t.Warn, t.WarnMinutes, t.Crit, t.CritMinutes, actor).Scan(&id)
	if errors.Is(e, pgx.ErrNoRows) {
		id = identifier.New()
		_, e = tx.Exec(ctx, `INSERT INTO monitoring.thresholds(tenant_id,rule_id,metric,scope_kind,scope_id,warn_value,warn_minutes,crit_value,crit_minutes,updated_by)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, tenant, id, t.Metric, t.ScopeKind, t.ScopeID, t.Warn, t.WarnMinutes, t.Crit, t.CritMinutes, actor)
	}
	if e != nil {
		return t, e
	}
	return scanThreshold(tx.QueryRow(ctx, `SELECT t.rule_id::text,t.metric,t.scope_kind,t.scope_id::text,
 CASE t.scope_kind WHEN 'component' THEN (SELECT c.name FROM cmdb.components c WHERE c.tenant_id=t.tenant_id AND c.component_id=t.scope_id)
  WHEN 'label' THEN (SELECT l.name FROM cmdb.labels l WHERE l.tenant_id=t.tenant_id AND l.label_id=t.scope_id) END,
 t.warn_value,t.warn_minutes,t.crit_value,t.crit_minutes,t.revision::text FROM monitoring.thresholds t WHERE t.tenant_id=$1 AND t.rule_id=$2`, tenant, id))
}

// RetireThreshold — убрать переопределение (или вернуть порог по умолчанию к встроенному).
func (Store) RetireThreshold(ctx context.Context, tx pgx.Tx, tenant, rule string) error {
	if !identifier.Valid(rule) {
		return domain.NotFound
	}
	tag, e := tx.Exec(ctx, `UPDATE monitoring.thresholds SET retired_at=now(),revision=revision+1 WHERE tenant_id=$1 AND rule_id=$2 AND retired_at IS NULL`, tenant, rule)
	if e == nil && tag.RowsAffected() == 0 {
		return domain.NotFound
	}
	return e
}

// Effective — пороги хоста: переопределение компонента хоста, иначе метки (хоста, его компонентов и систем), иначе по
// умолчанию. Несколько переопределений одного уровня — берётся строже (меньший порог аварии).
func (Store) Effective(ctx context.Context, tx pgx.Tx, tenant, asset string) (map[string]Threshold, error) {
	out := map[string]Threshold{}
	for k, v := range Defaults {
		out[k] = v
	}
	rows, e := tx.Query(ctx, `WITH comps AS (SELECT b.component_id FROM cmdb.bindings b WHERE b.tenant_id=$1 AND b.asset_uid=$2 AND b.status='active' AND b.valid_to IS NULL),
systems AS (SELECT e.service_uid FROM comps c JOIN cmdb.components k ON k.tenant_id=$1 AND k.component_id=c.component_id JOIN cmdb.environments e ON e.tenant_id=$1 AND e.environment_id=k.environment_id),
labels AS (SELECT l.label_id FROM cmdb.label_links l WHERE l.tenant_id=$1 AND ((l.object_kind='host' AND l.object_id=$2)
 OR (l.object_kind='component' AND l.object_id IN (SELECT component_id FROM comps)) OR (l.object_kind='system' AND l.object_id IN (SELECT service_uid FROM systems))))
SELECT t.rule_id::text,t.metric,t.scope_kind,t.scope_id::text,
 CASE t.scope_kind WHEN 'component' THEN (SELECT c.name FROM cmdb.components c WHERE c.tenant_id=t.tenant_id AND c.component_id=t.scope_id)
  WHEN 'label' THEN (SELECT l.name FROM cmdb.labels l WHERE l.tenant_id=t.tenant_id AND l.label_id=t.scope_id) END,
 t.warn_value,t.warn_minutes,t.crit_value,t.crit_minutes,t.revision::text FROM monitoring.thresholds t WHERE t.tenant_id=$1 AND t.retired_at IS NULL AND (t.scope_kind='default'
 OR (t.scope_kind='component' AND t.scope_id IN (SELECT component_id FROM comps)) OR (t.scope_kind='label' AND t.scope_id IN (SELECT label_id FROM labels)))`, tenant, asset)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	rank := map[string]int{"default": 0, "label": 1, "component": 2}
	level := map[string]int{}
	for rows.Next() {
		t, e := scanThreshold(rows)
		if e != nil {
			return nil, e
		}
		cur, seen := level[t.Metric]
		switch {
		case !seen || rank[t.ScopeKind] > cur:
			out[t.Metric], level[t.Metric] = t, rank[t.ScopeKind]
		case rank[t.ScopeKind] == cur && stricter(t, out[t.Metric]):
			out[t.Metric] = t
		}
	}
	return out, rows.Err()
}

func stricter(a, b Threshold) bool {
	lo := func(t Threshold) float64 {
		if t.Crit != nil {
			return *t.Crit
		}
		return *t.Warn
	}
	return lo(a) < lo(b)
}

// Settings — правило «тревога → инцидент» (макет 19).
type Settings struct {
	IncidentEnabled bool   `json:"incident_enabled"`
	MinCriticality  string `json:"incident_min_criticality"`
	HoldMinutes     int    `json:"incident_hold_minutes"`
	Impact          int    `json:"incident_impact"`
	Urgency         int    `json:"incident_urgency"`
	// C55.02 ч. 3: доступность ping/TCP с collector — для хостов систем с критичностью не ниже ProbeMinCriticality
	ProbeEnabled        bool    `json:"probe_enabled"`
	ProbeMinCriticality string  `json:"probe_min_criticality"`
	Revision            *string `json:"revision"`
}

var DefaultSettings = Settings{IncidentEnabled: true, MinCriticality: "high", HoldMinutes: 5, Impact: 2, Urgency: 1, ProbeEnabled: true, ProbeMinCriticality: "medium"}

func (Store) Settings(ctx context.Context, tx pgx.Tx, tenant string) (Settings, error) {
	s := DefaultSettings
	e := tx.QueryRow(ctx, `SELECT incident_enabled,incident_min_criticality,incident_hold_minutes,incident_impact,incident_urgency,probe_enabled,probe_min_criticality,revision::text FROM monitoring.settings WHERE tenant_id=$1`, tenant).
		Scan(&s.IncidentEnabled, &s.MinCriticality, &s.HoldMinutes, &s.Impact, &s.Urgency, &s.ProbeEnabled, &s.ProbeMinCriticality, &s.Revision)
	if errors.Is(e, pgx.ErrNoRows) {
		return DefaultSettings, nil
	}
	return s, e
}

func (st Store) SaveSettings(ctx context.Context, tx pgx.Tx, tenant, actor string, s Settings) (Settings, error) {
	if s.MinCriticality != "medium" && s.MinCriticality != "high" && s.MinCriticality != "critical" || s.HoldMinutes < 0 || s.HoldMinutes > 1440 ||
		s.Impact < 1 || s.Impact > 3 || s.Urgency < 1 || s.Urgency > 3 || !map[string]bool{"any": true, "low": true, "medium": true, "high": true, "critical": true}[s.ProbeMinCriticality] {
		return s, domain.Invalid
	}
	_, e := tx.Exec(ctx, `INSERT INTO monitoring.settings(tenant_id,incident_enabled,incident_min_criticality,incident_hold_minutes,incident_impact,incident_urgency,probe_enabled,probe_min_criticality,updated_by)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT (tenant_id) DO UPDATE SET incident_enabled=EXCLUDED.incident_enabled,incident_min_criticality=EXCLUDED.incident_min_criticality,
incident_hold_minutes=EXCLUDED.incident_hold_minutes,incident_impact=EXCLUDED.incident_impact,incident_urgency=EXCLUDED.incident_urgency,probe_enabled=EXCLUDED.probe_enabled,
probe_min_criticality=EXCLUDED.probe_min_criticality,updated_by=EXCLUDED.updated_by,updated_at=now(),revision=monitoring.settings.revision+1`, tenant, s.IncidentEnabled, s.MinCriticality, s.HoldMinutes, s.Impact, s.Urgency, s.ProbeEnabled, s.ProbeMinCriticality, actor)
	if e != nil {
		return s, e
	}
	return st.Settings(ctx, tx, tenant)
}

var _ = time.Now
