package monitoring

import (
	"context"
	"strings"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"

	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
)

// IncidentRule — правило «тревога → инцидент» (№268). Правила проверяются сверху вниз, тревогу берёт первое сработавшее.
type IncidentRule struct {
	ID                string         `json:"rule_id"` // пусто — новое правило
	Name              string         `json:"name"`
	Enabled           bool           `json:"enabled"`
	Severity          string         `json:"severity"` // crit — только аварии, warn — предупреждения и аварии
	Metrics           []string       `json:"metrics"`  // пусто — любые
	MinCriticality    string         `json:"min_criticality"`
	Objects           []WindowObject `json:"objects"` // пусто — все хосты
	HoldMinutes       int            `json:"hold_minutes"`
	Impact            int            `json:"impact"`
	Urgency           int            `json:"urgency"`
	MergeMinutes      int            `json:"merge_minutes"` // 0 — на каждую тревогу свой инцидент
	DuringMaintenance bool           `json:"during_maintenance"`
	OnClose           string         `json:"on_close"` // none | comment | resolve
	Assignee          string         `json:"assignee"` // none | system | subject
	SubjectID         *string        `json:"subject_id"`
	SubjectName       *string        `json:"subject_name"`
	Incidents30d      int            `json:"incidents_30d"`
	Revision          *string        `json:"revision"`
}

// defaultRuleID — встроенное правило: действует, пока организация не сохранила свои; тот же id даёт миграция 0111.
const defaultRuleID = "00000000-0000-4000-8000-0000000000c5"

const incidentRulesMax = 100

func defaultRule() IncidentRule {
	return IncidentRule{ID: defaultRuleID, Name: "Критичные системы", Enabled: true, Severity: "crit", Metrics: []string{}, MinCriticality: "high", Objects: []WindowObject{},
		HoldMinutes: 5, Impact: 2, Urgency: 1, MergeMinutes: 60, OnClose: "comment", Assignee: "none"}
}

// IncidentRules — действующие правила по порядку.
func (Store) IncidentRules(ctx context.Context, tx pgx.Tx, tenant string) ([]IncidentRule, error) {
	var any bool
	if e := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM monitoring.incident_rules WHERE tenant_id=$1)", tenant).Scan(&any); e != nil {
		return nil, e
	}
	if !any {
		return []IncidentRule{defaultRule()}, nil
	}
	rows, e := tx.Query(ctx, `SELECT r.rule_id::text,r.name,r.enabled,r.severity,r.metrics,r.min_criticality,r.hold_minutes,r.impact,r.urgency,r.merge_minutes,r.during_maintenance,r.on_close,r.assignee,r.subject_id::text,
 (SELECT s.name FROM responsibility.subjects s WHERE s.tenant_id=r.tenant_id AND s.subject_id=r.subject_id),
 (SELECT count(DISTINCT a.incident_id) FROM monitoring.alarms a WHERE a.tenant_id=r.tenant_id AND a.incident_rule_id=r.rule_id AND a.opened_at>now()-interval '30 days')::int,r.revision::text,
 COALESCE((SELECT jsonb_agg(jsonb_build_object('kind',o.object_kind,'id',o.object_id::text,'name',o.name) ORDER BY o.object_kind,o.name) FROM monitoring.incident_rule_objects o WHERE o.tenant_id=r.tenant_id AND o.rule_id=r.rule_id),'[]')
FROM monitoring.incident_rules r WHERE r.tenant_id=$1 AND r.retired_at IS NULL ORDER BY r.position,r.rule_id`, tenant)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []IncidentRule{}
	for rows.Next() {
		var r IncidentRule
		if e = rows.Scan(&r.ID, &r.Name, &r.Enabled, &r.Severity, &r.Metrics, &r.MinCriticality, &r.HoldMinutes, &r.Impact, &r.Urgency, &r.MergeMinutes, &r.DuringMaintenance, &r.OnClose, &r.Assignee,
			&r.SubjectID, &r.SubjectName, &r.Incidents30d, &r.Revision, &r.Objects); e != nil {
			return nil, e
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func validRule(r IncidentRule) bool {
	for _, x := range r.Name {
		if unicode.IsControl(x) {
			return false
		}
	}
	if n := len([]rune(r.Name)); n < 1 || n > 128 || r.Severity != "warn" && r.Severity != "crit" || !map[string]bool{"any": true, "low": true, "medium": true, "high": true, "critical": true}[r.MinCriticality] ||
		r.HoldMinutes < 0 || r.HoldMinutes > 1440 || r.MergeMinutes < 0 || r.MergeMinutes > 10080 || r.Impact < 1 || r.Impact > 3 || r.Urgency < 1 || r.Urgency > 3 ||
		!map[string]bool{"none": true, "comment": true, "resolve": true}[r.OnClose] || !map[string]bool{"none": true, "system": true, "subject": true}[r.Assignee] ||
		(r.Assignee == "subject") != (r.SubjectID != nil) || r.SubjectID != nil && !identifier.Valid(*r.SubjectID) || len(r.Metrics) > len(Metrics) {
		return false
	}
	for _, m := range r.Metrics {
		if !valid(m) {
			return false
		}
	}
	return validObjects(r.Objects, 0)
}

// storeDefaultRule — первая правка организации: встроенное правило становится обычной строкой, чтобы не исчезнуть молча.
func storeDefaultRule(ctx context.Context, tx pgx.Tx, tenant, actor string) error {
	d := defaultRule()
	_, e := tx.Exec(ctx, `INSERT INTO monitoring.incident_rules(tenant_id,rule_id,name,position,enabled,min_criticality,hold_minutes,impact,urgency,updated_by)
SELECT $1,$2,$3,1,$4,$5,$6,$7,$8,$9 WHERE NOT EXISTS(SELECT 1 FROM monitoring.incident_rules WHERE tenant_id=$1)`, tenant, d.ID, d.Name, d.Enabled, d.MinCriticality, d.HoldMinutes, d.Impact, d.Urgency, actor)
	return e
}

// SaveIncidentRule — новое правило (в конец списка) или правка с проверкой ревизии.
func (Store) SaveIncidentRule(ctx context.Context, tx pgx.Tx, tenant, actor string, r IncidentRule) (string, error) {
	r.Name = strings.TrimSpace(r.Name)
	if r.Metrics == nil {
		r.Metrics = []string{}
	}
	if !validRule(r) {
		return "", domain.Invalid
	}
	if e := storeDefaultRule(ctx, tx, tenant, actor); e != nil {
		return "", e
	}
	if r.SubjectID != nil {
		var ok bool
		if e := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM responsibility.subjects WHERE tenant_id=$1 AND subject_id=$2 AND active)", tenant, *r.SubjectID).Scan(&ok); e != nil {
			return "", e
		}
		if !ok {
			return "", domain.NotFound
		}
	}
	id := r.ID
	if id == "" {
		id = identifier.New()
		tag, e := tx.Exec(ctx, `INSERT INTO monitoring.incident_rules(tenant_id,rule_id,name,position,enabled,severity,metrics,min_criticality,hold_minutes,impact,urgency,merge_minutes,during_maintenance,on_close,assignee,subject_id,updated_by)
SELECT $1,$2,$3,COALESCE(max(position),0)+1,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16 FROM monitoring.incident_rules WHERE tenant_id=$1 HAVING count(*) FILTER (WHERE retired_at IS NULL)<$17`,
			tenant, id, r.Name, r.Enabled, r.Severity, r.Metrics, r.MinCriticality, r.HoldMinutes, r.Impact, r.Urgency, r.MergeMinutes, r.DuringMaintenance, r.OnClose, r.Assignee, r.SubjectID, actor, incidentRulesMax)
		if e != nil {
			return "", e
		}
		if tag.RowsAffected() == 0 {
			return "", domain.Conflict
		}
	} else {
		// у встроенного правила ревизии ещё нет: до первой записи она — «1»
		if !identifier.Valid(id) || r.Revision == nil && id != defaultRuleID {
			return "", domain.Invalid
		}
		revision := "1"
		if r.Revision != nil {
			revision = *r.Revision
		}
		tag, e := tx.Exec(ctx, `UPDATE monitoring.incident_rules SET name=$3,enabled=$4,severity=$5,metrics=$6,min_criticality=$7,hold_minutes=$8,impact=$9,urgency=$10,merge_minutes=$11,during_maintenance=$12,on_close=$13,assignee=$14,
subject_id=$15,updated_by=$16,updated_at=now(),revision=revision+1 WHERE tenant_id=$1 AND rule_id=$2 AND retired_at IS NULL AND revision::text=$17`,
			tenant, id, r.Name, r.Enabled, r.Severity, r.Metrics, r.MinCriticality, r.HoldMinutes, r.Impact, r.Urgency, r.MergeMinutes, r.DuringMaintenance, r.OnClose, r.Assignee, r.SubjectID, actor, revision)
		if e != nil {
			return "", e
		}
		if tag.RowsAffected() == 0 {
			return "", domain.Revision
		}
		if _, e = tx.Exec(ctx, "DELETE FROM monitoring.incident_rule_objects WHERE tenant_id=$1 AND rule_id=$2", tenant, id); e != nil {
			return "", e
		}
	}
	for _, o := range r.Objects {
		name, e := objectName(ctx, tx, tenant, o)
		if e != nil {
			return "", e
		}
		if _, e = tx.Exec(ctx, "INSERT INTO monitoring.incident_rule_objects(tenant_id,rule_id,object_kind,object_id,name) VALUES($1,$2,$3,$4,$5)", tenant, id, o.Kind, o.ID, name); e != nil {
			return "", e
		}
	}
	return id, nil
}

// RetireIncidentRule — удалить правило; созданные им инциденты остаются.
func (Store) RetireIncidentRule(ctx context.Context, tx pgx.Tx, tenant, actor, id string) error {
	if !identifier.Valid(id) {
		return domain.NotFound
	}
	if e := storeDefaultRule(ctx, tx, tenant, actor); e != nil {
		return e
	}
	tag, e := tx.Exec(ctx, "UPDATE monitoring.incident_rules SET retired_at=now(),updated_by=$3,updated_at=now(),revision=revision+1 WHERE tenant_id=$1 AND rule_id=$2 AND retired_at IS NULL", tenant, id, actor)
	if e == nil && tag.RowsAffected() == 0 {
		return domain.NotFound
	}
	return e
}

// OrderIncidentRules — порядок проверки: ids — все действующие правила, сверху вниз.
func (Store) OrderIncidentRules(ctx context.Context, tx pgx.Tx, tenant, actor string, ids []string) error {
	if len(ids) == 0 || len(ids) > incidentRulesMax {
		return domain.Invalid
	}
	for _, id := range ids {
		if !identifier.Valid(id) {
			return domain.Invalid
		}
	}
	if e := storeDefaultRule(ctx, tx, tenant, actor); e != nil {
		return e
	}
	var same bool // список устарел (правило добавили или удалили) — порядок не применяется
	if e := tx.QueryRow(ctx, `SELECT COALESCE((SELECT array_agg(rule_id ORDER BY rule_id) FROM monitoring.incident_rules WHERE tenant_id=$1 AND retired_at IS NULL),'{}')=(SELECT array_agg(x ORDER BY x) FROM unnest($2::uuid[]) x)`, tenant, ids).Scan(&same); e != nil {
		return e
	}
	if !same {
		return domain.Conflict
	}
	_, e := tx.Exec(ctx, "UPDATE monitoring.incident_rules r SET position=x.n FROM unnest($2::uuid[]) WITH ORDINALITY x(id,n) WHERE r.tenant_id=$1 AND r.rule_id=x.id", tenant, ids)
	return e
}

// Candidate — открытая тревога без инцидента, подошедшая правилу; System* — самая критичная система хоста (или пусто).
type Candidate struct {
	AlarmID, AssetUID, Rule, Label                        string
	OpenedAt                                              time.Time
	SystemUID, SystemName, ComponentName, SystemSubjectID *string
}

// IncidentCandidates — все условия правила проверяет запрос: неподходящие тревоги не занимают место в пачке.
func (Store) IncidentCandidates(ctx context.Context, tx pgx.Tx, tenant string, r IncidentRule) ([]Candidate, error) {
	rows, e := tx.Query(ctx, `SELECT a.alarm_id::text,a.asset_uid::text,a.rule,a.label,a.opened_at,s.service_uid,s.system,s.component,s.subject FROM monitoring.alarms a
LEFT JOIN LATERAL (SELECT v.service_uid::text,v.name system,c.name component,v.it_subject_id::text subject,v.criticality FROM cmdb.bindings b
 JOIN cmdb.components c ON c.tenant_id=b.tenant_id AND c.component_id=b.component_id AND c.retired_at IS NULL JOIN cmdb.environments e ON e.tenant_id=c.tenant_id AND e.environment_id=c.environment_id
 JOIN cmdb.services v ON v.tenant_id=e.tenant_id AND v.service_uid=e.service_uid WHERE b.tenant_id=a.tenant_id AND b.asset_uid=a.asset_uid AND b.status='active' AND b.valid_to IS NULL
 ORDER BY array_position(ARRAY['critical','high','medium','low','unknown'],v.criticality),v.name,c.name LIMIT 1) s ON true
WHERE a.tenant_id=$1 AND a.state='open' AND a.incident_id IS NULL AND (a.severity='crit' OR $2='warn') AND (cardinality($3::text[])=0 OR a.metric=ANY($3))
AND ($4='any' OR array_position(ARRAY['low','medium','high','critical'],s.criticality)>=array_position(ARRAY['low','medium','high','critical'],$4))
AND ($5 OR a.suppressed_by IS NULL AND NOT a.window_maintenance) AND (a.silenced_until IS NULL OR a.silenced_until<=now()) AND a.opened_at<=now()-make_interval(mins=>$6)
AND (NOT EXISTS(SELECT 1 FROM monitoring.incident_rule_objects o WHERE o.tenant_id=$1 AND o.rule_id=$7)
 OR EXISTS(SELECT 1 FROM monitoring.incident_rule_objects o WHERE o.tenant_id=$1 AND o.rule_id=$7 AND monitoring.object_covers($1,o.object_kind,o.object_id,a.asset_uid)))
ORDER BY a.opened_at LIMIT 200`, tenant, r.Severity, r.Metrics, r.MinCriticality, r.DuringMaintenance, r.HoldMinutes, r.ID)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []Candidate{}
	for rows.Next() {
		var c Candidate
		if e = rows.Scan(&c.AlarmID, &c.AssetUID, &c.Rule, &c.Label, &c.OpenedAt, &c.SystemUID, &c.SystemName, &c.ComponentName, &c.SystemSubjectID); e != nil {
			return nil, e
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ClosePolicy — что делать с инцидентом, когда тревога закрылась; last — открытых тревог у инцидента больше нет.
func (Store) ClosePolicy(ctx context.Context, tx pgx.Tx, tenant, alarm string) (policy string, last bool, err error) {
	err = tx.QueryRow(ctx, `SELECT COALESCE((SELECT r.on_close FROM monitoring.incident_rules r WHERE r.tenant_id=a.tenant_id AND r.rule_id=a.incident_rule_id),'comment'),
NOT EXISTS(SELECT 1 FROM monitoring.alarms x WHERE x.tenant_id=a.tenant_id AND x.incident_id=a.incident_id AND x.state='open') FROM monitoring.alarms a WHERE a.tenant_id=$1 AND a.alarm_id=$2`, tenant, alarm).Scan(&policy, &last)
	return
}
