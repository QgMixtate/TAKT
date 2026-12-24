package app

import (
	"context"
	"regexp"
	"strings"
	"sync"
	"time"

	accessport "github.com/QgMixtate/surveyscan/v2/internal/modules/access/port"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
)

// Итоговые макеты 22–23 «Хосты → Поддержка»: срок поддержки ОС по встроенному справочнику производителей
// (окончание основной/расширенной поддержки, публичные даты). ОС без известного срока — «unknown», дата не выдумывается.
// №228: локализованное «Майкрософт Windows 10 Pro» и «Microsoft Windows …» — те же сроки, что «Windows …».

type osLifecycle struct {
	pattern string // регулярное выражение по строке ОС реестра (без учёта регистра)
	ends    string // ГГГГ-ММ-ДД
}

var osLifecycles = []osLifecycle{
	{`^((microsoft|[мМ]айкрософт) )?windows server 2008`, "2020-01-14"}, {`^((microsoft|[мМ]айкрософт) )?windows server 2012`, "2023-10-10"}, {`^((microsoft|[мМ]айкрософт) )?windows server 2016`, "2027-01-12"},
	{`^((microsoft|[мМ]айкрософт) )?windows server 2019`, "2029-01-09"}, {`^((microsoft|[мМ]айкрософт) )?windows server 2022`, "2031-10-14"}, {`^((microsoft|[мМ]айкрософт) )?windows server 2025`, "2034-10-10"},
	{`^((microsoft|[мМ]айкрософт) )?windows 7\y`, "2020-01-14"}, {`^((microsoft|[мМ]айкрософт) )?windows 8\.1`, "2023-01-10"}, {`^((microsoft|[мМ]айкрософт) )?windows 10\y`, "2025-10-14"},
	{`^ubuntu 16\.04`, "2021-04-30"}, {`^ubuntu 18\.04`, "2023-05-31"}, {`^ubuntu 20\.04`, "2025-05-31"}, {`^ubuntu 22\.04`, "2027-06-01"}, {`^ubuntu 24\.04`, "2029-05-31"},
	{`^debian( gnu/linux)? 9\y`, "2022-06-30"}, {`^debian( gnu/linux)? 10\y`, "2024-06-30"}, {`^debian( gnu/linux)? 11\y`, "2026-08-31"}, {`^debian( gnu/linux)? 12\y`, "2028-06-30"},
	{`^centos( linux)? 6\y`, "2020-11-30"}, {`^centos( linux)? 7\y`, "2024-06-30"}, {`^centos( linux)? 8\y`, "2021-12-31"},
	{`^(red hat enterprise linux|rhel)( server)? 7\y`, "2024-06-30"}, {`^(red hat enterprise linux|rhel)( server)? 8\y`, "2029-05-31"}, {`^(red hat enterprise linux|rhel)( server)? 9\y`, "2032-05-31"},
	{`^vmware esxi 6\.7`, "2022-10-15"}, {`^vmware esxi 7\.`, "2025-10-02"}, {`^vmware esxi 8\.`, "2027-10-11"},
}

type HostSupportRow struct {
	AssetUID string     `json:"asset_uid"`
	Name     string     `json:"name"`
	OS       string     `json:"os"`
	Ends     *time.Time `json:"support_ends"`
	State    string     `json:"state"`    // ended|soon|ok|unknown
	Hardware string     `json:"hardware"` // модель: запись system → baseboard → bios (версия прошивки BIOS — не модель, №183)
	System   string     `json:"system"`
	IP       string     `json:"ip"`
}

type HostSupportPage struct {
	Total    int              `json:"total"`
	Items    []HostSupportRow `json:"items"`
	Counters map[string]int   `json:"counters"`
}

var osLifecyclePatterns = sync.OnceValue(func() []*regexp.Regexp {
	out := make([]*regexp.Regexp, len(osLifecycles))
	for i, l := range osLifecycles {
		out[i] = regexp.MustCompile(strings.ReplaceAll(l.pattern, `\y`, `\b`)) // граница слова в PostgreSQL и Go пишется по-разному
	}
	return out
})

// osSupport — состояние поддержки ОС по тем же правилам, что запрос HostSupport.
func osSupport(os string, now time.Time) string {
	os = strings.ToLower(os)
	for i, p := range osLifecyclePatterns() {
		if !p.MatchString(os) {
			continue
		}
		today := now.UTC().Format(time.DateOnly)
		switch ends := osLifecycles[i].ends; {
		case ends < today:
			return "ended"
		case ends < now.UTC().AddDate(0, 0, 90).Format(time.DateOnly):
			return "soon"
		}
		return "ok"
	}
	return "unknown"
}

var supportStates = map[string]bool{"": true, "ended": true, "soon": true, "ok": true, "unknown": true}

func (r *Registry) HostSupport(ctx context.Context, id accessport.Identity, q, state string, offset int) (HostSupportPage, error) {
	out := HostSupportPage{Items: []HostSupportRow{}, Counters: map[string]int{}}
	if !supportStates[state] || len(q) > 200 || offset < 0 || offset > 1000000 {
		return out, domain.Invalid
	}
	pats, ends := make([]string, len(osLifecycles)), make([]string, len(osLifecycles))
	for i, l := range osLifecycles {
		pats[i], ends[i] = l.pattern, l.ends
	}
	tx, e := r.readTx(ctx, id)
	if e != nil {
		return out, e
	}
	defer tx.Rollback(ctx)
	rows, e := tx.Query(ctx, `WITH lc AS (SELECT p,e::date e,ord FROM unnest($2::text[],$3::text[]) WITH ORDINALITY x(p,e,ord)),
s AS (SELECT h.asset_uid::text uid,h.name,COALESCE(h.os,'') os,COALESCE(h.ip,'') ip,COALESCE(h.system_name,'') sys,
 (SELECT lc.e FROM lc WHERE lower(COALESCE(h.os,'')) ~ lc.p ORDER BY lc.ord LIMIT 1) ends,
 COALESCE((SELECT f.value #>> '{}' FROM inventory.record_facts12 f JOIN inventory.record_facts12 k ON k.tenant_id=f.tenant_id AND k.asset_uid=f.asset_uid AND k.section_name='hardware' AND k.record_key=f.record_key AND k.field_name='kind'
  WHERE f.tenant_id=h.tenant_id AND f.asset_uid=h.asset_uid AND f.section_name='hardware' AND f.field_name='model' AND jsonb_typeof(f.value)='string' AND btrim(f.value #>> '{}')<>''
   AND k.value #>> '{}' IN ('system','baseboard','bios') AND (k.value #>> '{}'<>'bios' OR strpos(btrim(f.value #>> '{}'),' ')>0
    AND NOT EXISTS(SELECT 1 FROM inventory.record_facts12 n WHERE n.tenant_id=f.tenant_id AND n.asset_uid=f.asset_uid AND n.section_name='hardware' AND n.record_key=f.record_key AND n.field_name='name' AND btrim(n.value #>> '{}')='BIOS'))
  ORDER BY CASE k.value #>> '{}' WHEN 'system' THEN 0 WHEN 'baseboard' THEN 1 ELSE 2 END LIMIT 1),'') hw
 FROM cmdb.host_registry h WHERE h.tenant_id=$1 AND ($4='' OR strpos(h.name_key,lower($4))>0 OR strpos(lower(COALESCE(h.os,'')),lower($4))>0 OR strpos(h.ip,$4)>0)),
k AS (SELECT s.*,CASE WHEN ends IS NULL THEN 'unknown' WHEN ends<current_date THEN 'ended' WHEN ends<current_date+90 THEN 'soon' ELSE 'ok' END st FROM s),
t AS (SELECT count(*) FILTER (WHERE st='ended') a,count(*) FILTER (WHERE st='soon') b,count(*) FILTER (WHERE st='ok') c,count(*) FILTER (WHERE st='unknown') d FROM k),
f AS (SELECT * FROM k WHERE $5='' OR st=$5)
SELECT t.a,t.b,t.c,t.d,(SELECT count(*) FROM f),COALESCE(p.uid,''),COALESCE(p.name,''),COALESCE(p.os,''),p.ends,COALESCE(p.st,''),COALESCE(p.hw,''),COALESCE(p.sys,''),COALESCE(p.ip,'')
FROM t LEFT JOIN LATERAL (SELECT * FROM f ORDER BY CASE f.st WHEN 'ended' THEN 0 WHEN 'soon' THEN 1 WHEN 'unknown' THEN 2 ELSE 3 END,f.ends NULLS LAST,lower(f.name),f.uid OFFSET $6 LIMIT 100) p ON true`,
		id.TenantID, pats, ends, q, state, offset)
	if e != nil {
		return out, e
	}
	defer rows.Close()
	for rows.Next() {
		var a, b, c, d int
		var x HostSupportRow
		if e = rows.Scan(&a, &b, &c, &d, &out.Total, &x.AssetUID, &x.Name, &x.OS, &x.Ends, &x.State, &x.Hardware, &x.System, &x.IP); e != nil {
			return out, e
		}
		out.Counters = map[string]int{"ended": a, "soon": b, "ok": c, "unknown": d}
		if x.AssetUID != "" {
			out.Items = append(out.Items, x)
		}
	}
	if e = rows.Err(); e != nil {
		return out, e
	}
	return out, tx.Commit(ctx)
}
