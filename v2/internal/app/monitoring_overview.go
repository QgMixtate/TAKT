package app

import (
	"context"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"time"

	accessport "github.com/QgMixtate/surveyscan/v2/internal/modules/access/port"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/tsdb"
)

// Макет 58 «Мониторинг → Обзор»: сколько объектов под мониторингом, кто молчит (агент без метрик дольше 10 минут —
// с разбивкой «связь с центром есть / нет»), открытые тревоги, хранилище рядов и строки «Сбор метрик» по источникам.
// Без VictoriaMetrics «молчат» неизвестно (null), а не ноль.

const silentAfter = 10 * time.Minute
const silentListMax = 200

type MonitoringSilentAgent struct {
	AssetUID      string     `json:"asset_uid"`
	Name          string     `json:"name"`
	SiteName      *string    `json:"site_name"`
	LastMetricAt  *time.Time `json:"last_metric_at"`
	LastContactAt *time.Time `json:"last_contact_at"`
	Contact       bool       `json:"contact"`
}

type MonitoringAgentsRow struct {
	Total     int                     `json:"total"`
	Silent    *int                    `json:"silent"`
	Contact   int                     `json:"contact"`
	NoContact int                     `json:"no_contact"`
	Items     []MonitoringSilentAgent `json:"items"`
}

type MonitoringProbeRow struct {
	Enabled        bool   `json:"enabled"`
	MinCriticality string `json:"min_criticality"`
	Objects        *int   `json:"objects"`
	Unreachable    int    `json:"unreachable"`
}

type MonitoringTargetRow struct {
	Kind       string `json:"kind"`
	Total      int    `json:"total"`
	Errors     int    `json:"errors"`
	AuthErrors int    `json:"auth_errors"`
}

type MonitoringStorage struct {
	SizeBytes *int64  `json:"size_bytes"`
	Retention *string `json:"retention"`
}

type MonitoringOverview struct {
	GeneratedAt       time.Time             `json:"generated_at"`
	MetricsConfigured bool                  `json:"metrics_configured"`
	MetricsHost       *string               `json:"metrics_host"`
	Storage           *MonitoringStorage    `json:"storage"`
	Monitored         int                   `json:"monitored"`
	OpenAlarms        int                   `json:"open_alarms"`
	Agents            MonitoringAgentsRow   `json:"agents"`
	Probe             MonitoringProbeRow    `json:"probe"`
	Targets           []MonitoringTargetRow `json:"targets"`
}

func (r *Registry) monitoringOverviewHandlers(h map[string]rsmRoute, read rsmRead, reply rsmReply) {
	h["GET /api/v1/monitoring/overview"] = read(func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity) {
		if _, ok := queryOnly(w, req); !ok {
			return
		}
		out, e := r.MonitoringOverview(ctx, id, time.Now().UTC())
		reply(w, req, out, e)
	})
}

type overviewAgent struct {
	uid, name string
	site      *string
	contact   *time.Time
}

func (r *Registry) MonitoringOverview(ctx context.Context, id accessport.Identity, now time.Time) (MonitoringOverview, error) {
	out := MonitoringOverview{GeneratedAt: now, MetricsConfigured: r.Metrics.Configured(), Targets: []MonitoringTargetRow{}, Agents: MonitoringAgentsRow{Items: []MonitoringSilentAgent{}}}
	tx, e := r.readTx(ctx, id)
	if e != nil {
		return out, e
	}
	defer tx.Rollback(ctx)
	tenant := id.TenantID
	// хосты с агентом: действующий источник-агент, сопоставленный с активом
	rows, e := tx.Query(ctx, `SELECT DISTINCT ON (r.asset_uid) r.asset_uid::text,st.name,GREATEST(s.last_contact_at,
 (SELECT h.last_contact_at FROM sources.heartbeat_state h WHERE h.tenant_id=s.tenant_id AND h.source_id=s.source_id AND h.generation_id=s.generation_id))
FROM sources.sources s JOIN sources.agents ag ON ag.tenant_id=s.tenant_id AND ag.source_id=s.source_id
JOIN assets.source_records r ON r.tenant_id=s.tenant_id AND r.source_id=s.source_id AND r.resolution_state='resolved'
JOIN assets.assets a ON a.tenant_id=r.tenant_id AND a.asset_uid=r.asset_uid AND a.retired_at IS NULL
LEFT JOIN scope.sites st ON st.tenant_id=a.tenant_id AND st.site_id=a.site_id
WHERE s.tenant_id=$1 AND s.source_kind='agent' AND s.state='active' AND ag.acquisition='agent'
ORDER BY r.asset_uid,s.last_contact_at DESC NULLS LAST`, tenant)
	if e != nil {
		return out, e
	}
	agents := []overviewAgent{}
	for rows.Next() {
		var a overviewAgent
		if e = rows.Scan(&a.uid, &a.site, &a.contact); e != nil {
			rows.Close()
			return out, e
		}
		agents = append(agents, a)
	}
	rows.Close()
	if e = rows.Err(); e != nil {
		return out, e
	}
	out.Agents.Total = len(agents)
	if e = tx.QueryRow(ctx, `SELECT count(*),count(*) FILTER (WHERE metric='unreachable')
FROM monitoring.alarms WHERE tenant_id=$1 AND state='open'`, tenant).Scan(&out.OpenAlarms, &out.Probe.Unreachable); e != nil {
		return out, e
	}
	s, e := r.Monitoring.Settings(ctx, tx, tenant)
	if e != nil {
		return out, e
	}
	out.Probe.Enabled, out.Probe.MinCriticality = s.ProbeEnabled, s.ProbeMinCriticality
	trows, e := tx.Query(ctx, `SELECT kind,count(*),count(*) FILTER (WHERE last_error IS NOT NULL),count(*) FILTER (WHERE last_error IN ('auth_failed','access_denied'))
FROM sources.remote_targets WHERE tenant_id=$1 AND state<>'disabled' GROUP BY kind ORDER BY kind`, tenant)
	if e != nil {
		return out, e
	}
	for trows.Next() {
		var t MonitoringTargetRow
		if e = trows.Scan(&t.Kind, &t.Total, &t.Errors, &t.AuthErrors); e != nil {
			trows.Close()
			return out, e
		}
		out.Targets = append(out.Targets, t)
	}
	trows.Close()
	if e = trows.Err(); e != nil {
		return out, e
	}
	monitored := map[string]bool{}
	for _, a := range agents {
		monitored[a.uid] = true
	}
	if out.MetricsConfigured {
		if u, err := url.Parse(r.Metrics.URL); err == nil && u.Host != "" {
			host := u.Host
			out.MetricsHost = &host
		}
		last, probed, err := r.overviewSeries(ctx, tenant, now)
		if err == nil {
			silent := []MonitoringSilentAgent{}
			for _, a := range agents {
				t, ok := last[a.uid]
				if ok && now.Sub(t) <= silentAfter {
					continue
				}
				x := MonitoringSilentAgent{AssetUID: a.uid, SiteName: a.site, LastContactAt: a.contact, Contact: a.contact != nil && now.Sub(*a.contact) <= silentAfter}
				if ok {
					tt := t
					x.LastMetricAt = &tt
				}
				if x.Contact {
					out.Agents.Contact++
				} else {
					out.Agents.NoContact++
				}
				silent = append(silent, x)
			}
			n := len(silent)
			out.Agents.Silent = &n
			// дольше всех молчащие — первыми (без метрик вообще — по последнему контакту)
			since := func(x MonitoringSilentAgent) time.Time {
				if x.LastMetricAt != nil {
					return *x.LastMetricAt
				}
				if x.LastContactAt != nil {
					return *x.LastContactAt
				}
				return time.Time{}
			}
			sort.SliceStable(silent, func(i, j int) bool { return since(silent[i]).Before(since(silent[j])) })
			if len(silent) > silentListMax {
				silent = silent[:silentListMax]
			}
			uids := make([]string, len(silent))
			for i, x := range silent {
				uids[i] = x.AssetUID
			}
			names, e := hostNames(ctx, tx, tenant, uids)
			if e != nil {
				return out, e
			}
			for i := range silent {
				silent[i].Name = names[silent[i].AssetUID]
			}
			out.Agents.Items = silent
			n2 := len(probed)
			out.Probe.Objects = &n2
			for uid := range probed {
				monitored[uid] = true
			}
		}
		if st, err := r.Metrics.Storage(ctx); err == nil {
			size := st.SizeBytes
			out.Storage = &MonitoringStorage{SizeBytes: &size}
			if st.Retention != "" {
				ret := st.Retention
				out.Storage.Retention = &ret
			}
		}
	}
	out.Monitored = len(monitored)
	return out, tx.Commit(ctx)
}

// overviewSeries — время последней точки ЦП агента по активу (за 30 суток) и активы с доступностью за 10 минут.
func (r *Registry) overviewSeries(ctx context.Context, tenant string, now time.Time) (map[string]time.Time, map[string]bool, error) {
	sel, e := tsdb.Selector("takt_cpu_pct_avg", map[string]string{"tenant": tenant})
	if e != nil {
		return nil, nil, e
	}
	cpu, e := r.Metrics.Query(ctx, "max by (asset) (tlast_over_time("+sel+"[30d]))", now)
	if e != nil {
		return nil, nil, e
	}
	last := map[string]time.Time{}
	for _, s := range cpu {
		if a := s.Labels["asset"]; a != "" && len(s.Points) == 1 {
			last[a] = time.Unix(int64(s.Points[0][1]), 0).UTC()
		}
	}
	sel, e = tsdb.Selector("takt_reachable", map[string]string{"tenant": tenant})
	if e != nil {
		return nil, nil, e
	}
	reach, e := r.Metrics.Query(ctx, "count by (asset) (count_over_time("+sel+"["+strconv.Itoa(int(silentAfter.Minutes()))+"m]))", now)
	if e != nil {
		return nil, nil, e
	}
	probed := map[string]bool{}
	for _, s := range reach {
		if a := s.Labels["asset"]; a != "" {
			probed[a] = true
		}
	}
	return last, probed, nil
}
