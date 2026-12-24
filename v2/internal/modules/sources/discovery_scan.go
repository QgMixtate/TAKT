package sources

import (
	"context"
	"errors"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
)

// C58.03 (decisions/C58-collector-discovery.md, раздел 5): «Сканировать сейчас» — адрес, диапазон или подсеть одной
// формой, только внутри сегмента collector (решение пользователя 04.12, вопрос 3 — D-13 без изменений);
// «Обнаружить всё» — все активные сегменты (площадки/collector); расписание площадки; общий список запусков.

// ScanMaxAddresses — не больше адресов за одно «Сканировать сейчас» (как /22 в D-13).
const ScanMaxAddresses = 1024

// ErrOutsideSegments — адреса не лежат целиком ни в одном активном сегменте (сначала включите сеть как сегмент).
var ErrOutsideSegments = errors.New("scan target is outside the collector segments")

// ErrScanAmbiguous — №284: адреса есть в сегментах разных площадок, collector не указан.
var ErrScanAmbiguous = errors.New("scan target belongs to several sites")

// ParseScanTarget — «10.0.0.5», «10.0.0.10-10.0.0.50», «10.0.0.10-50» (последний октет) или «10.0.0.0/24».
// Возвращает первый и последний адрес (IPv4) и их число.
func ParseScanTarget(raw string) (from, to netip.Addr, count int, err error) {
	s := strings.TrimSpace(raw)
	bad := domain.Invalid
	switch {
	case strings.Contains(s, "/"):
		p, e := netip.ParsePrefix(s)
		if e != nil || !p.Addr().Is4() {
			return from, to, 0, bad
		}
		p = p.Masked()
		from = p.Addr()
		to = from
		for i := 0; i < 32-p.Bits(); i++ {
			to = setBit(to, i)
		}
		if p.Bits() < 31 { // без адреса сети и широковещательного
			from, to = from.Next(), to.Prev()
		}
	case strings.Contains(s, "-"):
		a, b, _ := strings.Cut(s, "-")
		a, b = strings.TrimSpace(a), strings.TrimSpace(b)
		var e error
		if from, e = netip.ParseAddr(a); e != nil || !from.Is4() {
			return from, to, 0, bad
		}
		if n, e := strconv.Atoi(b); e == nil && !strings.Contains(b, ".") {
			if n < 0 || n > 255 {
				return from, to, 0, bad
			}
			x := from.As4()
			x[3] = byte(n)
			to = netip.AddrFrom4(x)
		} else if to, e = netip.ParseAddr(b); e != nil || !to.Is4() {
			return from, to, 0, bad
		}
	default:
		var e error
		if from, e = netip.ParseAddr(s); e != nil || !from.Is4() {
			return from, to, 0, bad
		}
		to = from
	}
	if to.Less(from) {
		return from, to, 0, bad
	}
	f, t := from.As4(), to.As4()
	span := int64(uint32(t[0])<<24|uint32(t[1])<<16|uint32(t[2])<<8|uint32(t[3])) - int64(uint32(f[0])<<24|uint32(f[1])<<16|uint32(f[2])<<8|uint32(f[3])) + 1
	if span > ScanMaxAddresses {
		return from, to, int(min(span, 1<<30)), ErrScanTooWide
	}
	return from, to, int(span), nil
}

// ErrScanTooWide — больше ScanMaxAddresses адресов.
var ErrScanTooWide = errors.New("scan target exceeds 1024 addresses")

func setBit(a netip.Addr, i int) netip.Addr {
	x := a.As4()
	x[3-i/8] |= 1 << (i % 8)
	return netip.AddrFrom4(x)
}

// ScanInput — «Сканировать сейчас».
type ScanInput struct {
	Target    string   `json:"target"`
	Collector string   `json:"collector_id,omitempty"` // пусто — чей сегмент содержит адреса (наименьший)
	Probes    []string `json:"probes,omitempty"`       // пусто — пробы сегмента
	// C58.07: «собрать подробно» — после обследования найденным узлам цели сбора (учётка — заданная или из области)
	Collect    bool   `json:"collect,omitempty"`
	Credential string `json:"credential_id,omitempty"`
}

type ScanResult struct {
	Run       string `json:"run_id"`
	Network   string `json:"network_id"`
	Name      string `json:"network_name"`
	Collector string `json:"collector_id"`
	CIDR      string `json:"cidr"`
	From      string `json:"range_from"`
	To        string `json:"range_to"`
	Addresses int    `json:"addresses"`
	State     string `json:"state"`
}

// ScanNow — поставить «Сканировать сейчас»: адреса целиком внутри одного активного сегмента (наименьшего, у
// выбранного collector — если задан). Весь сегмент — обычное обследование без диапазона.
func (Store) ScanNow(ctx context.Context, tx pgx.Tx, tenant, actor string, in ScanInput) (ScanResult, error) {
	var out ScanResult
	from, to, count, e := ParseScanTarget(in.Target)
	if e != nil {
		return out, e
	}
	if in.Collector != "" && !identifier.Valid(in.Collector) {
		return out, domain.Invalid
	}
	if len(in.Probes) > 0 && !validProbes(in.Probes) || in.Credential != "" && (!in.Collect || !identifier.Valid(in.Credential)) {
		return out, domain.Invalid
	}
	if e = lockSegments(ctx, tx, tenant); e != nil {
		return out, e
	}
	var segFrom, segTo string
	e = tx.QueryRow(ctx, `SELECT n.network_id::text,n.name,n.collector_id::text,host(n.cidr)||'/'||masklen(n.cidr),host(n.cidr),host(broadcast(n.cidr))
FROM sources.discovery_networks n WHERE n.tenant_id=$1 AND n.active AND n.cidr >>= $2::inet AND n.cidr >>= $3::inet AND ($4='' OR n.collector_id::text=$4)
ORDER BY masklen(n.cidr) DESC, n.network_id LIMIT 1 FOR UPDATE`, tenant, from.String(), to.String(), in.Collector).Scan(&out.Network, &out.Name, &out.Collector, &out.CIDR, &segFrom, &segTo)
	if errors.Is(e, pgx.ErrNoRows) {
		return out, ErrOutsideSegments
	}
	if e != nil {
		return out, e
	}
	if in.Collector == "" {
		var ambiguous bool
		if e = tx.QueryRow(ctx, `SELECT count(DISTINCT site_id)>1 FROM sources.discovery_networks WHERE tenant_id=$1 AND active AND cidr >>= $2::inet AND cidr >>= $3::inet`, tenant, from.String(), to.String()).Scan(&ambiguous); e != nil {
			return out, e
		}
		if ambiguous {
			return out, ErrScanAmbiguous
		}
	}
	seg := netip.MustParsePrefix(out.CIDR)
	first, last := netip.MustParseAddr(segFrom), netip.MustParseAddr(segTo)
	if seg.Bits() < 31 {
		first, last = first.Next(), last.Prev()
	}
	var rangeFrom, rangeTo *string
	if from.Compare(first) > 0 || to.Compare(last) < 0 {
		f, t := from.String(), to.String()
		rangeFrom, rangeTo = &f, &t
	} else {
		from, to = first, last
	}
	var probes []string
	if len(in.Probes) > 0 {
		probes = in.Probes
	}
	out.Run = identifier.New()
	if _, e = tx.Exec(ctx, `INSERT INTO sources.discovery_runs(tenant_id,run_id,network_id,trigger,requested_by,range_from,range_to,probes,collect,collect_credential) VALUES($1,$2,$3,'scan',$4,$5::inet,$6::inet,$7,$8,NULLIF($9,'')::uuid)`,
		tenant, out.Run, out.Network, actor, rangeFrom, rangeTo, probes, in.Collect, in.Credential); e != nil {
		if errors.Is(discoveryConflict(e), domain.Conflict) {
			return out, ErrSegmentBusy
		}
		return out, discoveryConflict(e)
	}
	out.From, out.To, out.Addresses, out.State = from.String(), to.String(), count, "queued"
	if rangeFrom == nil {
		out.Addresses = addrSpan(first, last)
	}
	return out, nil
}

func addrSpan(a, b netip.Addr) int {
	x, y := a.As4(), b.As4()
	return int(uint32(y[0])<<24|uint32(y[1])<<16|uint32(y[2])<<8|uint32(y[3])) - int(uint32(x[0])<<24|uint32(x[1])<<16|uint32(x[2])<<8|uint32(x[3])) + 1
}

// ScanAllInput — «Обнаружить всё»: все активные сегменты организации, площадки или collector.
type ScanAllInput struct {
	Site      string `json:"site_id,omitempty"`
	Collector string `json:"collector_id,omitempty"`
}

type ScanAllResult struct {
	Segments int      `json:"segments"`
	Queued   int      `json:"queued"`
	Busy     int      `json:"busy"` // уже идёт или ждёт обследование — не дублируем
	Runs     []string `json:"run_ids"`
}

func (Store) ScanAll(ctx context.Context, tx pgx.Tx, tenant, actor string, in ScanAllInput) (ScanAllResult, error) {
	out := ScanAllResult{Runs: []string{}}
	if (in.Site != "" && !identifier.Valid(in.Site)) || (in.Collector != "" && !identifier.Valid(in.Collector)) {
		return out, domain.Invalid
	}
	if e := lockSegments(ctx, tx, tenant); e != nil {
		return out, e
	}
	if e := tx.QueryRow(ctx, `SELECT count(*) FROM sources.discovery_networks n WHERE n.tenant_id=$1 AND n.active AND ($2='' OR n.site_id::text=$2) AND ($3='' OR n.collector_id::text=$3)`,
		tenant, in.Site, in.Collector).Scan(&out.Segments); e != nil {
		return out, e
	}
	rows, e := tx.Query(ctx, `INSERT INTO sources.discovery_runs(tenant_id,run_id,network_id,trigger,requested_by)
SELECT n.tenant_id,gen_random_uuid(),n.network_id,'all',$4 FROM sources.discovery_networks n
WHERE n.tenant_id=$1 AND n.active AND ($2='' OR n.site_id::text=$2) AND ($3='' OR n.collector_id::text=$3)
AND NOT EXISTS(SELECT 1 FROM sources.discovery_runs r WHERE r.tenant_id=n.tenant_id AND r.network_id=n.network_id AND r.state IN ('queued','running'))
ORDER BY n.cidr RETURNING run_id::text`, tenant, in.Site, in.Collector, actor)
	if e != nil {
		return out, e
	}
	if out.Runs, e = pgx.CollectRows(rows, pgx.RowTo[string]); e != nil {
		return out, e
	}
	out.Queued = len(out.Runs)
	out.Busy = out.Segments - out.Queued
	return out, nil
}

// SiteSchedule — расписание обнаружения площадки.
type SiteSchedule struct {
	Site      string     `json:"site_id"`
	SiteName  string     `json:"site_name"`
	Minutes   *int       `json:"schedule_minutes"` // nil — нет расписания
	AtMinute  *int       `json:"at_minute"`        // C58.07: время запуска (UTC, минуты от полуночи) у «ежедневно/еженедельно»
	Active    bool       `json:"active"`
	Segments  int        `json:"segments"`
	ChangedBy *string    `json:"changed_by"`
	ChangedAt *time.Time `json:"changed_at"`
	LastRunAt *time.Time `json:"last_run_at"`
	Revision  string     `json:"revision"` // "0" — расписания ещё не было
}

// SiteSchedules — все площадки организации с их расписанием (site — одна площадка).
func (Store) SiteSchedules(ctx context.Context, tx pgx.Tx, tenant, site string) ([]SiteSchedule, error) {
	rows, e := tx.Query(ctx, `SELECT st.site_id::text,st.name,s.schedule_minutes,s.at_minute,COALESCE(s.active,false),
 (SELECT count(*) FROM sources.discovery_networks n WHERE n.tenant_id=st.tenant_id AND n.site_id=st.site_id AND n.active)::int,
 s.changed_by,s.changed_at,
 (SELECT max(r.requested_at) FROM sources.discovery_runs r JOIN sources.discovery_networks n USING(tenant_id,network_id) WHERE r.tenant_id=st.tenant_id AND n.site_id=st.site_id AND r.trigger='site_schedule'),
 COALESCE(s.revision::text,'0')
FROM scope.sites st LEFT JOIN sources.site_discovery_schedules s ON s.tenant_id=st.tenant_id AND s.site_id=st.site_id
WHERE st.tenant_id=$1 AND ($2='' OR st.site_id::text=$2) ORDER BY lower(st.name),st.site_id`, tenant, site)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []SiteSchedule{}
	for rows.Next() {
		var x SiteSchedule
		var m *int32
		var at *int16
		if e = rows.Scan(&x.Site, &x.SiteName, &m, &at, &x.Active, &x.Segments, &x.ChangedBy, &x.ChangedAt, &x.LastRunAt, &x.Revision); e != nil {
			return nil, e
		}
		if m != nil {
			v := int(*m)
			x.Minutes = &v
		}
		if at != nil {
			v := int(*at)
			x.AtMinute = &v
		}
		if x.Revision == "0" { // C58.15: расписания не задавали — действует ежедневное по умолчанию
			d, a := 1440, DefaultDiscoveryAt
			x.Minutes, x.AtMinute, x.Active = &d, &a, true
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

// SiteScheduleInput — задать (минуты 60…10080) или снять (null) расписание площадки; revision — как в списке.
// AtMinute (0…1439, UTC) — время запуска, только у «ежедневно» (1440) и «еженедельно» (10080).
type SiteScheduleInput struct {
	Revision string `json:"revision"`
	Minutes  *int   `json:"schedule_minutes"`
	AtMinute *int   `json:"at_minute,omitempty"`
}

func (st Store) SetSiteSchedule(ctx context.Context, tx pgx.Tx, tenant, actor, site string, in SiteScheduleInput) (SiteSchedule, error) {
	if !identifier.Valid(site) {
		return SiteSchedule{}, domain.NotFound
	}
	list, e := st.SiteSchedules(ctx, tx, tenant, site)
	if e != nil {
		return SiteSchedule{}, e
	}
	if len(list) == 0 {
		return SiteSchedule{}, domain.NotFound
	}
	if list[0].Revision != in.Revision {
		return list[0], domain.Revision
	}
	if in.Minutes != nil && !validSchedule(in.Minutes) || in.AtMinute != nil && (in.Minutes == nil || *in.AtMinute < 0 || *in.AtMinute > 1439 || (*in.Minutes != 1440 && *in.Minutes != 10080)) {
		return list[0], domain.Invalid
	}
	if in.Minutes == nil { // C58.15: снятие и расписания по умолчанию — строка с active=false
		_, e = tx.Exec(ctx, `INSERT INTO sources.site_discovery_schedules(tenant_id,site_id,schedule_minutes,active,changed_by) VALUES($1,$2,1440,false,$3)
ON CONFLICT (tenant_id,site_id) DO UPDATE SET active=false,changed_by=EXCLUDED.changed_by,changed_at=now(),revision=sources.site_discovery_schedules.revision+1`, tenant, site, actor)
	} else {
		_, e = tx.Exec(ctx, `INSERT INTO sources.site_discovery_schedules(tenant_id,site_id,schedule_minutes,active,changed_by,at_minute) VALUES($1,$2,$3,true,$4,$5)
ON CONFLICT (tenant_id,site_id) DO UPDATE SET schedule_minutes=EXCLUDED.schedule_minutes,at_minute=EXCLUDED.at_minute,active=true,changed_by=EXCLUDED.changed_by,changed_at=now(),revision=sources.site_discovery_schedules.revision+1`,
			tenant, site, *in.Minutes, actor, in.AtMinute)
	}
	if e != nil {
		return list[0], e
	}
	list, e = st.SiteSchedules(ctx, tx, tenant, site)
	if e != nil {
		return SiteSchedule{}, e
	}
	if in.Minutes == nil {
		list[0].Minutes = nil
	}
	return list[0], nil
}

// RunRow — запуск обнаружения в общем списке («ход обнаружений»).
type RunRow struct {
	DiscoveryRun
	NetworkName string  `json:"network_name"`
	CIDR        string  `json:"cidr"`
	Site        string  `json:"site_id"`
	SiteName    string  `json:"site_name"`
	Collector   string  `json:"collector_id"`
	RangeFrom   *string `json:"range_from"`
	RangeTo     *string `json:"range_to"`
	// макеты 63–64: ход (что пройдено, кто ответил — от collector во время прохода) и итог (сколько поставлено на сбор)
	StartedAt     *time.Time `json:"started_at"`
	Probes        []string   `json:"probes"`
	ProgressDone  *int       `json:"progress_done"`
	ProgressFound *int       `json:"progress_found"`
	ProgressNew   *int       `json:"progress_new"`
	Collect       bool       `json:"collect"`
	CollectWith   *string    `json:"collect_credential"`
	CollectWithID *string    `json:"collect_credential_id"` // №271: «Повторить» — с той же учёткой
	Collected     *int       `json:"collected"`
	// №256: чем собираются узлы этого запуска (ssh, winrm, …); узел, обследованный позже снова, считается за новый запуск
	CollectedKinds []string `json:"collected_kinds"`
	// №296: Collected — скольким узлам сбор поставлен, CollectedOK — у скольких он с тех пор удался
	CollectedOK *int `json:"collected_ok"`
}

type RunQuery struct {
	Site, Collector, Network, State, Trigger string
	Since                                    *time.Time
	Sort                                     string // requested_at|finished_at|found|new_hosts|missing|cidr
	Desc                                     bool
	Offset, Limit                            int
}

var runSorts = map[string]bool{"": true, "requested_at": true, "finished_at": true, "found": true, "new_hosts": true, "missing": true, "cidr": true}

func ValidRunQuery(q RunQuery) bool {
	states := map[string]bool{"": true, "queued": true, "running": true, "done": true, "failed": true, "open": true}
	triggers := map[string]bool{"": true, "manual": true, "schedule": true, "all": true, "site_schedule": true, "scan": true, "new_segment": true}
	for _, id := range []string{q.Site, q.Collector, q.Network} {
		if id != "" && !identifier.Valid(id) {
			return false
		}
	}
	return states[q.State] && triggers[q.Trigger] && runSorts[q.Sort] && q.Offset >= 0 && q.Limit >= 1 && q.Limit <= 500
}

// Runs — запуски по всем сегментам с фильтрами (по умолчанию — новые сверху).
func (Store) Runs(ctx context.Context, tx pgx.Tx, tenant string, q RunQuery) ([]RunRow, int, error) {
	desc := q.Desc
	if q.Sort == "" {
		desc = !desc // по умолчанию новые сверху; order=desc — старые сверху
	}
	rows, e := tx.Query(ctx, `SELECT r.run_id::text,r.network_id::text,r.trigger,r.requested_by,r.requested_at,r.state,r.finished_at,r.addresses,r.found,r.new_hosts,r.missing,r.errors,
 n.name,host(n.cidr)||'/'||masklen(n.cidr),n.site_id::text,COALESCE(st.name,''),n.collector_id::text,host(r.range_from),host(r.range_to),
 r.claimed_at,COALESCE(r.probes,n.probes),r.progress_done,r.progress_found,r.progress_new,r.collect,cc.name,r.collect_credential::text,r.collected,
 COALESCE((SELECT array_agg(DISTINCT t.kind ORDER BY t.kind) FROM sources.discovery_hosts h JOIN sources.remote_targets t ON t.tenant_id=h.tenant_id AND t.address=h.ip AND t.state<>'disabled' AND sources.same_place(h.tenant_id,t.site_id,h.ip,n.site_id)
  WHERE r.collected>0 AND h.tenant_id=r.tenant_id AND h.network_id=r.network_id AND h.last_run_id=r.run_id),'{}'),
 CASE WHEN r.collected IS NOT NULL THEN (SELECT count(*) FROM sources.discovery_hosts h WHERE h.tenant_id=r.tenant_id AND h.network_id=r.network_id AND h.last_run_id=r.run_id AND EXISTS(
  SELECT 1 FROM sources.remote_targets t WHERE t.tenant_id=h.tenant_id AND t.address=h.ip AND t.state='active' AND t.last_error IS NULL AND t.last_collected_at>=r.requested_at
   AND sources.same_place(h.tenant_id,t.site_id,h.ip,n.site_id))) END,count(*) OVER()
FROM sources.discovery_runs r JOIN sources.discovery_networks n USING(tenant_id,network_id) LEFT JOIN scope.sites st ON st.tenant_id=n.tenant_id AND st.site_id=n.site_id
LEFT JOIN sources.collect_credentials cc ON cc.tenant_id=r.tenant_id AND cc.credential_id=r.collect_credential
WHERE r.tenant_id=$1 AND ($2='' OR n.site_id::text=$2) AND ($3='' OR n.collector_id::text=$3) AND ($4='' OR r.network_id::text=$4)
 AND ($5='' OR r.state=$5 OR ($5='open' AND r.state IN ('queued','running'))) AND ($6='' OR r.trigger=$6) AND ($7::timestamptz IS NULL OR r.requested_at >= $7)
ORDER BY
 CASE WHEN $8 IN ('','requested_at') AND NOT $9 THEN r.requested_at END, CASE WHEN $8 IN ('','requested_at') AND $9 THEN r.requested_at END DESC,
 CASE WHEN $8='finished_at' AND NOT $9 THEN r.finished_at END, CASE WHEN $8='finished_at' AND $9 THEN r.finished_at END DESC NULLS LAST,
 CASE WHEN $8='found' AND NOT $9 THEN r.found END, CASE WHEN $8='found' AND $9 THEN r.found END DESC NULLS LAST,
 CASE WHEN $8='new_hosts' AND NOT $9 THEN r.new_hosts END, CASE WHEN $8='new_hosts' AND $9 THEN r.new_hosts END DESC NULLS LAST,
 CASE WHEN $8='missing' AND NOT $9 THEN r.missing END, CASE WHEN $8='missing' AND $9 THEN r.missing END DESC NULLS LAST,
 CASE WHEN $8='cidr' AND NOT $9 THEN n.cidr END, CASE WHEN $8='cidr' AND $9 THEN n.cidr END DESC,
 r.run_id
OFFSET $10 LIMIT $11`, tenant, q.Site, q.Collector, q.Network, q.State, q.Trigger, q.Since, q.Sort, desc, q.Offset, q.Limit)
	if e != nil {
		return nil, 0, e
	}
	defer rows.Close()
	out, total := []RunRow{}, 0
	for rows.Next() {
		var x RunRow
		var addr, found, nw, miss, pd, pf, pn, coll *int32
		if e = rows.Scan(&x.ID, &x.Network, &x.Trigger, &x.RequestedBy, &x.RequestedAt, &x.State, &x.FinishedAt, &addr, &found, &nw, &miss, &x.Errors,
			&x.NetworkName, &x.CIDR, &x.Site, &x.SiteName, &x.Collector, &x.RangeFrom, &x.RangeTo,
			&x.StartedAt, &x.Probes, &pd, &pf, &pn, &x.Collect, &x.CollectWith, &x.CollectWithID, &coll, &x.CollectedKinds, &x.CollectedOK, &total); e != nil {
			return nil, 0, e
		}
		x.Addresses, x.Found, x.New, x.Missing = intp(addr), intp(found), intp(nw), intp(miss)
		x.ProgressDone, x.ProgressFound, x.ProgressNew, x.Collected = intp(pd), intp(pf), intp(pn), intp(coll)
		if x.Errors == nil {
			x.Errors = []string{}
		}
		out = append(out, x)
	}
	return out, total, rows.Err()
}

func intp(v *int32) *int {
	if v == nil {
		return nil
	}
	x := int(*v)
	return &x
}
