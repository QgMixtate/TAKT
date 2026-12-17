package sources

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
)

// C58.04 (decisions/C58-collector-discovery.md, раздел 5): «Обнаруженные устройства» — узлы всех сегментов с
// фильтрами (решение пользователя 04.12: фильтрация во всех списках) и групповые действия. Актив узла — взятый в учёт
// (asset_uid) или найденный по адресу в сетевых фактах реестра; «привязан» — актив в составе компонента системы.

// Device — найденный узел сегмента.
type Device struct {
	Network     string     `json:"network_id"`
	NetworkName string     `json:"network_name"`
	CIDR        string     `json:"cidr"`
	Site        string     `json:"site_id"`
	SiteName    string     `json:"site_name"`
	Collector   string     `json:"collector_id"`
	IP          string     `json:"ip"`
	MAC         *string    `json:"mac"`
	PTR         *string    `json:"ptr_name"`
	Ports       []int      `json:"ports"`
	ICMP        bool       `json:"icmp"`
	Kind        string     `json:"kind"` // windows|linux|network|web|unknown — по открытым портам
	State       string     `json:"state"`
	FirstSeen   time.Time  `json:"first_seen"`
	LastSeen    time.Time  `json:"last_seen"`
	Disposition string     `json:"disposition"` // new|taken|ignored
	Reason      *string    `json:"disposition_reason"`
	DecidedBy   *string    `json:"disposition_by"`
	DecidedAt   *time.Time `json:"disposition_at"`
	TakeState   *string    `json:"take_state"` // requested — ждёт наблюдения collector; observed — актив создан
	Asset       *string    `json:"asset_uid"`
	Systems     []string   `json:"systems"` // системы, в компонентах которых актив
	BindPending *string    `json:"bind_component_id"`
	Targets     int        `json:"collect_targets"`
	// C58.15: автосбор узла — target|agent|platform|no_method|no_credential|credentials_failed|platform_no_credential
	AutoState *string `json:"auto_state"`
	AutoKind  *string `json:"auto_kind"`
	// №210: на узле есть агент, но он молчит дольше суток — «агент не отвечает с …»
	AgentSilentSince *time.Time `json:"agent_silent_since"`
}

// DeviceKinds — тип по открытым портам (D-13: 22, 80, 135, 161, 443, 445, 3389, 5985, 5986).
var DeviceKinds = map[string]bool{"windows": true, "linux": true, "network": true, "web": true, "unknown": true}

type DeviceQuery struct {
	Site, Collector, Network, Q, Kind, Disposition, State string
	Port                                                  int
	InRegistry, Bound                                     string // "" | true | false
	SeenFrom, SeenTo                                      *time.Time
	Sort                                                  string // ip|ptr|first_seen|last_seen|network|site|disposition|kind
	Auto                                                  string // C58.15: problem (нет учётки, учётки не подошли) или состояние автосбора
	Group                                                 string // C58.07 «Группировать»: network|site|disposition|kind — сначала по нему, затем Sort
	Desc                                                  bool
	Offset, Limit                                         int
}

var autoStates = map[string]bool{AutoTarget: true, AutoAgent: true, AutoPlatform: true, AutoNoMethod: true, AutoNoCredential: true, AutoCredsFailed: true, AutoPlatformNoCred: true}

var deviceSorts = map[string]bool{"": true, "ip": true, "ptr": true, "first_seen": true, "last_seen": true, "network": true, "site": true, "disposition": true, "kind": true}

func ValidDeviceQuery(q DeviceQuery) bool {
	for _, id := range []string{q.Site, q.Collector, q.Network} {
		if id != "" && !identifier.Valid(id) {
			return false
		}
	}
	tri := func(s string) bool { return s == "" || s == "true" || s == "false" }
	return (q.Kind == "" || DeviceKinds[q.Kind]) && (q.Disposition == "" || q.Disposition == "new" || q.Disposition == "taken" || q.Disposition == "ignored") &&
		(q.State == "" || q.State == "present" || q.State == "missing") && q.Port >= 0 && q.Port <= 65535 && tri(q.InRegistry) && tri(q.Bound) &&
		deviceSorts[q.Sort] && (q.Group == "" || q.Group == "network" || q.Group == "site" || q.Group == "disposition" || q.Group == "kind") && (q.Auto == "" || q.Auto == "problem" || autoStates[q.Auto]) && len(q.Q) <= 128 && q.Offset >= 0 && q.Limit >= 1 && q.Limit <= 500
}

// deviceQ — q: адрес, подсеть или диапазон «a-b» — по адресу; иначе часть имени DNS или MAC.
func deviceQ(raw string) (from, to, text string) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", ""
	}
	if f, t, _, e := ParseScanTarget(s); e == nil || errors.Is(e, ErrScanTooWide) {
		if strings.Contains(s, "/") { // подсеть — вместе с адресом сети и широковещательным
			p := netip.MustParsePrefix(s).Masked()
			last := p.Addr()
			for i := 0; i < 32-p.Bits(); i++ {
				last = setBit(last, i)
			}
			return p.Addr().String(), last.String(), ""
		}
		return f.String(), t.String(), ""
	}
	return "", "", strings.ToLower(s)
}

// Devices — узлы сегментов с фильтрами, сортировкой и страницами.
func (Store) Devices(ctx context.Context, tx pgx.Tx, tenant string, q DeviceQuery) ([]Device, int, error) {
	from, to, text := deviceQ(q.Q)
	rows, e := tx.Query(ctx, `WITH d AS (
SELECT h.network_id::text AS network,n.name AS network_name,host(n.cidr)||'/'||masklen(n.cidr) AS cidr,n.site_id::text AS site,COALESCE(st.name,'') AS site_name,n.collector_id::text AS collector,
 h.ip,h.mac,h.ptr_name,h.ports,h.icmp,
 CASE WHEN h.ports && ARRAY[135,445,3389,5985,5986] THEN 'windows' WHEN 22=ANY(h.ports) THEN 'linux' WHEN 161=ANY(h.ports) THEN 'network' WHEN h.ports && ARRAY[80,443] THEN 'web' ELSE 'unknown' END AS kind,
 h.state,h.first_seen,h.last_seen,h.disposition,h.disposition_reason,h.disposition_by,h.disposition_at,h.take_state,h.bind_component::text AS bind_component,h.auto_state,h.auto_kind,
 COALESCE(h.asset_uid::text,
  (SELECT f.asset_uid::text FROM inventory.record_facts12 f JOIN assets.assets a ON a.tenant_id=f.tenant_id AND a.asset_uid=f.asset_uid AND a.merged_into IS NULL AND a.retired_at IS NULL
   WHERE f.tenant_id=h.tenant_id AND f.section_name='network' AND f.field_name='addresses' AND jsonb_typeof(f.value)='array' AND f.value @> jsonb_build_array(jsonb_build_object('ip',host(h.ip))) LIMIT 1),
  (SELECT f.asset_uid::text FROM inventory.current_facts f JOIN assets.assets a ON a.tenant_id=f.tenant_id AND a.asset_uid=f.asset_uid AND a.merged_into IS NULL AND a.retired_at IS NULL
   WHERE f.tenant_id=h.tenant_id AND f.section_name='network' AND f.fact_key LIKE '%.addresses' AND f.value LIKE '[%' AND f.value::jsonb @> jsonb_build_array(jsonb_build_object('ip',host(h.ip))) LIMIT 1)) AS asset,
 (SELECT count(*) FROM sources.remote_targets t WHERE t.tenant_id=h.tenant_id AND t.address=h.ip AND t.state<>'disabled')::int AS targets
FROM sources.discovery_hosts h JOIN sources.discovery_networks n ON n.tenant_id=h.tenant_id AND n.network_id=h.network_id
LEFT JOIN scope.sites st ON st.tenant_id=n.tenant_id AND st.site_id=n.site_id
WHERE h.tenant_id=$1 AND ($2='' OR n.site_id::text=$2) AND ($3='' OR n.collector_id::text=$3) AND ($4='' OR h.network_id::text=$4)
 AND ($5='' OR h.ip BETWEEN NULLIF($5,'')::inet AND NULLIF($6,'')::inet)
 AND ($7='' OR position($7 in COALESCE(h.ptr_name,''))>0 OR position($7 in COALESCE(h.mac,''))>0)
 AND ($9='' OR h.state=$9) AND ($10=0 OR $10=ANY(h.ports))
 AND ($11::timestamptz IS NULL OR h.last_seen >= $11) AND ($12::timestamptz IS NULL OR h.first_seen <= $12)),
s AS (SELECT d.*,COALESCE((SELECT array_agg(DISTINCT sv.name ORDER BY sv.name) FROM cmdb.bindings b JOIN cmdb.components c ON c.tenant_id=b.tenant_id AND c.component_id=b.component_id
  JOIN cmdb.environments en ON en.tenant_id=c.tenant_id AND en.environment_id=c.environment_id JOIN cmdb.services sv ON sv.tenant_id=en.tenant_id AND sv.service_uid=en.service_uid
  WHERE b.tenant_id=$1 AND b.asset_uid::text=d.asset AND b.status='active'),'{}') AS systems FROM d)
SELECT network,network_name,cidr,site,site_name,collector,host(ip),mac,ptr_name,ports,icmp,kind,state,first_seen,last_seen,disposition,disposition_reason,disposition_by,disposition_at,
 take_state,asset,systems,bind_component,targets,auto_state,auto_kind,count(*) OVER()
FROM s WHERE ($8='' OR ($8='ignored' AND disposition='ignored') OR ($8='new' AND disposition='new' AND asset IS NULL)
  OR ($8='taken' AND disposition<>'ignored' AND (disposition='taken' OR asset IS NOT NULL))) AND ($13='' OR kind=$13) AND ($14='' OR (asset IS NOT NULL)=($14='true')) AND ($15='' OR (cardinality(systems)>0)=($15='true'))
 AND ($21='' OR ($21='problem' AND auto_state IN ('no_credential','credentials_failed','platform_no_credential')) OR auto_state=$21)
ORDER BY
 CASE WHEN $20='network' THEN lower(network_name) END, CASE WHEN $20='network' THEN network END, CASE WHEN $20='site' THEN lower(site_name) END,
 CASE WHEN $20='disposition' THEN disposition END, CASE WHEN $20='kind' THEN kind END,
 CASE WHEN $16 IN ('','ip') AND NOT $17 THEN ip END, CASE WHEN $16 IN ('','ip') AND $17 THEN ip END DESC,
 CASE WHEN $16='ptr' AND NOT $17 THEN ptr_name END, CASE WHEN $16='ptr' AND $17 THEN ptr_name END DESC NULLS LAST,
 CASE WHEN $16='first_seen' AND NOT $17 THEN first_seen END, CASE WHEN $16='first_seen' AND $17 THEN first_seen END DESC,
 CASE WHEN $16='last_seen' AND NOT $17 THEN last_seen END, CASE WHEN $16='last_seen' AND $17 THEN last_seen END DESC,
 CASE WHEN $16='network' AND NOT $17 THEN lower(network_name) END, CASE WHEN $16='network' AND $17 THEN lower(network_name) END DESC,
 CASE WHEN $16='site' AND NOT $17 THEN lower(site_name) END, CASE WHEN $16='site' AND $17 THEN lower(site_name) END DESC,
 CASE WHEN $16='disposition' AND NOT $17 THEN disposition END, CASE WHEN $16='disposition' AND $17 THEN disposition END DESC,
 CASE WHEN $16='kind' AND NOT $17 THEN kind END, CASE WHEN $16='kind' AND $17 THEN kind END DESC,
 ip,network
OFFSET $18 LIMIT $19`, tenant, q.Site, q.Collector, q.Network, from, to, text, q.Disposition, q.State, q.Port, q.SeenFrom, q.SeenTo, q.Kind, q.InRegistry, q.Bound, q.Sort, q.Desc, q.Offset, q.Limit, q.Group, q.Auto)
	if e != nil {
		return nil, 0, e
	}
	defer rows.Close()
	out, total := []Device{}, 0
	for rows.Next() {
		var d Device
		var ports []int32
		if e = rows.Scan(&d.Network, &d.NetworkName, &d.CIDR, &d.Site, &d.SiteName, &d.Collector, &d.IP, &d.MAC, &d.PTR, &ports, &d.ICMP, &d.Kind, &d.State, &d.FirstSeen, &d.LastSeen,
			&d.Disposition, &d.Reason, &d.DecidedBy, &d.DecidedAt, &d.TakeState, &d.Asset, &d.Systems, &d.BindPending, &d.Targets, &d.AutoState, &d.AutoKind, &total); e != nil {
			return nil, 0, e
		}
		d.Ports = make([]int, len(ports))
		for i, p := range ports {
			d.Ports[i] = int(p)
		}
		if d.Systems == nil {
			d.Systems = []string{}
		}
		out = append(out, d)
	}
	if e = rows.Err(); e != nil {
		return nil, 0, e
	}
	rows.Close()
	assets := []string{}
	for _, d := range out {
		if d.Asset != nil {
			assets = append(assets, *d.Asset)
		}
	}
	silent, e := AgentSilence(ctx, tx, tenant, assets)
	if e != nil {
		return nil, 0, e
	}
	for i := range out {
		if out[i].Asset == nil {
			continue
		}
		if last, ok := silent[*out[i].Asset]; ok && last != nil && time.Since(*last) > AgentSilentAfter {
			out[i].AgentSilentSince = last
		}
	}
	return out, total, nil
}

// DeviceRef — узел в групповом действии.
type DeviceRef struct {
	Network string `json:"network_id"`
	IP      string `json:"ip"`
}

// DeviceOutcome — итог действия по одному узлу.
type DeviceOutcome struct {
	Network string  `json:"network_id"`
	IP      string  `json:"ip"`
	Result  string  `json:"result"` // done|skipped|failed
	Code    string  `json:"code,omitempty"`
	Target  *string `json:"target_id,omitempty"`
	Asset   *string `json:"asset_uid,omitempty"`
	Install *string `json:"install_id,omitempty"` // C58.05
}

// ValidRefs — 1…500 различных узлов.
func ValidRefs(items []DeviceRef) bool {
	if len(items) < 1 || len(items) > 500 {
		return false
	}
	seen := map[string]bool{}
	for _, x := range items {
		a, e := netip.ParseAddr(x.IP)
		if !identifier.Valid(x.Network) || e != nil || !a.Is4() || seen[x.Network+x.IP] {
			return false
		}
		seen[x.Network+x.IP] = true
	}
	return true
}

func cleanReason(s string) (string, bool) {
	s = strings.TrimSpace(s)
	n := utf8.RuneCountInString(s)
	return s, n >= 1 && n <= 256 && !strings.ContainsAny(s, "\x00\r\n")
}

// IgnoreDevices — «Игнорировать» (причина обязательна) или «Вернуть» (ignore=false → new); узлы в учёте не трогаются.
func (Store) IgnoreDevices(ctx context.Context, tx pgx.Tx, tenant, actor string, items []DeviceRef, ignore bool, reason string) ([]DeviceOutcome, error) {
	if ignore {
		var ok bool
		if reason, ok = cleanReason(reason); !ok {
			return nil, domain.Invalid
		}
	}
	out := []DeviceOutcome{}
	for _, x := range items {
		var tag interface{ RowsAffected() int64 }
		var e error
		if ignore {
			tag, e = tx.Exec(ctx, `UPDATE sources.discovery_hosts SET disposition='ignored',disposition_reason=$4,disposition_by=$5,disposition_at=now()
WHERE tenant_id=$1 AND network_id=$2 AND ip=$3::inet AND disposition='new'`, tenant, x.Network, x.IP, reason, actor)
		} else {
			tag, e = tx.Exec(ctx, `UPDATE sources.discovery_hosts SET disposition='new',disposition_reason=NULL,disposition_by=$4,disposition_at=now()
WHERE tenant_id=$1 AND network_id=$2 AND ip=$3::inet AND disposition='ignored'`, tenant, x.Network, x.IP, actor)
		}
		if e != nil {
			return nil, e
		}
		o := DeviceOutcome{Network: x.Network, IP: x.IP, Result: "done"}
		if tag.RowsAffected() == 0 {
			o.Result, o.Code = "skipped", deviceSkipCode(ctx, tx, tenant, x)
		}
		out = append(out, o)
	}
	return out, nil
}

// deviceSkipCode — почему действие не применилось: NOT_FOUND, TAKEN, IGNORED или NOT_IGNORED.
func deviceSkipCode(ctx context.Context, tx pgx.Tx, tenant string, x DeviceRef) string {
	var d string
	if e := tx.QueryRow(ctx, `SELECT disposition FROM sources.discovery_hosts WHERE tenant_id=$1 AND network_id=$2 AND ip=$3::inet`, tenant, x.Network, x.IP).Scan(&d); e != nil {
		return "NOT_FOUND"
	}
	return map[string]string{"taken": "TAKEN", "ignored": "IGNORED", "new": "NOT_IGNORED"}[d]
}

// CollectInput — «Собрать подробно»: способ по открытым портам (auto) или заданный; учётка — первая подходящая в
// области (collector, сегмент) или заданная. Отпечаток SSH и сертификат WinRM — при первом подключении (как в C51.03).
type CollectInput struct {
	Kind       string `json:"kind,omitempty"`          // auto (по портам) | ssh | winrm | snmp
	Credential string `json:"credential_id,omitempty"` // пусто — подходящая по области
	Interval   int    `json:"interval_seconds,omitempty"`
}

func autoKind(ports []int32) string {
	has := func(p int32) bool {
		for _, x := range ports {
			if x == p {
				return true
			}
		}
		return false
	}
	switch {
	case has(5986) || has(5985):
		return "winrm"
	case has(22):
		return "ssh"
	case has(161):
		return "snmp"
	}
	return ""
}

// CredentialFor — подходящая учётка сбора для collector и сегмента (наименьшая область — сначала).
func CredentialFor(ctx context.Context, tx pgx.Tx, tenant, kind, collector, network string) (string, error) {
	var id string
	e := tx.QueryRow(ctx, `SELECT credential_id::text FROM sources.collect_credentials
WHERE tenant_id=$1 AND kind=$2 AND active AND purpose='collect' AND (scope_all OR $3::uuid=ANY(scope_collectors) OR $4::uuid=ANY(scope_networks))
ORDER BY ($4::uuid=ANY(scope_networks)) DESC,($3::uuid=ANY(scope_collectors)) DESC,lower(name),credential_id LIMIT 1`, tenant, kind, collector, network).Scan(&id)
	if errors.Is(e, pgx.ErrNoRows) {
		return "", nil
	}
	return id, e
}

// CollectDevices — цели сбора группой; узел без подходящего способа или учётки — skipped с кодом.
func (st Store) CollectDevices(ctx context.Context, tx pgx.Tx, tenant string, items []DeviceRef, in CollectInput) ([]DeviceOutcome, error) {
	if in.Kind != "" && in.Kind != "auto" && in.Kind != "ssh" && in.Kind != "winrm" && in.Kind != "snmp" || in.Credential != "" && !identifier.Valid(in.Credential) {
		return nil, domain.Invalid
	}
	out := []DeviceOutcome{}
	for _, x := range items {
		o := DeviceOutcome{Network: x.Network, IP: x.IP, Result: "skipped"}
		var collector, disposition string
		var ports []int32
		e := tx.QueryRow(ctx, `SELECT n.collector_id::text,h.ports,h.disposition FROM sources.discovery_hosts h JOIN sources.discovery_networks n USING(tenant_id,network_id)
WHERE h.tenant_id=$1 AND h.network_id=$2 AND h.ip=$3::inet AND n.active`, tenant, x.Network, x.IP).Scan(&collector, &ports, &disposition)
		if errors.Is(e, pgx.ErrNoRows) {
			o.Code = "NOT_FOUND"
			out = append(out, o)
			continue
		}
		if e != nil {
			return nil, e
		}
		if disposition == "ignored" {
			o.Code = "IGNORED"
			out = append(out, o)
			continue
		}
		kind := in.Kind
		if kind == "" || kind == "auto" {
			// №172: на узле с агентом цель не нужна; платформа (ESXi и т. п.) собирается целью платформы, а не SSH
			if asset, e := assetByIP(ctx, tx, tenant, x.IP); e != nil {
				return nil, e
			} else if asset != nil {
				if agent, e := hasAgent(ctx, tx, tenant, *asset); e != nil {
					return nil, e
				} else if agent {
					o.Code = "AGENT_PRESENT"
					out = append(out, o)
					continue
				}
			}
			if in.Credential == "" {
				var ptr *string
				if e = tx.QueryRow(ctx, "SELECT ptr_name FROM sources.discovery_hosts WHERE tenant_id=$1 AND network_id=$2 AND ip=$3::inet", tenant, x.Network, x.IP).Scan(&ptr); e != nil {
					return nil, e
				}
				if kind, e = platformOf(ctx, tx, tenant, x.Network, x.IP, ports, ptr); e != nil {
					return nil, e
				}
			}
			if kind == "" {
				kind = autoKind(ports)
			}
		}
		if kind == "" {
			o.Code = "NO_METHOD" // нет открытых 22/5985/5986/161
			out = append(out, o)
			continue
		}
		cred := in.Credential
		if cred == "" {
			if cred, e = CredentialFor(ctx, tx, tenant, kind, collector, x.Network); e != nil {
				return nil, e
			}
		} else {
			var ok bool
			if e = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM sources.collect_credentials WHERE tenant_id=$1 AND credential_id=$2 AND kind=$3 AND active AND purpose='collect'
AND (scope_all OR $4::uuid=ANY(scope_collectors) OR $5::uuid=ANY(scope_networks)))`, tenant, cred, kind, collector, x.Network).Scan(&ok); e != nil {
				return nil, e
			}
			if !ok {
				cred = ""
			}
		}
		if cred == "" {
			o.Code = "NO_CREDENTIAL" // нет учётки этого способа в области collector/сегмента
			out = append(out, o)
			continue
		}
		network := x.Network
		in2 := RemoteTargetInput{Collector: collector, Network: &network, Address: x.IP, Kind: kind, Credential: cred, Interval: in.Interval}
		if _, e = tx.Exec(ctx, "SAVEPOINT collect_device"); e != nil {
			return nil, e
		}
		t, e := st.CreateTarget(ctx, tx, tenant, in2)
		if e != nil {
			if _, re := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT collect_device"); re != nil {
				return nil, re
			}
			switch {
			case errors.Is(e, ErrTargetExists):
				o.Code = "TARGET_EXISTS"
			case errors.Is(e, domain.Invalid):
				o.Code, o.Result = "INVALID", "failed"
			default:
				return nil, e
			}
			out = append(out, o)
			continue
		}
		o.Result, o.Target = "done", &t.ID
		out = append(out, o)
	}
	return out, nil
}

// CredentialScope — область и назначение учётки.
type CredentialScope struct {
	All        bool     `json:"all"`
	Collectors []string `json:"collector_ids"`
	Networks   []string `json:"network_ids"`
}

// checkScope — область: all или списки существующих collector/сегментов (вместе не пусто).
func checkScope(ctx context.Context, tx pgx.Tx, tenant string, s CredentialScope) (CredentialScope, error) {
	if s.Collectors == nil {
		s.Collectors = []string{}
	}
	if s.Networks == nil {
		s.Networks = []string{}
	}
	if len(s.Collectors) > 64 || len(s.Networks) > 256 || (!s.All && len(s.Collectors)+len(s.Networks) == 0) || (s.All && len(s.Collectors)+len(s.Networks) > 0) {
		return s, domain.Invalid
	}
	for _, c := range s.Collectors {
		var ok bool
		if !identifier.Valid(c) {
			return s, domain.Invalid
		}
		if e := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM sources.sources WHERE tenant_id=$1 AND source_id=$2 AND source_kind='collector')", tenant, c).Scan(&ok); e != nil || !ok {
			return s, firstErr(e, domain.Invalid)
		}
	}
	for _, n := range s.Networks {
		var ok bool
		if !identifier.Valid(n) {
			return s, domain.Invalid
		}
		if e := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM sources.discovery_networks WHERE tenant_id=$1 AND network_id=$2)", tenant, n).Scan(&ok); e != nil || !ok {
			return s, firstErr(e, domain.Invalid)
		}
	}
	return s, nil
}

// SetCredentialScope — «этот коллектор, эти сети»; для install область «все» запрещена (ограничение БД).
func (Store) SetCredentialScope(ctx context.Context, tx pgx.Tx, tenant, id, revision string, s CredentialScope) error {
	s, e := checkScope(ctx, tx, tenant, s)
	if e != nil {
		return e
	}
	tag, e := tx.Exec(ctx, `UPDATE sources.collect_credentials SET scope_all=$4,scope_collectors=$5::uuid[],scope_networks=$6::uuid[],revision=revision+1
WHERE tenant_id=$1 AND credential_id=$2 AND revision::text=$3`, tenant, id, revision, s.All, s.Collectors, s.Networks)
	if e != nil {
		return discoveryConflict(e) // install + all — нарушение collect_credential_install_scope → Invalid
	}
	if tag.RowsAffected() == 0 {
		if _, e = (Store{}).Credential(ctx, tx, tenant, id); e != nil {
			return e
		}
		return domain.Revision
	}
	return nil
}

func firstErr(e, fallback error) error {
	if e != nil {
		return e
	}
	return fallback
}

// LinkRegisteredHosts — узлы сегмента со статусом «не в учёте», адрес которых уже есть в реестре (по сетевому разделу профиля),
// переводятся в «в учёте» с этим активом: иначе «Не в учёте» и счётчики показывают узлы реестра (ISSUES №174).
func LinkRegisteredHosts(ctx context.Context, tx pgx.Tx, tenant, network string) error {
	_, e := tx.Exec(ctx, `UPDATE sources.discovery_hosts h SET disposition='taken',asset_uid=m.asset_uid,disposition_at=now(),disposition_by='registry'
FROM (SELECT h2.network_id,h2.ip,(SELECT f.asset_uid FROM inventory.record_facts12 f JOIN assets.assets a ON a.tenant_id=f.tenant_id AND a.asset_uid=f.asset_uid AND a.merged_into IS NULL AND a.retired_at IS NULL
   WHERE f.tenant_id=h2.tenant_id AND f.section_name='network' AND f.field_name='addresses' AND jsonb_typeof(f.value)='array' AND f.value @> jsonb_build_array(jsonb_build_object('ip',host(h2.ip))) LIMIT 1) AS asset_uid
  FROM sources.discovery_hosts h2 WHERE h2.tenant_id=$1 AND h2.network_id=$2 AND h2.disposition='new' AND h2.asset_uid IS NULL) m
WHERE h.tenant_id=$1 AND h.network_id=m.network_id AND h.ip=m.ip AND m.asset_uid IS NOT NULL`, tenant, network)
	return e
}
