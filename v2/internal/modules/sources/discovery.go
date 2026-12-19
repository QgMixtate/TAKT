package sources

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// C51 (ADR decisions/D13-discovery-policy.md): обследования сети. Подсеть заводит администратор, запуск — оператор
// или расписание; collector подсети забирает задание и сдаёт результат. Пределы D-13 проверяются здесь, на сервере.

const (
	DiscoveryRate      = 50   // проб в секунду на collector
	DiscoveryTimeoutMS = 1000 // тайм-аут одной пробы
	DiscoveryMaxPrefix = 22   // подсеть не шире /22
	DiscoveryMinPeriod = 60   // расписание не чаще раза в час (минуты)
	discoveryStale     = 2 * time.Hour
)

// DiscoveryPorts — TCP-порты пробы (D-13).
// ptrName — имя по обратному DNS в том виде, в каком его присылает collector (discovery.CleanPTR).
var ptrName = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]{0,62})(\.[a-z0-9_]([a-z0-9_-]{0,62}))*$`)

var DiscoveryPorts = []int{22, 80, 135, 161, 443, 445, 636, 3389, 5985, 5986, 6443, 8006, 8443} // C58.08: +636, 8443 (сертификаты TLS); C58.15: +6443 (Kubernetes), 8006 (Proxmox)

type DiscoveryNetwork struct {
	ID        string        `json:"network_id"`
	Site      string        `json:"site_id"`
	Collector string        `json:"collector_id"`
	Name      string        `json:"name"`
	CIDR      string        `json:"cidr"`
	Probes    []string      `json:"probes"`
	Schedule  *int          `json:"schedule_minutes"`
	Active    bool          `json:"active"`
	Auto      bool          `json:"auto_collect"` // C58.15: автосбор найденных узлов
	Revision  string        `json:"revision"`
	LastRun   *DiscoveryRun `json:"last_run"`
	Present   int           `json:"present_hosts"`
	Missing   int           `json:"missing_hosts"`
}

type DiscoveryNetworkInput struct {
	Site      string   `json:"site_id"`
	Collector string   `json:"collector_id"`
	Name      string   `json:"name"`
	CIDR      string   `json:"cidr"`
	Probes    []string `json:"probes"`
	Schedule  *int     `json:"schedule_minutes"`
}

type DiscoveryNetworkPatch struct {
	Revision string    `json:"revision"`
	Name     *string   `json:"name,omitempty"`
	Probes   *[]string `json:"probes,omitempty"`
	Schedule *int      `json:"schedule_minutes,omitempty"` // 0 — снять расписание
	Active   *bool     `json:"active,omitempty"`
	Auto     *bool     `json:"auto_collect,omitempty"` // C58.15
	CIDR     *string   `json:"cidr,omitempty"`         // №207: сменить сеть — только у сегмента без узлов и без идущего обнаружения
}

// ErrSegmentHasHosts — №207: у сегмента есть найденные узлы (сменить сеть или удалить нельзя — только отключить).
var ErrSegmentHasHosts = fmt.Errorf("sources: segment has discovered hosts: %w", domain.Conflict)

type DiscoveryRun struct {
	ID          string     `json:"run_id"`
	Network     string     `json:"network_id"`
	Trigger     string     `json:"trigger"`
	RequestedBy string     `json:"requested_by"`
	RequestedAt time.Time  `json:"requested_at"`
	State       string     `json:"state"`
	FinishedAt  *time.Time `json:"finished_at"`
	Addresses   *int       `json:"addresses"`
	Found       *int       `json:"found"`
	New         *int       `json:"new_hosts"`
	Missing     *int       `json:"missing"`
	Errors      []string   `json:"errors"`
}

type DiscoveryHost struct {
	IP        string    `json:"ip"`
	MAC       *string   `json:"mac"`
	Ports     []int     `json:"ports"`
	ICMP      bool      `json:"icmp"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	State     string    `json:"state"`
	// C21: подряд засчитанные пропуски (полные обследования без узла); missing — при DiscoveryMissAfter.
	Misses       int        `json:"misses"`
	MissingSince *time.Time `json:"missing_since"`
	// PTR — имя по обратному DNS из последнего обследования, где оно было (C57.03); nil — имени нет
	PTR *string `json:"ptr_name"`
	// Asset — актив реестра с этим адресом (по сетевым фактам инвентаризации); nil — узла в реестре нет (стенд №14)
	Asset *string `json:"asset_uid"`
}

// DiscoveryMissAfter — сколько подряд полных обследований без узла нужно, чтобы считать его пропавшим (C21.01:
// одного пропуска ICMP/TCP мало — узел мог быть выключен на минуту, а проба потеряна).
const DiscoveryMissAfter = 3

// DiscoveryHostEvent — переход присутствия узла (доказательство: какое обследование и когда).
type DiscoveryHostEvent struct {
	IP   string    `json:"ip"`
	Kind string    `json:"kind"`
	Run  string    `json:"run_id"`
	At   time.Time `json:"at"`
}

// DiscoveryJob — задание для collector.
type DiscoveryJob struct {
	Run       string   `json:"run_id"`
	Network   string   `json:"network_id"`
	CIDR      string   `json:"cidr"`
	Probes    []string `json:"probes"`
	Ports     []int    `json:"ports"`
	Rate      int      `json:"rate_per_second"`
	TimeoutMS int      `json:"timeout_ms"`
	// C58.03: «Сканировать сейчас» по части сегмента — только адреса from..to (CIDR — наименьшая подсеть, содержащая
	// диапазон: collector до C58.03 просканирует её целиком, но это внутри сегмента, а лишнее центр отбросит).
	RangeFrom string `json:"range_from,omitempty"`
	RangeTo   string `json:"range_to,omitempty"`
}

// FoundHost — узел из результата collector.
type FoundHost struct {
	IP    string    `json:"ip"`
	MAC   *string   `json:"mac,omitempty"`
	Ports []int     `json:"ports"`
	ICMP  bool      `json:"icmp"`
	PTR   string    `json:"ptr,omitempty"` // C57.03: имя по обратному DNS
	TLS   []TLSCert `json:"tls,omitempty"` // C58.08: сертификаты открытых TLS-портов
}

// TLSPorts — порты, на которых collector читает сертификат (C58.08).
var TLSPorts = []int{443, 636, 5986, 8443}

// TLSCert — сертификат сервера на порту найденного узла (как internal/discovery.TLSCert collector).
type TLSCert struct {
	Port       int       `json:"port"`
	SHA256     string    `json:"sha256"`
	Subject    string    `json:"subject"`
	Names      []string  `json:"names"`
	Issuer     string    `json:"issuer"`
	NotBefore  time.Time `json:"not_before"`
	NotAfter   time.Time `json:"not_after"`
	Key        string    `json:"key"`
	SigHash    string    `json:"sig_hash"`
	SelfSigned bool      `json:"self_signed"`
}

var sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)

func certText(s string, max int) bool {
	return len(s) <= max && utf8.ValidString(s) && !strings.ContainsAny(s, "\x00\r\n\t")
}

// validCert — сертификат открытого TLS-порта узла по правилам контракта; иначе не хранится (узел — хранится).
func validCert(c TLSCert, ports []int) bool {
	if !slices.Contains(TLSPorts, c.Port) || !slices.Contains(ports, c.Port) || !sha256Hex.MatchString(c.SHA256) || !certText(c.Subject, 256) || !certText(c.Issuer, 256) ||
		len(c.Names) > 32 || c.Key == "" || !certText(c.Key, 32) || c.SigHash == "" || !certText(c.SigHash, 32) || c.NotBefore.IsZero() || c.NotAfter.IsZero() {
		return false
	}
	for _, n := range c.Names {
		if n == "" || !certText(n, 253) {
			return false
		}
	}
	return true
}

func validProbes(p []string) bool {
	if len(p) < 1 || len(p) > 3 {
		return false
	}
	seen := map[string]bool{}
	for _, x := range p {
		if (x != "tcp" && x != "arp" && x != "icmp") || seen[x] {
			return false
		}
		seen[x] = true
	}
	return true
}

func validSchedule(s *int) bool { return s == nil || (*s >= DiscoveryMinPeriod && *s <= 10080) }

// parseNetwork — IPv4-подсеть не шире /22, адрес — адрес сети.
func parseNetwork(cidr string) (netip.Prefix, bool) {
	p, e := netip.ParsePrefix(strings.TrimSpace(cidr))
	if e != nil || !p.Addr().Is4() || p.Bits() < DiscoveryMaxPrefix || p.Masked() != p {
		return p, false
	}
	return p, true
}

// ErrTargetExists — на этом адресе уже есть неотключённая цель того же вида (стенд №17: вместо «Состояние изменилось»).
var ErrTargetExists = fmt.Errorf("sources: active collect target for this address exists: %w", domain.Conflict)

func discoveryConflict(e error) error {
	var pg *pgconn.PgError
	if errors.As(e, &pg) && pg.Code == "23505" && pg.ConstraintName == "remote_target_once" {
		return ErrTargetExists
	}
	if errors.As(e, &pg) && (pg.Code == "23505" || pg.Code == "23P01") {
		return domain.Conflict
	}
	if errors.As(e, &pg) && (pg.Code == "23503" || pg.Code == "23514") {
		return domain.Invalid
	}
	return e
}

func (Store) CreateDiscoveryNetwork(ctx context.Context, tx pgx.Tx, tenant string, in DiscoveryNetworkInput) (DiscoveryNetwork, error) {
	p, ok := parseNetwork(in.CIDR)
	name := strings.TrimSpace(in.Name)
	if !ok || !validProbes(in.Probes) || !validSchedule(in.Schedule) || name == "" || len([]rune(name)) > 128 || !identifier.Valid(in.Site) || !identifier.Valid(in.Collector) {
		return DiscoveryNetwork{}, domain.Invalid
	}
	var site string
	e := tx.QueryRow(ctx, "SELECT site_id::text FROM sources.sources WHERE tenant_id=$1 AND source_id=$2 AND source_kind='collector' AND state='active'", tenant, in.Collector).Scan(&site)
	if errors.Is(e, pgx.ErrNoRows) || (e == nil && site != in.Site) {
		return DiscoveryNetwork{}, domain.Invalid // collector должен быть активным и на той же площадке
	}
	if e != nil {
		return DiscoveryNetwork{}, e
	}
	id := identifier.New()
	if _, e = tx.Exec(ctx, "INSERT INTO sources.discovery_networks(tenant_id,network_id,site_id,collector_id,name,cidr,probes,schedule_minutes) VALUES($1,$2,$3,$4,$5,$6,$7,$8)",
		tenant, id, in.Site, in.Collector, name, p.String(), in.Probes, in.Schedule); e != nil {
		return DiscoveryNetwork{}, discoveryConflict(e)
	}
	return (Store{}).DiscoveryNetwork(ctx, tx, tenant, id)
}

func (Store) PatchDiscoveryNetwork(ctx context.Context, tx pgx.Tx, tenant, id string, in DiscoveryNetworkPatch) (DiscoveryNetwork, error) {
	if !identifier.Valid(id) {
		return DiscoveryNetwork{}, domain.NotFound
	}
	if in.Probes != nil && !validProbes(*in.Probes) || in.Schedule != nil && *in.Schedule != 0 && !validSchedule(in.Schedule) {
		return DiscoveryNetwork{}, domain.Invalid
	}
	var name *string
	if in.Name != nil {
		n := strings.TrimSpace(*in.Name)
		if n == "" || len([]rune(n)) > 128 {
			return DiscoveryNetwork{}, domain.Invalid
		}
		name = &n
	}
	var probes []string
	if in.Probes != nil {
		probes = *in.Probes
	}
	var cidr *string
	if in.CIDR != nil {
		p, ok := parseNetwork(*in.CIDR)
		if !ok {
			return DiscoveryNetwork{}, domain.Invalid
		}
		c := p.String()
		cidr = &c
		if e := segmentFree(ctx, tx, tenant, id); e != nil {
			return DiscoveryNetwork{}, e
		}
	}
	tag, e := tx.Exec(ctx, `UPDATE sources.discovery_networks SET name=COALESCE($4,name),cidr=COALESCE($9::cidr,cidr),probes=COALESCE($5,probes),
schedule_minutes=CASE WHEN $6::int IS NULL THEN schedule_minutes WHEN $6=0 THEN NULL ELSE $6 END,active=COALESCE($7,active),auto_collect=COALESCE($8,auto_collect),revision=revision+1
WHERE tenant_id=$1 AND network_id=$2 AND revision::text=$3`, tenant, id, in.Revision, name, probes, in.Schedule, in.Active, in.Auto, cidr)
	if e != nil {
		return DiscoveryNetwork{}, discoveryConflict(e)
	}
	if tag.RowsAffected() == 0 {
		var exists bool
		if e = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM sources.discovery_networks WHERE tenant_id=$1 AND network_id=$2)", tenant, id).Scan(&exists); e != nil {
			return DiscoveryNetwork{}, e
		}
		if exists {
			return DiscoveryNetwork{}, domain.Revision
		}
		return DiscoveryNetwork{}, domain.NotFound
	}
	return (Store{}).DiscoveryNetwork(ctx, tx, tenant, id)
}

func scanNetwork(row pgx.Row) (DiscoveryNetwork, error) {
	var n DiscoveryNetwork
	e := row.Scan(&n.ID, &n.Site, &n.Collector, &n.Name, &n.CIDR, &n.Probes, &n.Schedule, &n.Active, &n.Auto, &n.Revision, &n.Present, &n.Missing)
	return n, e
}

func (s Store) DiscoveryNetwork(ctx context.Context, tx pgx.Tx, tenant, id string) (DiscoveryNetwork, error) {
	if !identifier.Valid(id) {
		return DiscoveryNetwork{}, domain.NotFound
	}
	n, e := scanNetwork(tx.QueryRow(ctx, `SELECT n.network_id::text,n.site_id::text,n.collector_id::text,n.name,n.cidr::text,n.probes,n.schedule_minutes,n.active,n.auto_collect,n.revision::text,
(SELECT count(*) FROM sources.discovery_hosts h WHERE h.tenant_id=n.tenant_id AND h.network_id=n.network_id AND h.state='present')::int,
(SELECT count(*) FROM sources.discovery_hosts h WHERE h.tenant_id=n.tenant_id AND h.network_id=n.network_id AND h.state='missing')::int
FROM sources.discovery_networks n WHERE n.tenant_id=$1 AND n.network_id=$2`, tenant, id))
	if errors.Is(e, pgx.ErrNoRows) {
		return n, domain.NotFound
	}
	if e != nil {
		return n, e
	}
	runs, e := s.DiscoveryRuns(ctx, tx, tenant, id, 1)
	if e == nil && len(runs) == 1 {
		n.LastRun = &runs[0]
	}
	return n, e
}

func (s Store) DiscoveryNetworks(ctx context.Context, tx pgx.Tx, tenant string) ([]DiscoveryNetwork, error) {
	rows, e := tx.Query(ctx, `SELECT n.network_id::text,n.site_id::text,n.collector_id::text,n.name,n.cidr::text,n.probes,n.schedule_minutes,n.active,n.auto_collect,n.revision::text,
(SELECT count(*) FROM sources.discovery_hosts h WHERE h.tenant_id=n.tenant_id AND h.network_id=n.network_id AND h.state='present')::int,
(SELECT count(*) FROM sources.discovery_hosts h WHERE h.tenant_id=n.tenant_id AND h.network_id=n.network_id AND h.state='missing')::int
FROM sources.discovery_networks n WHERE n.tenant_id=$1 ORDER BY n.name, n.network_id`, tenant)
	if e != nil {
		return nil, e
	}
	out := []DiscoveryNetwork{}
	for rows.Next() {
		n, e := scanNetwork(rows)
		if e != nil {
			rows.Close()
			return nil, e
		}
		out = append(out, n)
	}
	rows.Close()
	if e = rows.Err(); e != nil {
		return nil, e
	}
	for i := range out {
		runs, e := s.DiscoveryRuns(ctx, tx, tenant, out[i].ID, 1)
		if e != nil {
			return nil, e
		}
		if len(runs) == 1 {
			out[i].LastRun = &runs[0]
		}
	}
	return out, nil
}

func (Store) DiscoveryRuns(ctx context.Context, tx pgx.Tx, tenant, network string, limit int) ([]DiscoveryRun, error) {
	rows, e := tx.Query(ctx, `SELECT run_id::text,network_id::text,trigger,requested_by,requested_at,state,finished_at,addresses,found,new_hosts,missing,errors
FROM sources.discovery_runs WHERE tenant_id=$1 AND network_id=$2 ORDER BY requested_at DESC, run_id LIMIT $3`, tenant, network, limit)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []DiscoveryRun{}
	for rows.Next() {
		var r DiscoveryRun
		if e = rows.Scan(&r.ID, &r.Network, &r.Trigger, &r.RequestedBy, &r.RequestedAt, &r.State, &r.FinishedAt, &r.Addresses, &r.Found, &r.New, &r.Missing, &r.Errors); e != nil {
			return nil, e
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (Store) DiscoveryHosts(ctx context.Context, tx pgx.Tx, tenant, network string) ([]DiscoveryHost, error) {
	rows, e := tx.Query(ctx, `SELECT host(h.ip),h.mac,h.ports,h.icmp,h.first_seen,h.last_seen,h.state,h.misses,h.missing_since,h.ptr_name,
 COALESCE((SELECT f.asset_uid::text FROM inventory.record_facts12 f JOIN assets.assets a ON a.tenant_id=f.tenant_id AND a.asset_uid=f.asset_uid AND a.merged_into IS NULL AND a.retired_at IS NULL
  WHERE f.tenant_id=h.tenant_id AND f.section_name='network' AND f.field_name='addresses' AND jsonb_typeof(f.value)='array' AND f.value @> jsonb_build_array(jsonb_build_object('ip',host(h.ip))) LIMIT 1),
 (SELECT f.asset_uid::text FROM inventory.current_facts f JOIN assets.assets a ON a.tenant_id=f.tenant_id AND a.asset_uid=f.asset_uid AND a.merged_into IS NULL AND a.retired_at IS NULL
  WHERE f.tenant_id=h.tenant_id AND f.section_name='network' AND f.fact_key LIKE '%.addresses' AND f.value LIKE '[%' AND f.value::jsonb @> jsonb_build_array(jsonb_build_object('ip',host(h.ip))) LIMIT 1))
FROM sources.discovery_hosts h WHERE h.tenant_id=$1 AND h.network_id=$2 ORDER BY h.ip`, tenant, network)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []DiscoveryHost{}
	for rows.Next() {
		var h DiscoveryHost
		if e = rows.Scan(&h.IP, &h.MAC, &h.Ports, &h.ICMP, &h.FirstSeen, &h.LastSeen, &h.State, &h.Misses, &h.MissingSince, &h.PTR, &h.Asset); e != nil {
			return nil, e
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// DiscoveryHostEvents — последние переходы присутствия узлов подсети (новые сверху).
func (Store) DiscoveryHostEvents(ctx context.Context, tx pgx.Tx, tenant, network string, limit int) ([]DiscoveryHostEvent, error) {
	rows, e := tx.Query(ctx, `SELECT host(ip),kind,run_id::text,at FROM sources.discovery_host_events WHERE tenant_id=$1 AND network_id=$2 ORDER BY at DESC, ip LIMIT $3`, tenant, network, limit)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []DiscoveryHostEvent{}
	for rows.Next() {
		var v DiscoveryHostEvent
		if e = rows.Scan(&v.IP, &v.Kind, &v.Run, &v.At); e != nil {
			return nil, e
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// segmentFree — №207: у сегмента нет найденных узлов и незавершённого обследования (блокирует строку сегмента).
func segmentFree(ctx context.Context, tx pgx.Tx, tenant, id string) error {
	var hosts, open bool
	e := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM sources.discovery_hosts h WHERE h.tenant_id=n.tenant_id AND h.network_id=n.network_id),
 EXISTS(SELECT 1 FROM sources.discovery_runs r WHERE r.tenant_id=n.tenant_id AND r.network_id=n.network_id AND r.state IN ('queued','running'))
FROM sources.discovery_networks n WHERE n.tenant_id=$1 AND n.network_id=$2 FOR UPDATE OF n`, tenant, id).Scan(&hosts, &open)
	switch {
	case errors.Is(e, pgx.ErrNoRows):
		return domain.NotFound
	case e != nil:
		return e
	case hosts:
		return ErrSegmentHasHosts
	case open:
		return ErrSegmentBusy
	}
	return nil
}

// DeleteDiscoveryNetwork — №207: удалить сегмент без найденных узлов, целей сбора и установок (с историей запусков).
// Сегмент с узлами — только отключить (active=false).
func (Store) DeleteDiscoveryNetwork(ctx context.Context, tx pgx.Tx, tenant, id string) error {
	if !identifier.Valid(id) {
		return domain.NotFound
	}
	if e := segmentFree(ctx, tx, tenant, id); e != nil {
		return e
	}
	if _, e := tx.Exec(ctx, "DELETE FROM sources.discovery_runs WHERE tenant_id=$1 AND network_id=$2", tenant, id); e != nil {
		return e
	}
	if _, e := tx.Exec(ctx, "DELETE FROM sources.discovery_networks WHERE tenant_id=$1 AND network_id=$2", tenant, id); e != nil {
		var pg *pgconn.PgError
		if errors.As(e, &pg) && pg.Code == "23503" { // цели сбора или установки агента на этом сегменте
			return ErrSegmentHasHosts
		}
		return e
	}
	return nil
}

// CancelDiscovery — снять из очереди или остановить идущее (№207): центр закрывает запуск как failed/cancelled,
// результат collector по нему больше не принимается (409, collector его отбрасывает), сегмент свободен для нового.
// Пропусков узлам это не засчитывает. Завершённое — Conflict.
func (Store) CancelDiscovery(ctx context.Context, tx pgx.Tx, tenant, network, run string) error {
	tag, e := tx.Exec(ctx, "UPDATE sources.discovery_runs SET state='failed',finished_at=now(),errors=ARRAY['cancelled'] WHERE tenant_id=$1 AND network_id=$2 AND run_id=$3 AND state IN ('queued','running')", tenant, network, run)
	if e != nil {
		return e
	}
	if tag.RowsAffected() == 0 {
		var ok bool
		if e = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM sources.discovery_runs WHERE tenant_id=$1 AND network_id=$2 AND run_id=$3)", tenant, network, run).Scan(&ok); e != nil {
			return e
		}
		if !ok {
			return domain.NotFound
		}
		return domain.Conflict
	}
	return nil
}

// StartDiscovery ставит обследование в очередь; одно незавершённое на подсеть (иначе Conflict).
func (Store) StartDiscovery(ctx context.Context, tx pgx.Tx, tenant, network, trigger, actor string) (string, error) {
	var active bool
	e := tx.QueryRow(ctx, "SELECT active FROM sources.discovery_networks WHERE tenant_id=$1 AND network_id=$2 FOR UPDATE", tenant, network).Scan(&active)
	if errors.Is(e, pgx.ErrNoRows) {
		return "", domain.NotFound
	}
	if e != nil {
		return "", e
	}
	if !active {
		return "", domain.Invalid
	}
	id := identifier.New()
	if _, e = tx.Exec(ctx, "INSERT INTO sources.discovery_runs(tenant_id,run_id,network_id,trigger,requested_by) VALUES($1,$2,$3,$4,$5)", tenant, id, network, trigger, actor); e != nil {
		return "", discoveryConflict(e)
	}
	return id, nil
}

// DiscoveryDue ставит в очередь обследования по расписанию (подсети, у которых последнее обследование старше периода)
// и закрывает зависшие (running дольше 2 ч) как failed. Возвращает число поставленных.
func (Store) DiscoveryDue(ctx context.Context, tx pgx.Tx, tenant string) (int, error) {
	if _, e := tx.Exec(ctx, `UPDATE sources.discovery_runs SET state='failed',finished_at=now(),errors=array_append(errors,'collector:timeout')
WHERE tenant_id=$1 AND state='running' AND claimed_at < now()-$2::interval`, tenant, discoveryStale.String()); e != nil {
		return 0, e
	}
	tag, e := tx.Exec(ctx, `INSERT INTO sources.discovery_runs(tenant_id,run_id,network_id,trigger,requested_by)
SELECT n.tenant_id,gen_random_uuid(),n.network_id,'schedule','schedule' FROM sources.discovery_networks n
WHERE n.tenant_id=$1 AND n.active AND n.schedule_minutes IS NOT NULL
AND NOT EXISTS(SELECT 1 FROM sources.discovery_runs r WHERE r.tenant_id=n.tenant_id AND r.network_id=n.network_id AND (r.state IN ('queued','running') OR r.requested_at > now()-make_interval(mins => n.schedule_minutes)))
ON CONFLICT DO NOTHING`, tenant)
	if e != nil {
		return 0, e
	}
	// C58.03: расписание площадки — все активные сегменты площадки, у которых не было обследования за период;
	// C58.07: со временем запуска — после последнего срока (сегодня/вчера в at_minute UTC, у еженедельного — в день недели
	// изменения расписания), если полного обследования с этого срока ещё не было
	site, e := tx.Exec(ctx, `INSERT INTO sources.discovery_runs(tenant_id,run_id,network_id,trigger,requested_by)
SELECT n.tenant_id,gen_random_uuid(),n.network_id,'site_schedule','schedule' FROM sources.discovery_networks n
JOIN sources.site_discovery_schedules s ON s.tenant_id=n.tenant_id AND s.site_id=n.site_id AND s.active
WHERE n.tenant_id=$1 AND n.active
AND (s.at_minute IS NULL OR sources.discovery_slot(s.at_minute, s.schedule_minutes, s.changed_at, now()) > s.changed_at)
AND NOT EXISTS(SELECT 1 FROM sources.discovery_runs r WHERE r.tenant_id=n.tenant_id AND r.network_id=n.network_id AND (r.state IN ('queued','running') OR (r.range_from IS NULL AND
 CASE WHEN s.at_minute IS NULL THEN r.requested_at > now()-make_interval(mins => s.schedule_minutes)
 ELSE r.requested_at >= sources.discovery_slot(s.at_minute, s.schedule_minutes, s.changed_at, now()) END)))
ON CONFLICT DO NOTHING`, tenant)
	if e != nil {
		return 0, e
	}
	// C58.15: площадка без своего расписания — по умолчанию раз в сутки в DefaultDiscoveryAt (UTC); снятое расписание
	// (строка с active=false) — без обследований по времени
	def, e := tx.Exec(ctx, `INSERT INTO sources.discovery_runs(tenant_id,run_id,network_id,trigger,requested_by)
SELECT n.tenant_id,gen_random_uuid(),n.network_id,'site_schedule','schedule' FROM sources.discovery_networks n
WHERE n.tenant_id=$1 AND n.active AND n.schedule_minutes IS NULL
AND NOT EXISTS(SELECT 1 FROM sources.site_discovery_schedules s WHERE s.tenant_id=n.tenant_id AND s.site_id=n.site_id)
AND sources.discovery_slot($2::int, 1440, n.created_at, now()) > n.created_at
AND NOT EXISTS(SELECT 1 FROM sources.discovery_runs r WHERE r.tenant_id=n.tenant_id AND r.network_id=n.network_id AND (r.state IN ('queued','running') OR (r.range_from IS NULL AND
 r.requested_at >= sources.discovery_slot($2::int, 1440, n.created_at, now()))))
ON CONFLICT DO NOTHING`, tenant, DefaultDiscoveryAt)
	if e != nil {
		return 0, e
	}
	return int(tag.RowsAffected() + site.RowsAffected() + def.RowsAffected()), nil
}

// DefaultDiscoveryAt — время обследования по умолчанию (минуты от полуночи UTC): 23:00 UTC = 02:00 по Москве.
const DefaultDiscoveryAt = 23 * 60

// coveringPrefix — наименьшая подсеть IPv4, содержащая оба адреса.
func coveringPrefix(from, to netip.Addr) netip.Prefix {
	for bits := 32; bits >= 0; bits-- {
		p, _ := from.Prefix(bits)
		if p.Contains(to) {
			return p
		}
	}
	return netip.PrefixFrom(netip.IPv4Unspecified(), 0)
}

// ClaimDiscovery выдаёт collector самое старое ожидающее обследование его подсетей (или ничего).
func (Store) ClaimDiscovery(ctx context.Context, tx pgx.Tx, tenant, collector string) (*DiscoveryJob, error) {
	var j DiscoveryJob
	e := tx.QueryRow(ctx, `UPDATE sources.discovery_runs r SET state='running',claimed_at=now()
FROM sources.discovery_networks n WHERE r.tenant_id=$1 AND n.tenant_id=r.tenant_id AND n.network_id=r.network_id AND n.collector_id=$2 AND n.active
AND r.run_id=(SELECT r2.run_id FROM sources.discovery_runs r2 JOIN sources.discovery_networks n2 USING(tenant_id,network_id)
  WHERE r2.tenant_id=$1 AND n2.collector_id=$2 AND n2.active AND r2.state='queued' ORDER BY r2.requested_at, r2.run_id LIMIT 1 FOR UPDATE OF r2 SKIP LOCKED)
RETURNING r.run_id::text,n.network_id::text,n.cidr::text,COALESCE(r.probes,n.probes),COALESCE(host(r.range_from),''),COALESCE(host(r.range_to),'')`, tenant, collector).Scan(&j.Run, &j.Network, &j.CIDR, &j.Probes, &j.RangeFrom, &j.RangeTo)
	if errors.Is(e, pgx.ErrNoRows) {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	j.Ports, j.Rate, j.TimeoutMS = slices.Clone(DiscoveryPorts), DiscoveryRate, DiscoveryTimeoutMS
	if j.RangeFrom != "" {
		from, e1 := netip.ParseAddr(j.RangeFrom)
		to, e2 := netip.ParseAddr(j.RangeTo)
		if e1 != nil || e2 != nil {
			return nil, errors.New("stored discovery range unreadable")
		}
		j.CIDR = coveringPrefix(from, to).String()
	}
	return &j, nil
}

// DiscoveryOutcome — итог приёма результата.
type DiscoveryOutcome struct {
	Run     string `json:"run_id"`
	Found   int    `json:"found"`
	New     int    `json:"new_hosts"`
	Missing int    `json:"missing"`
	Dropped int    `json:"dropped_out_of_scope"`
}

// CompleteDiscovery принимает результат обследования от collector этой подсети. Узлы вне подсети отбрасываются (scope
// не расширяется). Присутствие (C21): найденный узел — present, пропуски сброшены (был missing — «вернулся»);
// не найденный в ПОЛНОМ обследовании (без ошибок) получает пропуск, после DiscoveryMissAfter подряд — missing.
// Обследование с ошибками пропуски не засчитывает: отказ источника не делает узлы пропавшими.
// Повтор того же результата для завершённого обследования — без изменений (идемпотентно).
func (Store) CompleteDiscovery(ctx context.Context, tx pgx.Tx, tenant, collector, run string, addresses int, hosts []FoundHost, errs []string) (DiscoveryOutcome, error) {
	out := DiscoveryOutcome{Run: run}
	if !identifier.Valid(run) || addresses < 0 || len(hosts) > 1024 || len(errs) > 32 {
		return out, domain.Invalid
	}
	var network, cidr, state, rangeFrom, rangeTo, collectCredential string
	var found, newHosts, missing *int
	var collect bool
	e := tx.QueryRow(ctx, `SELECT r.network_id::text,n.cidr::text,r.state,r.found,r.new_hosts,r.missing,COALESCE(host(r.range_from),''),COALESCE(host(r.range_to),''),r.collect,COALESCE(r.collect_credential::text,'')
FROM sources.discovery_runs r JOIN sources.discovery_networks n USING(tenant_id,network_id)
WHERE r.tenant_id=$1 AND r.run_id=$2 AND n.collector_id=$3 FOR UPDATE OF r`, tenant, run, collector).Scan(&network, &cidr, &state, &found, &newHosts, &missing, &rangeFrom, &rangeTo, &collect, &collectCredential)
	if errors.Is(e, pgx.ErrNoRows) {
		return out, domain.NotFound
	}
	if e != nil {
		return out, e
	}
	if state == "done" || state == "failed" {
		if found != nil {
			out.Found, out.New, out.Missing = *found, *newHosts, *missing
		}
		return out, nil
	}
	if state != "running" {
		return out, domain.Conflict
	}
	prefix, _ := netip.ParsePrefix(cidr)
	inRange := func(a netip.Addr) bool { return true }
	var dbFrom, dbTo *string // NULL — весь сегмент
	if rangeFrom != "" {
		from, to := netip.MustParseAddr(rangeFrom), netip.MustParseAddr(rangeTo)
		inRange = func(a netip.Addr) bool { return from.Compare(a) <= 0 && a.Compare(to) <= 0 }
		dbFrom, dbTo = &rangeFrom, &rangeTo
	}
	clean := map[string]FoundHost{}
	for _, h := range hosts {
		a, e := netip.ParseAddr(h.IP)
		if e != nil || !a.Is4() || !prefix.Contains(a) || !inRange(a) {
			out.Dropped++
			continue
		}
		if h.MAC != nil {
			m := strings.ToLower(*h.MAC)
			if len(m) != 17 {
				h.MAC = nil
			} else {
				h.MAC = &m
			}
		}
		if h.PTR != "" {
			if len(h.PTR) > 253 || !ptrName.MatchString(h.PTR) {
				h.PTR = "" // имя не по правилам DNS (collector присылает строчными, без точки в конце) — не храним
			}
		}
		ports := []int{}
		for _, p := range h.Ports {
			if slices.Contains(DiscoveryPorts, p) && !slices.Contains(ports, p) {
				ports = append(ports, p)
			}
		}
		sort.Ints(ports)
		h.Ports = ports
		clean[a.String()] = h
	}
	cleanErrs := []string{}
	for _, x := range errs {
		if len(x) > 0 && len(x) <= 64 {
			cleanErrs = append(cleanErrs, x)
		}
	}
	var now time.Time
	if e = tx.QueryRow(ctx, "SELECT now()").Scan(&now); e != nil {
		return out, e
	}
	event := func(ip, kind string) error {
		_, e := tx.Exec(ctx, "INSERT INTO sources.discovery_host_events(tenant_id,network_id,ip,run_id,kind,at) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING", tenant, network, ip, run, kind, now)
		return e
	}
	for ip, h := range clean {
		var inserted, returned bool
		if e = tx.QueryRow(ctx, `WITH prev AS (SELECT state FROM sources.discovery_hosts WHERE tenant_id=$1 AND network_id=$2 AND ip=$3)
INSERT INTO sources.discovery_hosts(tenant_id,network_id,ip,mac,ports,icmp,first_seen,last_seen,last_run_id,state,ptr_name) VALUES($1,$2,$3,$4,$5,$6,$7,$7,$8,'present',NULLIF($9,''))
ON CONFLICT (tenant_id,network_id,ip) DO UPDATE SET mac=COALESCE(excluded.mac,sources.discovery_hosts.mac),ptr_name=COALESCE(excluded.ptr_name,sources.discovery_hosts.ptr_name),ports=excluded.ports,icmp=excluded.icmp,last_seen=excluded.last_seen,last_run_id=excluded.last_run_id,state='present',
 misses=0,missing_since=NULL,returns=sources.discovery_hosts.returns+CASE WHEN sources.discovery_hosts.state='missing' THEN 1 ELSE 0 END
RETURNING (xmax=0),COALESCE((SELECT state FROM prev),'')='missing'`, tenant, network, ip, h.MAC, h.Ports, h.ICMP, now, run, h.PTR).Scan(&inserted, &returned); e != nil {
			return out, discoveryConflict(e)
		}
		switch {
		case inserted:
			out.New++
			e = event(ip, "appeared")
		case returned:
			e = event(ip, "returned")
		}
		if e != nil {
			return out, e
		}
		// C58.08: сертификаты TLS-портов; другой отпечаток на том же адресе:порте — «впервые» заново
		seen := map[int]bool{}
		for _, c := range h.TLS {
			if seen[c.Port] || !validCert(c, h.Ports) {
				continue
			}
			seen[c.Port] = true
			if c.Names == nil {
				c.Names = []string{}
			}
			if _, e = tx.Exec(ctx, `INSERT INTO sources.discovery_certificates(tenant_id,network_id,ip,port,sha256,subject,names,issuer,not_before,not_after,key_alg,sig_hash,self_signed,first_seen,last_seen,last_run_id)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$14,$15)
ON CONFLICT (tenant_id,network_id,ip,port) DO UPDATE SET sha256=EXCLUDED.sha256,subject=EXCLUDED.subject,names=EXCLUDED.names,issuer=EXCLUDED.issuer,not_before=EXCLUDED.not_before,
 not_after=EXCLUDED.not_after,key_alg=EXCLUDED.key_alg,sig_hash=EXCLUDED.sig_hash,self_signed=EXCLUDED.self_signed,last_seen=EXCLUDED.last_seen,last_run_id=EXCLUDED.last_run_id,
 first_seen=CASE WHEN sources.discovery_certificates.sha256=EXCLUDED.sha256 THEN sources.discovery_certificates.first_seen ELSE EXCLUDED.first_seen END`,
				tenant, network, ip, c.Port, c.SHA256, c.Subject, c.Names, c.Issuer, c.NotBefore, c.NotAfter, c.Key, c.SigHash, c.SelfSigned, now, run); e != nil {
				return out, e
			}
		}
	}
	out.Found = len(clean)
	final := "done"
	switch {
	case len(clean) == 0 && len(cleanErrs) > 0:
		final = "failed" // ничего не найдено и есть ошибки — пропуски не засчитываются
	case len(cleanErrs) == 0:
		// полный проход: пропуск каждому present-узлу, которого нет в этом обследовании; на пороге — missing
		rows, e := tx.Query(ctx, `UPDATE sources.discovery_hosts SET misses=misses+1,
 state=CASE WHEN misses+1>=$4 THEN 'missing' ELSE state END, missing_since=CASE WHEN misses+1>=$4 THEN $5::timestamptz ELSE missing_since END
WHERE tenant_id=$1 AND network_id=$2 AND state='present' AND last_run_id<>$3 AND ($6::inet IS NULL OR (ip >= $6::inet AND ip <= $7::inet)) RETURNING host(ip),state`, tenant, network, run, DiscoveryMissAfter, now, dbFrom, dbTo)
		if e != nil {
			return out, e
		}
		gone, e := pgx.CollectRows(rows, func(r pgx.CollectableRow) (string, error) {
			var ip, st string
			e := r.Scan(&ip, &st)
			if st != "missing" {
				ip = ""
			}
			return ip, e
		})
		if e != nil {
			return out, e
		}
		for _, ip := range gone {
			if ip == "" {
				continue
			}
			out.Missing++
			if e = event(ip, "missing"); e != nil {
				return out, e
			}
		}
	}
	// обследование с ошибками, но с найденными узлами: найденные обновлены, пропуски не засчитаны (неполный проход)
	_, e = tx.Exec(ctx, `UPDATE sources.discovery_runs SET state=$3,finished_at=now(),addresses=$4,found=$5,new_hosts=$6,missing=$7,errors=$8 WHERE tenant_id=$1 AND run_id=$2`,
		tenant, run, final, addresses, out.Found, out.New, out.Missing, cleanErrs)
	if e != nil || len(clean) == 0 {
		return out, e
	}
	if e = LinkRegisteredHosts(ctx, tx, tenant, network); e != nil {
		return out, e
	}
	// C58.07: «Сканировать сейчас» с «собрать подробно» — найденным узлам цели сбора учёткой в области collector
	// (заданной или подходящей по портам); итог по узлам — в целях сбора, запрос — в аудите scan_requested.
	ips := make([]string, 0, len(clean))
	for ip := range clean {
		ips = append(ips, ip)
	}
	sort.Strings(ips)
	queued := map[string]bool{} // макет 64 «Собраны подробно»: узлы, которым поставлен сбор
	if collect {
		items := make([]DeviceRef, 0, len(ips))
		for _, ip := range ips {
			items = append(items, DeviceRef{Network: network, IP: ip})
		}
		got, e := (Store{}).CollectDevices(ctx, tx, tenant, items, CollectInput{Credential: collectCredential})
		if e != nil {
			return out, e
		}
		for _, o := range got {
			if o.Result == "done" {
				queued[o.IP] = true
			}
		}
	}
	// C58.15: автосбор найденных узлов сегмента (после «собрать подробно»: заданная учётка — раньше)
	auto, e := Store{}.AutoCollect(ctx, tx, tenant, network, ips)
	if e != nil {
		return out, e
	}
	for ip, st := range auto.States {
		if st == "target" || st == "platform" {
			queued[ip] = true
		}
	}
	_, e = tx.Exec(ctx, "UPDATE sources.discovery_runs SET collected=$3 WHERE tenant_id=$1 AND run_id=$2", tenant, run, len(queued))
	return out, e
}

// DiscoveryProgress — ход прохода от collector (макет 63): пройдено адресов и кто ответил; новые — кого нет среди узлов
// сегмента. Возвращает состояние запуска: не running (снят «Остановить», закрыт по тайм-ауту) — collector прекращает проход.
func (Store) DiscoveryProgress(ctx context.Context, tx pgx.Tx, tenant, collector, run string, addresses, done int, found []string) (string, error) {
	var state string
	e := tx.QueryRow(ctx, `UPDATE sources.discovery_runs r SET addresses=$4,progress_done=$5,progress_found=cardinality($6::inet[]),progress_at=now(),
 progress_new=(SELECT count(*) FROM unnest($6::inet[]) f(ip) WHERE NOT EXISTS (SELECT 1 FROM sources.discovery_hosts h WHERE h.tenant_id=r.tenant_id AND h.network_id=r.network_id AND h.ip=f.ip))
FROM sources.discovery_networks n WHERE r.tenant_id=$1 AND r.run_id=$2 AND n.tenant_id=r.tenant_id AND n.network_id=r.network_id AND n.collector_id=$3 AND r.state='running'
RETURNING r.state`, tenant, run, collector, addresses, done, found).Scan(&state)
	if errors.Is(e, pgx.ErrNoRows) {
		e = tx.QueryRow(ctx, `SELECT r.state FROM sources.discovery_runs r JOIN sources.discovery_networks n USING(tenant_id,network_id) WHERE r.tenant_id=$1 AND r.run_id=$2 AND n.collector_id=$3`, tenant, run, collector).Scan(&state)
		if errors.Is(e, pgx.ErrNoRows) {
			return "", domain.NotFound
		}
	}
	return state, e
}

// DiscoveryTenants — организации с заведёнными подсетями (для фоновой работы расписания).
func (Store) DiscoveryTenants(ctx context.Context, tx pgx.Tx) ([]string, error) {
	rows, e := tx.Query(ctx, "SELECT DISTINCT tenant_id::text FROM sources.discovery_networks")
	if e != nil {
		return nil, e
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// HostPresence — присутствие адреса актива по обследованию подсети (C21.02).
type HostPresence struct {
	Network      string     `json:"network_id"`
	NetworkName  string     `json:"network_name"`
	IP           string     `json:"ip"`
	State        string     `json:"state"`
	Misses       int        `json:"misses"`
	FirstSeen    time.Time  `json:"first_seen"`
	LastSeen     time.Time  `json:"last_seen"`
	MissingSince *time.Time `json:"missing_since"`
}

// DiscoveryPresence — узлы обследований с этими адресами (адреса актива из его сетевых фактов).
func (Store) DiscoveryPresence(ctx context.Context, tx pgx.Tx, tenant string, ips []string) ([]HostPresence, error) {
	out := []HostPresence{}
	if len(ips) == 0 {
		return out, nil
	}
	rows, e := tx.Query(ctx, `SELECT h.network_id::text,n.name,host(h.ip),h.state,h.misses,h.first_seen,h.last_seen,h.missing_since
FROM sources.discovery_hosts h JOIN sources.discovery_networks n USING(tenant_id,network_id)
WHERE h.tenant_id=$1 AND host(h.ip)=ANY($2::text[]) ORDER BY h.ip,n.name LIMIT 64`, tenant, ips)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	for rows.Next() {
		var p HostPresence
		if e = rows.Scan(&p.Network, &p.NetworkName, &p.IP, &p.State, &p.Misses, &p.FirstSeen, &p.LastSeen, &p.MissingSince); e != nil {
			return nil, e
		}
		out = append(out, p)
	}
	return out, rows.Err()
}
