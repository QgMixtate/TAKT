package sources

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
)

// C58.04 «Взять в учёт» (decisions/C58-collector-discovery.md, раздел 5): актив создаётся обычным подписанным
// наблюдением C03 от collector подсети (origin — сам collector, запись host/«discovered:<сегмент>:<адрес>», разделы
// identity по PTR и network с адресом и MAC). Центр не подписывает данные за источник; сведение — как всегда: слабые
// признаки (имя, MAC, адрес) не сливают автоматически — совпадение уходит в «Разбор конфликтов».

// TakeLocalPrefix — префикс записи источника для взятого в учёт узла.
const TakeLocalPrefix = "discovered:"

// TakeLocalID — запись источника узла сегмента.
func TakeLocalID(network, ip string) string { return TakeLocalPrefix + network + ":" + ip }

// ParseTakeLocalID — обратное TakeLocalID.
func ParseTakeLocalID(local string) (network, ip string, ok bool) {
	rest, found := strings.CutPrefix(local, TakeLocalPrefix)
	if !found {
		return "", "", false
	}
	network, ip, found = strings.Cut(rest, ":")
	a, e := netip.ParseAddr(ip)
	return network, ip, found && identifier.Valid(network) && e == nil && a.Is4()
}

// TakeDevices — «Взять в учёт» (component — «Привязать к компоненту», пусто — без привязки). Узел, уже найденный в
// реестре по адресу, сразу помечается взятым (Asset в итоге — для привязки вызывающим); иначе — запрос collector.
func (Store) TakeDevices(ctx context.Context, tx pgx.Tx, tenant, actor string, items []DeviceRef, component string) ([]DeviceOutcome, error) {
	if component != "" && !identifier.Valid(component) {
		return nil, domain.Invalid
	}
	var comp *string
	if component != "" {
		comp = &component
	}
	out := []DeviceOutcome{}
	for _, x := range items {
		o := DeviceOutcome{Network: x.Network, IP: x.IP, Result: "skipped"}
		var disposition string
		var take, asset *string
		e := tx.QueryRow(ctx, `SELECT h.disposition,h.take_state,COALESCE(h.asset_uid::text,
  (SELECT f.asset_uid::text FROM inventory.record_facts12 f JOIN assets.assets a ON a.tenant_id=f.tenant_id AND a.asset_uid=f.asset_uid AND a.merged_into IS NULL AND a.retired_at IS NULL
   WHERE f.tenant_id=h.tenant_id AND f.section_name='network' AND f.field_name='addresses' AND jsonb_typeof(f.value)='array' AND f.value @> jsonb_build_array(jsonb_build_object('ip',host(h.ip))) LIMIT 1),
  (SELECT f.asset_uid::text FROM inventory.current_facts f JOIN assets.assets a ON a.tenant_id=f.tenant_id AND a.asset_uid=f.asset_uid AND a.merged_into IS NULL AND a.retired_at IS NULL
   WHERE f.tenant_id=h.tenant_id AND f.section_name='network' AND f.fact_key LIKE '%.addresses' AND f.value LIKE '[%' AND f.value::jsonb @> jsonb_build_array(jsonb_build_object('ip',host(h.ip))) LIMIT 1))
FROM sources.discovery_hosts h JOIN sources.discovery_networks n USING(tenant_id,network_id) WHERE h.tenant_id=$1 AND h.network_id=$2 AND h.ip=$3::inet AND n.active FOR UPDATE OF h`,
			tenant, x.Network, x.IP).Scan(&disposition, &take, &asset)
		switch {
		case errors.Is(e, pgx.ErrNoRows):
			o.Code = "NOT_FOUND"
		case e != nil:
			return nil, e
		case disposition == "ignored":
			o.Code = "IGNORED"
		case take != nil && *take == "requested":
			o.Code = "TAKE_PENDING" // уже ждёт наблюдения collector
		case asset != nil:
			// уже в реестре (агент, сбор, ранее взят) — отмечаем; привязку к компоненту ставит вызывающий
			if _, e = tx.Exec(ctx, `UPDATE sources.discovery_hosts SET disposition='taken',take_state='observed',asset_uid=$4::uuid,disposition_by=$5,disposition_at=now(),disposition_reason=NULL
WHERE tenant_id=$1 AND network_id=$2 AND ip=$3::inet`, tenant, x.Network, x.IP, *asset, actor); e != nil {
				return nil, e
			}
			o.Result, o.Code, o.Asset = "done", "IN_REGISTRY", asset
		default:
			if _, e = tx.Exec(ctx, `UPDATE sources.discovery_hosts SET disposition='taken',take_state='requested',take_requested_at=now(),take_dispatched_at=NULL,bind_component=$4::uuid,
 disposition_by=$5,disposition_at=now(),disposition_reason=NULL WHERE tenant_id=$1 AND network_id=$2 AND ip=$3::inet`, tenant, x.Network, x.IP, comp, actor); e != nil {
				return nil, e
			}
			o.Result, o.Code = "done", "REQUESTED"
		}
		out = append(out, o)
	}
	return out, nil
}

// TakeItem — узел, который collector должен оформить наблюдением.
type TakeItem struct {
	Network   string    `json:"network_id"`
	IP        string    `json:"ip"`
	Prefix    int       `json:"prefix"` // длина префикса сегмента (для адреса в разделе network)
	MAC       *string   `json:"mac"`
	PTR       *string   `json:"ptr_name"`
	Site      string    `json:"site_id"`
	Scope     string    `json:"network_scope_id"`
	LocalID   string    `json:"source_local_id"`
	Requested time.Time `json:"requested_at"`
}

// TakeJobs — узлы сегментов collector, ждущие наблюдения (выданные больше 10 мин назад — повторно), до 100 за раз.
func (s *MachineService) TakeJobs(ctx context.Context, fp string) ([]TakeItem, error) {
	tx, e := s.Pool.Begin(ctx)
	if e != nil {
		return nil, e
	}
	defer tx.Rollback(ctx)
	actor, e := s.collectorActor(ctx, tx, fp)
	if e != nil {
		return nil, e
	}
	rows, e := tx.Query(ctx, `UPDATE sources.discovery_hosts h SET take_dispatched_at=now()
FROM sources.discovery_networks n WHERE n.tenant_id=h.tenant_id AND n.network_id=h.network_id AND h.tenant_id=$1 AND n.collector_id=$2 AND n.active
 AND (h.network_id,h.ip) IN (SELECT x.network_id,x.ip FROM sources.discovery_hosts x JOIN sources.discovery_networks y USING(tenant_id,network_id)
  WHERE x.tenant_id=$1 AND y.collector_id=$2 AND x.take_state='requested' AND (x.take_dispatched_at IS NULL OR x.take_dispatched_at < now()-interval '10 minutes')
  ORDER BY x.take_requested_at,x.ip LIMIT 100 FOR UPDATE OF x SKIP LOCKED)
RETURNING h.network_id::text,host(h.ip),masklen(n.cidr),h.mac,h.ptr_name,n.site_id::text,
 (SELECT ns.scope_id::text FROM scope.network_scopes ns WHERE ns.tenant_id=n.tenant_id AND ns.site_id=n.site_id ORDER BY ns.scope_id LIMIT 1),h.take_requested_at`, actor.Tenant, actor.Source)
	if e != nil {
		return nil, e
	}
	out := []TakeItem{}
	for rows.Next() {
		var t TakeItem
		var scope *string
		if e = rows.Scan(&t.Network, &t.IP, &t.Prefix, &t.MAC, &t.PTR, &t.Site, &scope, &t.Requested); e != nil {
			rows.Close()
			return nil, e
		}
		if scope == nil {
			continue // у площадки нет сетевой области — collector не смог бы зарегистрироваться; пропуск
		}
		t.Scope, t.LocalID = *scope, TakeLocalID(t.Network, t.IP)
		out = append(out, t)
	}
	rows.Close()
	if e = rows.Err(); e != nil {
		return nil, e
	}
	return out, tx.Commit(ctx)
}

// TakeObserved — центр принял наблюдение collector для записи «discovered:…»: узел взят, актив — из сведения (nil —
// запись ушла в «Разбор конфликтов»). Возвращает компонент для привязки (если просили) — привязку ставит вызывающий.
func (Store) TakeObserved(ctx context.Context, tx pgx.Tx, tenant, collector, local string, asset *string) (component *string, err error) {
	network, ip, ok := ParseTakeLocalID(local)
	if !ok {
		return nil, nil
	}
	e := tx.QueryRow(ctx, `SELECT h.bind_component::text FROM sources.discovery_hosts h JOIN sources.discovery_networks n USING(tenant_id,network_id)
WHERE h.tenant_id=$1 AND h.network_id=$2 AND h.ip=$3::inet AND n.collector_id=$4 FOR UPDATE OF h`, tenant, network, ip, collector).Scan(&component)
	if errors.Is(e, pgx.ErrNoRows) {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	if _, e = tx.Exec(ctx, `UPDATE sources.discovery_hosts SET take_state='observed',disposition='taken',asset_uid=COALESCE($4::uuid,asset_uid),
 bind_component=CASE WHEN $4::uuid IS NULL THEN bind_component ELSE NULL END WHERE tenant_id=$1 AND network_id=$2 AND ip=$3::inet`, tenant, network, ip, asset); e != nil {
		return nil, e
	}
	if asset == nil {
		return nil, nil // запись на разборе конфликтов: привязка — после того, как актив появится (вручную)
	}
	return component, nil
}
