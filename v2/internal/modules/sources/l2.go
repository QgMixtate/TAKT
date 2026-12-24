package sources

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/QgMixtate/surveyscan/v2/contracts"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
)

// SubmitL2 — C58.09: отчёт L2 устройства от collector (mTLS + подпись SURVEYSCAN-L2-V1). Цель — SNMP-цель этого
// collector; последний отчёт заменяет предыдущий, счётчики портов сдвигаются (прежние — в prev_*), сброс счётчика
// (новое меньше прежнего) или смена скорости начинают отсчёт заново.
func (s *MachineService) SubmitL2(ctx context.Context, fp string, raw []byte, now time.Time) (L2Result, error) {
	var out L2Result
	tx, e := s.Pool.Begin(ctx)
	if e != nil {
		return out, e
	}
	defer tx.Rollback(ctx)
	payload, actor, e := s.verifyCollectorSigned(ctx, tx, fp, raw, contracts.L2SignaturePrefix)
	if e != nil {
		return out, e
	}
	var r contracts.L2Report
	if e = strict(payload, &r); e != nil || r.Check(now) != nil {
		return out, domain.Invalid
	}
	if out, e = (Store{}).ApplyL2(ctx, tx, actor.Tenant, actor.Source, r, now); e != nil {
		return out, e
	}
	return out, tx.Commit(ctx)
}

type L2Result struct {
	ReportID string `json:"report_id"`
	Ports    int    `json:"ports"`
	Counters int    `json:"counters"`
}

func (Store) ApplyL2(ctx context.Context, tx pgx.Tx, tenant, collector string, r contracts.L2Report, now time.Time) (L2Result, error) {
	out := L2Result{ReportID: r.ReportID, Ports: len(r.Ports)}
	var device bool
	e := tx.QueryRow(ctx, `SELECT t.kind='snmp' OR t.kind='ssh' AND EXISTS(SELECT 1 FROM sources.agents a WHERE a.tenant_id=t.tenant_id AND a.source_id=t.agent_source_id AND a.inventory_platform='network/snmp')
FROM sources.remote_targets t WHERE t.tenant_id=$1 AND t.target_id=$2 AND t.collector_id=$3 FOR SHARE OF t`, tenant, r.Target, collector).Scan(&device)
	if errors.Is(e, pgx.ErrNoRows) || e == nil && !device {
		return out, domain.Unauthorized // чужая цель или не сетевое устройство (SNMP, командная строка SSH)
	}
	if e != nil {
		return out, e
	}
	var prevAt *time.Time
	if e = tx.QueryRow(ctx, `SELECT collected_at FROM sources.l2_devices WHERE tenant_id=$1 AND target_id=$2 FOR UPDATE`, tenant, r.Target).Scan(&prevAt); e != nil && !errors.Is(e, pgx.ErrNoRows) {
		return out, e
	}
	if prevAt != nil && !r.CollectedAt.After(*prevAt) {
		return out, nil // повтор или опоздавший отчёт — не откатываем
	}
	ports, _ := json.Marshal(r.Ports)
	neighbors, _ := json.Marshal(r.Neighbors)
	macs, _ := json.Marshal(r.MACs)
	if _, e = tx.Exec(ctx, `INSERT INTO sources.l2_devices(tenant_id,target_id,collector_id,report_id,collected_at,received_at,sys_name,sys_descr,ports,neighbors,macs)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
ON CONFLICT (tenant_id,target_id) DO UPDATE SET collector_id=EXCLUDED.collector_id,report_id=EXCLUDED.report_id,collected_at=EXCLUDED.collected_at,received_at=EXCLUDED.received_at,
 sys_name=EXCLUDED.sys_name,sys_descr=EXCLUDED.sys_descr,ports=EXCLUDED.ports,neighbors=EXCLUDED.neighbors,macs=EXCLUDED.macs`,
		tenant, r.Target, collector, r.ReportID, r.CollectedAt, now, r.SysName, r.SysDescr, ports, neighbors, macs); e != nil {
		return out, e
	}
	if _, e = tx.Exec(ctx, `DELETE FROM sources.l2_counters c WHERE c.tenant_id=$1 AND c.target_id=$2 AND NOT (c.if_index = ANY($3::int[]))`, tenant, r.Target, counterIndexes(r)); e != nil {
		return out, e
	}
	for _, p := range r.Ports {
		if p.InOctets == nil || p.OutOctets == nil {
			continue
		}
		out.Counters++
		if _, e = tx.Exec(ctx, `INSERT INTO sources.l2_counters(tenant_id,target_id,if_index,speed_mbps,at,in_octets,out_octets) VALUES($1,$2,$3,$4,$5,$6,$7)
ON CONFLICT (tenant_id,target_id,if_index) DO UPDATE SET
 prev_at=CASE WHEN EXCLUDED.in_octets>=sources.l2_counters.in_octets AND EXCLUDED.out_octets>=sources.l2_counters.out_octets AND EXCLUDED.speed_mbps=sources.l2_counters.speed_mbps THEN sources.l2_counters.at END,
 prev_in=CASE WHEN EXCLUDED.in_octets>=sources.l2_counters.in_octets AND EXCLUDED.out_octets>=sources.l2_counters.out_octets AND EXCLUDED.speed_mbps=sources.l2_counters.speed_mbps THEN sources.l2_counters.in_octets END,
 prev_out=CASE WHEN EXCLUDED.in_octets>=sources.l2_counters.in_octets AND EXCLUDED.out_octets>=sources.l2_counters.out_octets AND EXCLUDED.speed_mbps=sources.l2_counters.speed_mbps THEN sources.l2_counters.out_octets END,
 speed_mbps=EXCLUDED.speed_mbps,at=EXCLUDED.at,in_octets=EXCLUDED.in_octets,out_octets=EXCLUDED.out_octets`,
			tenant, r.Target, p.Index, int64(p.SpeedMbps), r.CollectedAt, *p.InOctets, *p.OutOctets); e != nil {
			return out, e
		}
	}
	return out, nil
}

func counterIndexes(r contracts.L2Report) []int32 {
	out := []int32{}
	for _, p := range r.Ports {
		if p.InOctets != nil && p.OutOctets != nil {
			out = append(out, int32(p.Index))
		}
	}
	return out
}

// PortLoad — загрузка порта по разнице счётчиков двух последних отчётов (бит/с; окно — секунды между отчётами).
type PortLoad struct {
	InBps, OutBps float64
	Window        float64
	At            time.Time
}

// L2Device — последний отчёт L2 устройства с адресом цели, активом (по источнику цели) и загрузкой портов.
type L2Device struct {
	Target      string
	Address     string
	Site        string
	Asset       *string
	CollectedAt time.Time
	SysName     string
	SysDescr    string
	Ports       []contracts.L2Port
	Neighbors   []contracts.L2Neighbor
	MACs        []contracts.L2MAC
	Load        map[int]PortLoad
}

func (Store) L2Devices(ctx context.Context, tx pgx.Tx, tenant string) ([]L2Device, error) {
	rows, e := tx.Query(ctx, `SELECT d.target_id::text,host(t.address),COALESCE(s.site_id::text,''),
 (SELECT r.asset_uid::text FROM assets.source_records r WHERE r.tenant_id=t.tenant_id AND r.source_id=t.agent_source_id AND r.resolution_state='resolved' AND r.asset_uid IS NOT NULL LIMIT 1),
 d.collected_at,d.sys_name,d.sys_descr,d.ports,d.neighbors,d.macs,
 COALESCE((SELECT jsonb_agg(jsonb_build_object('i',c.if_index,'in',(c.in_octets-c.prev_in)*8/extract(epoch FROM c.at-c.prev_at),'out',(c.out_octets-c.prev_out)*8/extract(epoch FROM c.at-c.prev_at),
   'w',extract(epoch FROM c.at-c.prev_at),'at',c.at))
  FROM sources.l2_counters c WHERE c.tenant_id=d.tenant_id AND c.target_id=d.target_id AND c.prev_at IS NOT NULL AND c.at>c.prev_at),'[]')
FROM sources.l2_devices d JOIN sources.remote_targets t ON t.tenant_id=d.tenant_id AND t.target_id=d.target_id AND t.state<>'disabled'
LEFT JOIN sources.sources s ON s.tenant_id=t.tenant_id AND s.source_id=t.collector_id
WHERE d.tenant_id=$1 ORDER BY d.sys_name,d.target_id`, tenant)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []L2Device{}
	for rows.Next() {
		var d L2Device
		var ports, neighbors, macs, load []byte
		if e = rows.Scan(&d.Target, &d.Address, &d.Site, &d.Asset, &d.CollectedAt, &d.SysName, &d.SysDescr, &ports, &neighbors, &macs, &load); e != nil {
			return nil, e
		}
		var loads []struct {
			I      int       `json:"i"`
			In     float64   `json:"in"`
			Out    float64   `json:"out"`
			Window float64   `json:"w"`
			At     time.Time `json:"at"`
		}
		if json.Unmarshal(ports, &d.Ports) != nil || json.Unmarshal(neighbors, &d.Neighbors) != nil || json.Unmarshal(macs, &d.MACs) != nil || json.Unmarshal(load, &loads) != nil {
			return nil, errors.New("stored l2 report unreadable")
		}
		d.Load = map[int]PortLoad{}
		for _, l := range loads {
			d.Load[l.I] = PortLoad{InBps: l.In, OutBps: l.Out, Window: l.Window, At: l.At}
		}
		out = append(out, d)
	}
	return out, rows.Err()
}
