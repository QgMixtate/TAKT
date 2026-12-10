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
	var kind string
	e := tx.QueryRow(ctx, `SELECT kind FROM sources.remote_targets WHERE tenant_id=$1 AND target_id=$2 AND collector_id=$3 FOR SHARE`, tenant, r.Target, collector).Scan(&kind)
	if errors.Is(e, pgx.ErrNoRows) || e == nil && kind != "snmp" {
		return out, domain.Unauthorized // чужая или не SNMP-цель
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
