package sources

import (
	"context"
	"net/netip"

	"github.com/jackc/pgx/v5"
)

// ProbeScope — ISSUES №225: что collector вправе проверять на доступность (ping/TCP): включённые сегменты обнаружения
// этого collector и адреса его целей сбора (/32). Хосты вне них — из автономного аудита, другой сети или с ошибочным
// адресом — не проверяются, и тревоги «нет ответа» по ним не открываются.
func (s *MachineService) ProbeScope(ctx context.Context, tx pgx.Tx, tenant, collector string) ([]netip.Prefix, error) {
	rows, e := tx.Query(ctx, `SELECT cidr::text FROM sources.discovery_networks WHERE tenant_id=$1 AND collector_id=$2 AND active
UNION SELECT (address::cidr)::text FROM sources.remote_targets WHERE tenant_id=$1 AND collector_id=$2 AND state<>'disabled'`, tenant, collector)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []netip.Prefix{}
	for rows.Next() {
		var c string
		if e = rows.Scan(&c); e != nil {
			return nil, e
		}
		if p, err := netip.ParsePrefix(c); err == nil {
			out = append(out, p.Masked())
		}
	}
	return out, rows.Err()
}

// InProbeScope — адрес внутри одного из префиксов ProbeScope.
func InProbeScope(scope []netip.Prefix, a netip.Addr) bool {
	for _, p := range scope {
		if p.Contains(a) {
			return true
		}
	}
	return false
}
