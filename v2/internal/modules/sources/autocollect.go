package sources

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
)

// C58.15 «Автосбор» (решение пользователя 10.12: «да», вариант 1): коллектор собирает сам. После каждого обследования
// сегмента с включённым автосбором центр для каждого найденного узла:
//   - узел уже собирается (цель сбора) или на нём работает агент — ничего не делает;
//   - узнаёт платформу по портам и сертификату (Kubernetes 6443, Proxmox 8006, vCenter/ESXi, zVirt/oVirt, BMC) — цель
//     платформы, если есть учётка этого вида в области коллектора или сегмента;
//   - иначе способ по портам (WinRM, SSH, SNMP) и первая учётка в области — цель сбора с пометкой «авто»;
//   - нет способа или учётки — минимальная запись в реестре («Взять в учёт»: адрес, MAC, DNS-имя) с причиной.
// Учётка автоцели не подошла (отказ входа) — центр сам переключает цель на следующую учётку в области; учётки
// кончились — причина «учётки не подошли» и минимальная запись. Новая учётка подхватывается при следующем отказе.

// Состояния автосбора узла (discovery_hosts.auto_state).
const (
	AutoTarget         = "target"                 // собирается целью сбора
	AutoAgent          = "agent"                  // на узле агент — цель не нужна
	AutoPlatform       = "platform"               // собирается целью платформы
	AutoNoMethod       = "no_method"              // нет открытых 22/5985/5986/161 и не платформа
	AutoNoCredential   = "no_credential"          // нет учётки этого способа в области
	AutoCredsFailed    = "credentials_failed"     // все учётки в области не подошли
	AutoPlatformNoCred = "platform_no_credential" // платформа узнана, учётки её вида нет
)

var (
	vsphereHint = regexp.MustCompile(`(?i)vmware|vcenter|vcsa|(^|[.-])esxi?\d*([.-]|$)`)
	ovirtHint   = regexp.MustCompile(`(?i)ovirt|zvirt|(^|[.-])(hosted-)?engine\d*([.-]|$)`)
	bmcHint     = regexp.MustCompile(`(?i)idrac|(^|[^a-z])ilo\d*([^a-z]|$)|ibmc|xclarity|supermicro|(^|[.-])(bmc|ipmi|imm)\d*([.-]|$)`)
)

// PlatformKind — вид платформы узла по открытым портам, сертификатам TLS (subject, issuer, имена) и имени PTR;
// пусто — не платформа.
func PlatformKind(ports []int32, certs []string, ptr string) string {
	has := func(p int32) bool { return slices.Contains(ports, p) }
	text := strings.Join(append(certs, ptr), " ")
	switch {
	case has(6443):
		return "kubernetes"
	case has(8006):
		return "proxmox"
	case !has(443) && !has(8443):
		return ""
	case bmcHint.MatchString(text):
		return "redfish"
	case vsphereHint.MatchString(text):
		return "vsphere"
	case ovirtHint.MatchString(text):
		return "ovirt"
	}
	return ""
}

func platformKindPort(kind string) bool {
	return kind == "vsphere" || kind == "ovirt" || kind == "proxmox" || kind == "redfish" || kind == "kubernetes"
}

// platformOf — вид платформы узла обследования по портам, сертификатам TLS и имени PTR; пусто — не платформа.
func platformOf(ctx context.Context, tx pgx.Tx, tenant, network, ip string, ports []int32, ptr *string) (string, error) {
	rows, e := tx.Query(ctx, "SELECT subject||' '||issuer||' '||array_to_string(names,' ') FROM sources.discovery_certificates WHERE tenant_id=$1 AND network_id=$2 AND ip=$3::inet", tenant, network, ip)
	if e != nil {
		return "", e
	}
	certs, e := pgx.CollectRows(rows, pgx.RowTo[string])
	if e != nil {
		return "", e
	}
	name := ""
	if ptr != nil {
		name = *ptr
	}
	return PlatformKind(ports, certs, name), nil
}

// assetByIP — актив реестра с этим адресом (как в «Взять в учёт»).
func assetByIP(ctx context.Context, tx pgx.Tx, tenant, ip string) (*string, error) {
	var asset *string
	e := tx.QueryRow(ctx, `SELECT COALESCE(
  (SELECT f.asset_uid::text FROM inventory.record_facts12 f JOIN assets.assets a ON a.tenant_id=f.tenant_id AND a.asset_uid=f.asset_uid AND a.merged_into IS NULL AND a.retired_at IS NULL
   WHERE f.tenant_id=$1 AND f.section_name='network' AND f.field_name='addresses' AND jsonb_typeof(f.value)='array' AND f.value @> jsonb_build_array(jsonb_build_object('ip',$2::text)) LIMIT 1),
  (SELECT f.asset_uid::text FROM inventory.current_facts f JOIN assets.assets a ON a.tenant_id=f.tenant_id AND a.asset_uid=f.asset_uid AND a.merged_into IS NULL AND a.retired_at IS NULL
   WHERE f.tenant_id=$1 AND f.section_name='network' AND f.fact_key LIKE '%.addresses' AND f.value LIKE '[%' AND f.value::jsonb @> jsonb_build_array(jsonb_build_object('ip',$2::text)) LIMIT 1))`,
		tenant, ip).Scan(&asset)
	return asset, e
}

// hasAgent — у актива есть действующий агент на связи (не сбор через коллектор). №210: агент, молчащий дольше суток
// (истёк сертификат, остановлена служба), не считается — автосбор пробует другой способ, а «Обнаружение» пишет
// «агент не отвечает с …» (AgentSilence).
func hasAgent(ctx context.Context, tx pgx.Tx, tenant, asset string) (bool, error) {
	silent, e := AgentSilence(ctx, tx, tenant, []string{asset})
	if e != nil {
		return false, e
	}
	last, ok := silent[asset]
	return ok && last != nil && time.Since(*last) <= AgentSilentAfter, nil
}

// AgentSilentAfter — агент без связи дольше этого срока считается не отвечающим (как «связь: нет» в «Источниках»).
const AgentSilentAfter = 24 * time.Hour

// AgentSilence — последняя связь действующих агентов активов (актив → время; nil — агент ни разу не выходил на связь).
// В карте только активы, у которых есть агент.
func AgentSilence(ctx context.Context, tx pgx.Tx, tenant string, assets []string) (map[string]*time.Time, error) {
	out := map[string]*time.Time{}
	if len(assets) == 0 {
		return out, nil
	}
	rows, e := tx.Query(ctx, `SELECT r.asset_uid::text,max(GREATEST(s.last_contact_at,
 (SELECT h.last_contact_at FROM sources.heartbeat_state h WHERE h.tenant_id=s.tenant_id AND h.source_id=s.source_id AND h.generation_id=s.generation_id),
 (SELECT d.received_at FROM sources.runtime_diagnostics d WHERE d.tenant_id=s.tenant_id AND d.source_id=s.source_id AND d.generation_id=s.generation_id),
 s.last_successful_inventory_at,
 (SELECT max(p.last_successful_inventory_at) FROM sources.inventory_progress p WHERE p.tenant_id=s.tenant_id AND p.source_id=s.source_id)))
FROM assets.source_records r JOIN sources.sources s ON s.tenant_id=r.tenant_id AND s.source_id=r.source_id
JOIN sources.agents ag ON ag.tenant_id=s.tenant_id AND ag.source_id=s.source_id
WHERE r.tenant_id=$1 AND r.asset_uid=ANY($2::uuid[]) AND s.state='active' AND ag.acquisition='agent' GROUP BY 1`, tenant, assets)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	for rows.Next() {
		var uid string
		var last *time.Time
		if e = rows.Scan(&uid, &last); e != nil {
			return nil, e
		}
		out[uid] = last
	}
	return out, rows.Err()
}

// AutoResult — итог автосбора одного обследования (для журнала и теста).
type AutoResult struct {
	States map[string]string // адрес → состояние
}

func (Store) setAutoState(ctx context.Context, tx pgx.Tx, tenant, network, ip, state, kind string) error {
	_, e := tx.Exec(ctx, `UPDATE sources.discovery_hosts SET auto_state=$4,auto_kind=NULLIF($5,''),auto_at=now() WHERE tenant_id=$1 AND network_id=$2 AND ip=$3::inet`,
		tenant, network, ip, state, kind)
	return e
}

// takeMinimal — минимальная запись в реестре (вариант 1): только для узла, ещё не взятого и не отмеченного «не учитывать».
func (st Store) takeMinimal(ctx context.Context, tx pgx.Tx, tenant, network, ip, disposition string) error {
	if disposition != "new" {
		return nil
	}
	_, e := st.TakeDevices(ctx, tx, tenant, "auto", []DeviceRef{{Network: network, IP: ip}}, "")
	return e
}

// createAutoTarget — цель сбора с пометкой «авто»; занято (цель есть) — не ошибка.
func (st Store) createAutoTarget(ctx context.Context, tx pgx.Tx, tenant, collector, network, ip, kind, cred string) (bool, error) {
	if _, e := tx.Exec(ctx, "SAVEPOINT auto_target"); e != nil {
		return false, e
	}
	n := network
	t, e := st.CreateTarget(ctx, tx, tenant, RemoteTargetInput{Collector: collector, Network: &n, Address: ip, Kind: kind, Credential: cred})
	if e != nil {
		if _, re := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT auto_target"); re != nil {
			return false, re
		}
		if errors.Is(e, ErrTargetExists) || errors.Is(e, domain.Invalid) {
			return false, nil
		}
		return false, e
	}
	_, e = tx.Exec(ctx, "UPDATE sources.remote_targets SET auto=true WHERE tenant_id=$1 AND target_id=$2", tenant, t.ID)
	return e == nil, e
}

// AutoCollect — автосбор узлов сегмента из этого обследования (ips); выключен у сегмента — ничего.
func (st Store) AutoCollect(ctx context.Context, tx pgx.Tx, tenant, network string, ips []string) (AutoResult, error) {
	out := AutoResult{States: map[string]string{}}
	var collector string
	var enabled bool
	if e := tx.QueryRow(ctx, "SELECT collector_id::text,auto_collect AND active FROM sources.discovery_networks WHERE tenant_id=$1 AND network_id=$2", tenant, network).Scan(&collector, &enabled); e != nil || !enabled {
		if errors.Is(e, pgx.ErrNoRows) {
			e = nil
		}
		return out, e
	}
	for _, ip := range ips {
		var disposition string
		var ports []int32
		var ptr *string
		var excluded bool
		e := tx.QueryRow(ctx, "SELECT disposition,ports,ptr_name,auto_excluded_at IS NOT NULL FROM sources.discovery_hosts WHERE tenant_id=$1 AND network_id=$2 AND ip=$3::inet AND state='present'", tenant, network, ip).Scan(&disposition, &ports, &ptr, &excluded)
		if errors.Is(e, pgx.ErrNoRows) {
			continue
		}
		if e != nil {
			return out, e
		}
		if disposition == "ignored" || excluded { // excluded — цель узла удалена администратором (16.12), автосбор её не заводит
			continue
		}
		state, kind := "", ""
		// узел уже собирается: цель на этом адресе (любой способ); автоцель с отказом всех учёток — новая попытка
		var tid, tkind string
		var tauto bool
		var terr *string
		e = tx.QueryRow(ctx, `SELECT target_id::text,kind,auto,last_error FROM sources.remote_targets WHERE tenant_id=$1 AND address=$2::inet AND state<>'disabled'
ORDER BY kind IN ('vsphere','ovirt','proxmox','redfish','kubernetes') DESC,auto,created_at LIMIT 1`, tenant, ip).Scan(&tid, &tkind, &tauto, &terr)
		if e == nil && !platformKindPort(tkind) && terr != nil && *terr != "" {
			// №170: цель другого способа с отказом (например SSH auth_failed на ESXi) не мешает цели платформы
			pk, err := platformOf(ctx, tx, tenant, network, ip, ports, ptr)
			if err != nil {
				return out, err
			}
			if pk != "" {
				e = pgx.ErrNoRows
			}
		}
		switch {
		case e == nil:
			state, kind = AutoTarget, tkind
			if platformKindPort(tkind) {
				state = AutoPlatform
			}
			if tauto && terr != nil && *terr == AutoCredsFailed {
				if rotated, err := st.RotateAutoCredential(ctx, tx, tenant, tid); err != nil {
					return out, err
				} else if !rotated {
					state = AutoCredsFailed
				}
			}
		case !errors.Is(e, pgx.ErrNoRows):
			return out, e
		}
		if state == "" {
			asset, e := assetByIP(ctx, tx, tenant, ip)
			if e != nil {
				return out, e
			}
			if asset != nil {
				agent, e := hasAgent(ctx, tx, tenant, *asset)
				if e != nil {
					return out, e
				}
				if agent {
					state = AutoAgent
				}
			}
		}
		if state == "" {
			if kind, e = platformOf(ctx, tx, tenant, network, ip, ports, ptr); e != nil {
				return out, e
			}
			if kind != "" {
				state = AutoPlatformNoCred
			} else if kind = autoKind(ports); kind == "" {
				state = AutoNoMethod
			} else {
				state = AutoNoCredential
			}
			if kind != "" {
				cred, e := CredentialFor(ctx, tx, tenant, kind, collector, network)
				if e != nil {
					return out, e
				}
				if cred != "" {
					made, e := st.createAutoTarget(ctx, tx, tenant, collector, network, ip, kind, cred)
					if e != nil {
						return out, e
					}
					if made {
						state = map[bool]string{true: AutoPlatform, false: AutoTarget}[platformKindPort(kind)]
					}
				}
			}
			if state == AutoNoMethod || state == AutoNoCredential || state == AutoPlatformNoCred {
				if e = st.takeMinimal(ctx, tx, tenant, network, ip, disposition); e != nil {
					return out, e
				}
			}
		}
		if e = st.setAutoState(ctx, tx, tenant, network, ip, state, kind); e != nil {
			return out, e
		}
		out.States[ip] = state
	}
	return out, nil
}

// authProblem — отказ входа учётки (другая учётка может подойти): «<способ>:auth_failed», WinRM — нет прав или вход в
// домен не удался.
func authProblem(problem string) bool {
	return strings.HasSuffix(problem, ":auth_failed") || problem == "winrm:access_denied" || strings.HasPrefix(problem, "winrm:kerberos_login:")
}

// RotateAutoCredential — автоцель: следующая учётка того же вида в области (ещё не пробованная). Нет — причина
// «учётки не подошли» у цели и узла, минимальная запись узла в реестре. Ручные цели не трогаются.
func (st Store) RotateAutoCredential(ctx context.Context, tx pgx.Tx, tenant, target string) (bool, error) {
	var kind, collector, cred, ip string
	var network *string
	var auto bool
	var tried []string
	e := tx.QueryRow(ctx, `SELECT kind,collector_id::text,credential_id::text,network_id::text,host(address),auto,tried_credentials::text[] FROM sources.remote_targets
WHERE tenant_id=$1 AND target_id=$2 FOR UPDATE`, tenant, target).Scan(&kind, &collector, &cred, &network, &ip, &auto, &tried)
	if errors.Is(e, pgx.ErrNoRows) || e == nil && !auto {
		return false, nil
	}
	if e != nil {
		return false, e
	}
	tried = append(tried, cred)
	var next string
	e = tx.QueryRow(ctx, `SELECT credential_id::text FROM sources.collect_credentials
WHERE tenant_id=$1 AND kind=$2 AND active AND purpose='collect' AND (scope_all OR $3::uuid=ANY(scope_collectors) OR $4::uuid=ANY(scope_networks)) AND NOT (credential_id=ANY($5::uuid[]))
ORDER BY ($4::uuid=ANY(scope_networks)) DESC,($3::uuid=ANY(scope_collectors)) DESC,lower(name),credential_id LIMIT 1`, tenant, kind, collector, network, tried).Scan(&next)
	if e != nil && !errors.Is(e, pgx.ErrNoRows) {
		return false, e
	}
	if next != "" {
		// «Собрать сейчас» — коллектор перезапускает цель сразу с новой учёткой
		_, e = tx.Exec(ctx, `UPDATE sources.remote_targets SET credential_id=$3,tried_credentials=$4::uuid[],last_error=NULL,collect_requested_at=now(),revision=revision+1
WHERE tenant_id=$1 AND target_id=$2`, tenant, target, next, tried)
		return e == nil, e
	}
	if _, e = tx.Exec(ctx, "UPDATE sources.remote_targets SET last_error=$3 WHERE tenant_id=$1 AND target_id=$2", tenant, target, AutoCredsFailed); e != nil {
		return false, e
	}
	if network == nil {
		return false, nil
	}
	var disposition string
	if e = tx.QueryRow(ctx, "SELECT disposition FROM sources.discovery_hosts WHERE tenant_id=$1 AND network_id=$2 AND ip=$3::inet", tenant, *network, ip).Scan(&disposition); errors.Is(e, pgx.ErrNoRows) {
		return false, nil
	} else if e != nil {
		return false, e
	}
	if e = st.setAutoState(ctx, tx, tenant, *network, ip, AutoCredsFailed, kind); e != nil {
		return false, e
	}
	return false, st.takeMinimal(ctx, tx, tenant, *network, ip, disposition)
}

// AutoRetry — итог повторного автосбора: узлов, у которых теперь есть цель сбора, и способы, для которых учётки в области всё ещё нет.
type AutoRetry struct {
	Targets int
	Missing []string
}

// RetryAutoCollect — повторный автосбор узлов, которые ждут учётку («нет учётки», «платформа без учётки», «учётки не
// подошли»): вызывается, когда учётку завели, сменили ей область или секрет, и из «Собрать сейчас» хоста (assets —
// только узлы этих активов; nil — все узлы организации). Раньше новая учётка подхватывалась лишь при следующем
// обследовании сегмента (замечание стенда 13.12: учётка vSphere заведена, а «Собрать сейчас» — «нет цели сбора»).
func (st Store) RetryAutoCollect(ctx context.Context, tx pgx.Tx, tenant string, assets []string) (AutoRetry, error) {
	var out AutoRetry
	rows, e := tx.Query(ctx, `SELECT h.network_id::text,host(h.ip) FROM sources.discovery_hosts h
JOIN sources.discovery_networks n ON n.tenant_id=h.tenant_id AND n.network_id=h.network_id AND n.active AND n.auto_collect
WHERE h.tenant_id=$1 AND h.state='present' AND h.disposition<>'ignored' AND h.auto_excluded_at IS NULL
 AND (h.auto_state IN ('no_credential','platform_no_credential','credentials_failed') OR ($2::uuid[] IS NOT NULL AND h.auto_state IS NULL)
  OR h.auto_state='agent' -- №210: агент мог замолчать — проверить и, если так, подобрать другой способ
  OR (h.auto_state IN ('target','platform') AND NOT EXISTS(SELECT 1 FROM sources.remote_targets t WHERE t.tenant_id=h.tenant_id AND t.address=h.ip AND t.state<>'disabled')))
 AND ($2::uuid[] IS NULL OR h.asset_uid=ANY($2::uuid[]) OR EXISTS(SELECT 1 FROM inventory.record_facts12 f WHERE f.tenant_id=h.tenant_id AND f.asset_uid=ANY($2::uuid[])
   AND f.section_name='network' AND f.field_name='addresses' AND jsonb_typeof(f.value)='array' AND f.value @> jsonb_build_array(jsonb_build_object('ip',host(h.ip)))))
ORDER BY 1,2 LIMIT 2000`, tenant, assets)
	if e != nil {
		return out, e
	}
	type ref struct{ network, ip string }
	refs, e := pgx.CollectRows(rows, func(r pgx.CollectableRow) (ref, error) {
		var x ref
		return x, r.Scan(&x.network, &x.ip)
	})
	if e != nil {
		return out, e
	}
	byNet := map[string][]string{}
	order := []string{}
	for _, x := range refs {
		if _, ok := byNet[x.network]; !ok {
			order = append(order, x.network)
		}
		byNet[x.network] = append(byNet[x.network], x.ip)
	}
	for _, n := range order {
		res, e := st.AutoCollect(ctx, tx, tenant, n, byNet[n])
		if e != nil {
			return out, e
		}
		for ip, s := range res.States {
			switch s {
			case AutoTarget, AutoPlatform:
				out.Targets++
			case AutoNoCredential, AutoPlatformNoCred:
				var kind *string
				if e := tx.QueryRow(ctx, "SELECT auto_kind FROM sources.discovery_hosts WHERE tenant_id=$1 AND network_id=$2 AND ip=$3::inet", tenant, n, ip).Scan(&kind); e != nil {
					return out, e
				}
				if kind != nil && !slices.Contains(out.Missing, *kind) {
					out.Missing = append(out.Missing, *kind)
				}
			}
		}
	}
	return out, nil
}
