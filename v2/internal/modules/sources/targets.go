package sources

import (
	"context"
	"errors"
	"net/netip"
	"regexp"
	"time"

	"github.com/QgMixtate/surveyscan/v2/contracts"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
	"github.com/jackc/pgx/v5"
)

// C51.03: цели удалённого сбора, создаваемые из Web. Для каждой цели центр по запросу collector (mTLS) выдаёт grant
// на отдельный источник-агент; collector регистрирует его обычным путём агента и собирает данные узла от его имени.

var hostKeyRe = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}$`)

type RemoteTarget struct {
	ID            string     `json:"target_id"`
	Collector     string     `json:"collector_id"`
	Network       *string    `json:"network_id"`
	Address       string     `json:"address"`
	Kind          string     `json:"kind"`
	Port          int        `json:"port"`
	Credential    string     `json:"credential_id"`
	HostKey       *string    `json:"host_key_sha256"`
	HostKeyOrigin *string    `json:"host_key_origin"`
	ServerName    *string    `json:"tls_server_name"`
	CertSHA256    *string    `json:"tls_cert_sha256"`      // WinRM: закреплённый отпечаток сертификата сервера (first_use)
	CertOrigin    *string    `json:"tls_cert_origin"`      // WinRM: admin — PEM задан администратором; first_use — запомнен
	Transport     *string    `json:"winrm_transport"`      // Windows: https (WinRM 5986), http_kerberos (WinRM 5985, Kerberos по имени ПК) или wmi (DCOM 135)
	CollectAt     *time.Time `json:"collect_requested_at"` // «Собрать сейчас»: когда запрошен внеочередной сбор
	Interval      int        `json:"interval_seconds"`
	Source        *string    `json:"agent_source_id"`
	State         string     `json:"state"`
	LastCollected *time.Time `json:"last_collected_at"`
	LastError     *string    `json:"last_error"`
	Revision      string     `json:"revision"`
}

type RemoteTargetInput struct {
	Collector  string  `json:"collector_id"`
	Network    *string `json:"network_id,omitempty"`
	Address    string  `json:"address"`
	Kind       string  `json:"kind"`
	Port       int     `json:"port,omitempty"`
	Credential string  `json:"credential_id"`
	HostKey    *string `json:"host_key_sha256,omitempty"`
	CAPEM      *string `json:"tls_ca_pem,omitempty"`
	ServerName *string `json:"tls_server_name,omitempty"`
	Interval   int     `json:"interval_seconds,omitempty"`
	// WinRM без PEM: "first_use" (по умолчанию) — запомнить сертификат при первом подключении; "domain_ca" — проверять
	// по сертификату CA домена (задаётся один раз) и имени ПК
	Trust *string `json:"tls_trust,omitempty"`
	// Windows: "https" (по умолчанию), "wmi" — DCOM 135 без WinRM, или "http_kerberos" — HTTP 5985, Kerberos по полному имени ПК (tls_server_name)
	Transport *string `json:"winrm_transport,omitempty"`
	// «Настроить сбор» (макеты 81–82): действующие цели этого адреса, вместо которых ставится новая. Цель того же способа и
	// коллектора меняется на месте (источник и хост прежние), остальные отключаются — в одной транзакции
	Replace []string `json:"replace_target_ids,omitempty"`
}

// MachineTarget — цель глазами collector (без секрета учётки).
type MachineTarget struct {
	ID         string  `json:"target_id"`
	Kind       string  `json:"kind"`
	Address    string  `json:"address"`
	Port       int     `json:"port"`
	Username   string  `json:"username"`
	HostKey    *string `json:"host_key_sha256"`
	CAPEM      *string `json:"tls_ca_pem"`
	ServerName *string `json:"tls_server_name"`
	CertSHA256 *string `json:"tls_cert_sha256"`
	CertOrigin *string `json:"tls_cert_origin"`
	Transport  *string `json:"winrm_transport"`
	CollectAt  *string `json:"collect_requested_at"`
	Interval   int     `json:"interval_seconds"`
	Source     *string `json:"agent_source_id"`
	State      string  `json:"state"`
	Site       string  `json:"site_id"`
	Scope      string  `json:"network_scope_id"`
	Tenant     string  `json:"tenant_id"`
}

func (st Store) CreateTarget(ctx context.Context, tx pgx.Tx, tenant string, in RemoteTargetInput) (RemoteTarget, error) {
	addr, e := netip.ParseAddr(in.Address)
	if e != nil || !addr.Is4() || !identifier.Valid(in.Collector) || !identifier.Valid(in.Credential) || (in.Kind != "ssh" && in.Kind != "winrm" && in.Kind != "snmp" && in.Kind != "vsphere" && in.Kind != "ovirt" && in.Kind != "proxmox" && in.Kind != "redfish" && in.Kind != "kubernetes") {
		return RemoteTarget{}, domain.Invalid
	}
	if in.Port == 0 {
		in.Port = map[string]int{"ssh": 22, "winrm": 5986, "snmp": 161, "vsphere": 443, "ovirt": 443, "proxmox": 8006, "redfish": 443, "kubernetes": 6443}[in.Kind]
		if in.Kind == "winrm" && in.Transport != nil && *in.Transport == "http_kerberos" {
			in.Port = 5985
		} else if in.Kind == "winrm" && in.Transport != nil && *in.Transport == "wmi" {
			in.Port = 135
		}
	}
	if in.Interval == 0 {
		in.Interval = 3600
	}
	if in.Port < 1 || in.Port > 65535 || in.Interval < 300 || in.Interval > 86400 {
		return RemoteTarget{}, domain.Invalid
	}
	switch in.Kind {
	case "ssh":
		// отпечаток необязателен: пусто — collector запомнит ключ при первом подключении (замечание пользователя)
		if (in.HostKey != nil && !hostKeyRe.MatchString(*in.HostKey)) || in.CAPEM != nil || in.ServerName != nil || in.Trust != nil || in.Transport != nil {
			return RemoteTarget{}, domain.Invalid
		}
	case "winrm":
		if in.Transport == nil {
			https := "https"
			in.Transport = &https
		}
		if *in.Transport == "http_kerberos" {
			// Kerberos: только полное имя ПК (SPN HTTP/<имя>), без сертификатов; NTLM по HTTP не используется
			if in.HostKey != nil || in.CAPEM != nil || in.Trust != nil || in.ServerName == nil || !fqdnRe.MatchString(*in.ServerName) {
				return RemoteTarget{}, domain.Invalid
			}
			break
		}
		if *in.Transport == "wmi" { // DCOM: вход NTLMv2 с шифрованием, сертификатов нет
			if in.HostKey != nil || in.CAPEM != nil || in.Trust != nil || in.ServerName != nil {
				return RemoteTarget{}, domain.Invalid
			}
			break
		}
		if *in.Transport != "https" {
			return RemoteTarget{}, domain.Invalid
		}
		// PEM необязателен: пусто — collector запомнит сертификат сервера при первом подключении; с PEM имя ПК
		// обязательно (проверка имени в сертификате)
		if in.HostKey != nil || in.ServerName != nil && (len(*in.ServerName) == 0 || len(*in.ServerName) > 253) || in.CAPEM != nil && (in.ServerName == nil || len(*in.CAPEM) > 16384) ||
			in.Trust != nil && (in.CAPEM != nil || *in.Trust != "first_use" && *in.Trust != "domain_ca" || *in.Trust == "domain_ca" && in.ServerName == nil) {
			return RemoteTarget{}, domain.Invalid
		}
		if in.Trust != nil && *in.Trust == "domain_ca" {
			var configured bool
			if e = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM sources.winrm_trust WHERE tenant_id=$1)", tenant).Scan(&configured); e != nil {
				return RemoteTarget{}, e
			}
			if !configured {
				return RemoteTarget{}, domain.Invalid
			}
		}
		if in.CAPEM != nil {
			if _, err := contractsCA(*in.CAPEM); err != nil {
				return RemoteTarget{}, domain.Invalid
			}
		}
	case "snmp": // SNMPv3 authPriv: подлинность и шифрование — ключами учётки, отпечатков и сертификатов нет
		if in.HostKey != nil || in.CAPEM != nil || in.ServerName != nil || in.Trust != nil || in.Transport != nil {
			return RemoteTarget{}, domain.Invalid
		}
	case "vsphere", "ovirt", "proxmox", "redfish", "kubernetes":
		// C57.03: API vCenter/ESXi или engine oVirt/zVirt по HTTPS. PEM необязателен: пусто — сертификат запоминается при первом подключении;
		// с PEM имя сервера обязательно. «CA домена» и Kerberos — только для WinRM.
		if in.HostKey != nil || in.Transport != nil || in.Trust != nil && (in.CAPEM != nil || *in.Trust != "first_use") ||
			in.ServerName != nil && (len(*in.ServerName) == 0 || len(*in.ServerName) > 253) || in.CAPEM != nil && (in.ServerName == nil || len(*in.CAPEM) > 16384) {
			return RemoteTarget{}, domain.Invalid
		}
		if in.CAPEM != nil {
			if _, err := contractsCA(*in.CAPEM); err != nil {
				return RemoteTarget{}, domain.Invalid
			}
		}
	}
	var active bool
	// C58.04: учётка сбора (не «для установки») и цель внутри её области — collector и/или сегмент
	e = tx.QueryRow(ctx, `SELECT active AND purpose='collect' AND (scope_all OR $4::uuid=ANY(scope_collectors) OR $5::uuid=ANY(scope_networks))
FROM sources.collect_credentials WHERE tenant_id=$1 AND credential_id=$2 AND kind=$3`, tenant, in.Credential, in.Kind, in.Collector, in.Network).Scan(&active)
	if errors.Is(e, pgx.ErrNoRows) || (e == nil && !active) {
		return RemoteTarget{}, domain.Invalid
	}
	if e != nil {
		return RemoteTarget{}, e
	}
	if in.Network != nil {
		var cidr string
		if e = tx.QueryRow(ctx, "SELECT cidr::text FROM sources.discovery_networks WHERE tenant_id=$1 AND network_id=$2 AND collector_id=$3", tenant, *in.Network, in.Collector).Scan(&cidr); e != nil {
			return RemoteTarget{}, domain.Invalid
		}
		if p, err := netip.ParsePrefix(cidr); err != nil || !p.Contains(addr) {
			return RemoteTarget{}, domain.Invalid
		}
	}
	var ok bool
	if e = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM sources.sources WHERE tenant_id=$1 AND source_id=$2 AND source_kind='collector' AND state='active')", tenant, in.Collector).Scan(&ok); e != nil {
		return RemoteTarget{}, e
	}
	if !ok {
		return RemoteTarget{}, domain.Invalid
	}
	id := identifier.New()
	var origin *string
	var certOrigin *string
	admin := "admin"
	if in.HostKey != nil {
		origin = &admin
	}
	if in.CAPEM != nil {
		certOrigin = &admin
	}
	if in.Trust != nil && *in.Trust == "domain_ca" {
		certOrigin = in.Trust
	}
	if same, e := st.replaceTargets(ctx, tx, tenant, addr.String(), in); e != nil {
		return RemoteTarget{}, e
	} else if same != "" {
		return st.retarget(ctx, tx, tenant, same, in, origin, certOrigin)
	}
	if _, e = tx.Exec(ctx, `INSERT INTO sources.remote_targets(tenant_id,target_id,collector_id,network_id,address,kind,port,credential_id,host_key_sha256,tls_ca_pem,tls_server_name,interval_seconds,host_key_origin,tls_cert_origin,winrm_transport)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`, tenant, id, in.Collector, in.Network, addr.String(), in.Kind, in.Port, in.Credential, in.HostKey, in.CAPEM, in.ServerName, in.Interval, origin, certOrigin, in.Transport); e != nil {
		return RemoteTarget{}, discoveryConflict(e)
	}
	return (Store{}).Target(ctx, tx, tenant, id)
}

// replaceTargets отключает заменяемые цели адреса; цель того же способа и коллектора не трогает и возвращает её id.
func (st Store) replaceTargets(ctx context.Context, tx pgx.Tx, tenant, addr string, in RemoteTargetInput) (string, error) {
	same := ""
	for _, id := range in.Replace {
		if !identifier.Valid(id) {
			return "", domain.Invalid
		}
		if _, e := tx.Exec(ctx, "SELECT 1 FROM sources.remote_targets WHERE tenant_id=$1 AND target_id=$2 FOR UPDATE", tenant, id); e != nil {
			return "", e
		}
		t, e := st.Target(ctx, tx, tenant, id)
		if errors.Is(e, domain.NotFound) || e == nil && (t.Address != addr || t.State == "disabled") {
			return "", domain.Conflict // цель уже удалили, отключили или это другой адрес
		}
		if e != nil {
			return "", e
		}
		if t.Kind == in.Kind && t.Collector == in.Collector {
			same = id
			continue
		}
		if _, e = st.SetTargetState(ctx, tx, tenant, id, t.Revision, true, false); e != nil {
			return "", e
		}
	}
	return same, nil
}

// retarget — новые параметры действующей цели. Закреплённая проверка сервера (отпечаток, CA, имя) сохраняется, если
// подключение то же и новую не задали: иначе правка учётки или периода молча снимала бы её.
func (st Store) retarget(ctx context.Context, tx pgx.Tx, tenant, id string, in RemoteTargetInput, origin, certOrigin *string) (RemoteTarget, error) {
	_, e := tx.Exec(ctx, `UPDATE sources.remote_targets t SET network_id=$3,port=$4,credential_id=$5,interval_seconds=$6,winrm_transport=$7,
host_key_origin=CASE WHEN t.host_key_sha256=$8 THEN t.host_key_origin ELSE $9 END,host_key_sha256=$8,
tls_ca_pem=CASE WHEN k.keep THEN t.tls_ca_pem ELSE $10 END,tls_server_name=CASE WHEN k.keep THEN t.tls_server_name ELSE $11 END,
tls_cert_origin=CASE WHEN k.keep THEN t.tls_cert_origin ELSE $12 END,tls_cert_sha256=CASE WHEN k.keep THEN t.tls_cert_sha256 END,
auto=false,tried_credentials='{}',last_error=NULL,collect_requested_at=now(),revision=t.revision+1
FROM (SELECT $13::boolean AND winrm_transport IS NOT DISTINCT FROM $7 AS keep FROM sources.remote_targets WHERE tenant_id=$1 AND target_id=$2) k
WHERE t.tenant_id=$1 AND t.target_id=$2`, tenant, id, in.Network, in.Port, in.Credential, in.Interval, in.Transport, in.HostKey, origin,
		in.CAPEM, in.ServerName, certOrigin, in.CAPEM == nil && in.ServerName == nil && in.Trust == nil)
	if e != nil {
		return RemoteTarget{}, discoveryConflict(e)
	}
	return st.Target(ctx, tx, tenant, id)
}

func (Store) Target(ctx context.Context, tx pgx.Tx, tenant, id string) (RemoteTarget, error) {
	var t RemoteTarget
	if !identifier.Valid(id) {
		return t, domain.NotFound
	}
	e := tx.QueryRow(ctx, `SELECT target_id::text,collector_id::text,network_id::text,host(address),kind,port,credential_id::text,host_key_sha256,host_key_origin,tls_server_name,tls_cert_sha256,tls_cert_origin,winrm_transport,collect_requested_at,interval_seconds,agent_source_id::text,state,last_collected_at,last_error,revision::text
FROM sources.remote_targets WHERE tenant_id=$1 AND target_id=$2`, tenant, id).Scan(&t.ID, &t.Collector, &t.Network, &t.Address, &t.Kind, &t.Port, &t.Credential, &t.HostKey, &t.HostKeyOrigin, &t.ServerName, &t.CertSHA256, &t.CertOrigin, &t.Transport, &t.CollectAt, &t.Interval, &t.Source, &t.State, &t.LastCollected, &t.LastError, &t.Revision)
	if errors.Is(e, pgx.ErrNoRows) {
		return t, domain.NotFound
	}
	return t, e
}

func (Store) Targets(ctx context.Context, tx pgx.Tx, tenant string) ([]RemoteTarget, error) {
	rows, e := tx.Query(ctx, `SELECT target_id::text,collector_id::text,network_id::text,host(address),kind,port,credential_id::text,host_key_sha256,host_key_origin,tls_server_name,tls_cert_sha256,tls_cert_origin,winrm_transport,collect_requested_at,interval_seconds,agent_source_id::text,state,last_collected_at,last_error,revision::text
FROM sources.remote_targets WHERE tenant_id=$1 ORDER BY address, kind`, tenant)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []RemoteTarget{}
	for rows.Next() {
		var t RemoteTarget
		if e = rows.Scan(&t.ID, &t.Collector, &t.Network, &t.Address, &t.Kind, &t.Port, &t.Credential, &t.HostKey, &t.HostKeyOrigin, &t.ServerName, &t.CertSHA256, &t.CertOrigin, &t.Transport, &t.CollectAt, &t.Interval, &t.Source, &t.State, &t.LastCollected, &t.LastError, &t.Revision); e != nil {
			return nil, e
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// SetTargetState — включить/отключить цель (администратор). Включение отключённой цели — заново через регистрацию
// (№56): сертификат её личности живёт сутки и у отключённой цели не продлевается; прежний источник остаётся в истории.
// resetTrust — забыть отпечаток ключа SSH (запомненный или введённый) или запомненный сертификат WinRM (после
// переустановки ОС/смены сертификата): при следующем подключении collector запомнит новый. PEM администратора не трогается.
func (Store) SetTargetState(ctx context.Context, tx pgx.Tx, tenant, id, revision string, disabled, resetTrust bool) (RemoteTarget, error) {
	tag, e := tx.Exec(ctx, `UPDATE sources.remote_targets SET state=CASE WHEN $4 THEN 'disabled' WHEN agent_source_id IS NULL OR state='disabled' THEN 'pending' ELSE 'active' END,
agent_source_id=CASE WHEN NOT $4 AND state='disabled' THEN NULL ELSE agent_source_id END,
host_key_sha256=CASE WHEN $5 AND kind='ssh' THEN NULL ELSE host_key_sha256 END,host_key_origin=CASE WHEN $5 AND kind='ssh' THEN NULL ELSE host_key_origin END,
tls_cert_sha256=CASE WHEN $5 AND tls_cert_origin='first_use' THEN NULL ELSE tls_cert_sha256 END,tls_cert_origin=CASE WHEN $5 AND tls_cert_origin='first_use' THEN NULL ELSE tls_cert_origin END,
last_error=CASE WHEN $5 THEN NULL ELSE last_error END,revision=revision+1
WHERE tenant_id=$1 AND target_id=$2 AND revision::text=$3`, tenant, id, revision, disabled, resetTrust)
	if e != nil {
		return RemoteTarget{}, discoveryConflict(e)
	}
	if tag.RowsAffected() == 0 {
		if _, e = (Store{}).Target(ctx, tx, tenant, id); e != nil {
			return RemoteTarget{}, e
		}
		return RemoteTarget{}, domain.Revision
	}
	if disabled {
		// №198: отключённая автоцель больше не собирает узел — автосостояние «собирается целью/платформой» сбрасывается,
		// иначе «Обнаружение» показывало бы сбор, которого нет (и повтор автосбора заводил бы цель снова без спроса). Ручную
		// отключённую цель автосбор по-прежнему заменяет своей (тест autocollect)
		if _, e = tx.Exec(ctx, `UPDATE sources.discovery_hosts h SET auto_state=NULL,auto_kind=NULL,auto_at=now()
FROM sources.remote_targets t, sources.discovery_networks n WHERE t.tenant_id=$1 AND t.target_id=$2 AND h.tenant_id=t.tenant_id AND h.ip=t.address AND t.auto
 AND n.tenant_id=h.tenant_id AND n.network_id=h.network_id AND sources.same_place(t.tenant_id,t.site_id,h.ip,n.site_id) AND h.auto_state IN ('target','platform')
 AND NOT EXISTS(SELECT 1 FROM sources.remote_targets o WHERE o.tenant_id=$1 AND o.address=t.address AND o.state<>'disabled' AND sources.same_place(o.tenant_id,o.site_id,h.ip,n.site_id))`, tenant, id); e != nil {
			return RemoteTarget{}, e
		}
	}
	return (Store{}).Target(ctx, tx, tenant, id)
}

// SetTargetCredential закрепляет ручной выбор за целью и запрашивает сбор.
// После ошибки входа автоподбор не должен заменить выбранную администратором УЗ.
func (st Store) SetTargetCredential(ctx context.Context, tx pgx.Tx, tenant, id, revision, credential string) (RemoteTarget, error) {
	if !identifier.Valid(id) {
		return RemoteTarget{}, domain.NotFound
	}
	if !identifier.Valid(credential) || revision == "" {
		return RemoteTarget{}, domain.Invalid
	}
	tag, err := tx.Exec(ctx, `UPDATE sources.remote_targets t
SET credential_id=$4,auto=false,tried_credentials='{}',last_error=NULL,collect_requested_at=now(),revision=t.revision+1
WHERE t.tenant_id=$1 AND t.target_id=$2 AND t.revision::text=$3 AND t.state<>'disabled' AND t.credential_id<>$4
 AND EXISTS (SELECT 1 FROM sources.collect_credentials c
 WHERE c.tenant_id=t.tenant_id AND c.credential_id=$4 AND c.active AND c.purpose='collect' AND c.kind=t.kind
 AND (c.scope_all OR t.collector_id=ANY(c.scope_collectors) OR t.network_id=ANY(c.scope_networks)))`, tenant, id, revision, credential)
	if err != nil {
		return RemoteTarget{}, discoveryConflict(err)
	}
	t, err := st.Target(ctx, tx, tenant, id)
	if err != nil {
		return RemoteTarget{}, err
	}
	if tag.RowsAffected() == 0 {
		if t.Revision != revision {
			return RemoteTarget{}, domain.Revision
		}
		return RemoteTarget{}, domain.Invalid
	}
	return t, nil
}

// DeleteTarget — удалить цель сбора (администратор, 16.12). Коллектор перестаёт получать её при следующем опросе;
// источник цели (если регистрировался) остаётся в истории, собранные данные хоста — в реестре. Узлы этого адреса,
// найденные обследованием, помечаются «автосбор выключен» — иначе автосбор завёл бы цель снова при следующем обследовании;
// цель вручную по-прежнему заводится «Собрать подробно». Возвращает удалённую цель (для журнала) и число узлов, где автосбор выключен.
func (Store) DeleteTarget(ctx context.Context, tx pgx.Tx, tenant, id, revision, actor string) (RemoteTarget, int64, error) {
	t, e := (Store{}).Target(ctx, tx, tenant, id)
	if e != nil {
		return t, 0, e
	}
	if t.Revision != revision {
		return t, 0, domain.Revision
	}
	var site string
	if e = tx.QueryRow(ctx, "DELETE FROM sources.remote_targets WHERE tenant_id=$1 AND target_id=$2 AND revision::text=$3 RETURNING site_id::text", tenant, id, revision).Scan(&site); errors.Is(e, pgx.ErrNoRows) {
		return t, 0, domain.Revision // удалили или изменили одновременно
	} else if e != nil {
		return t, 0, e
	}
	tag, e := tx.Exec(ctx, `UPDATE sources.discovery_hosts h SET auto_excluded_at=now(),auto_excluded_by=left($3,128),auto_state=NULL,auto_kind=NULL,auto_at=now()
FROM sources.discovery_networks n WHERE h.tenant_id=$1 AND h.ip=$2::inet AND h.auto_excluded_at IS NULL AND n.tenant_id=h.tenant_id AND n.network_id=h.network_id
 AND sources.same_place($1,$4::uuid,h.ip,n.site_id)
 AND NOT EXISTS(SELECT 1 FROM sources.remote_targets r WHERE r.tenant_id=$1 AND r.address=$2::inet AND sources.same_place($1,r.site_id,h.ip,n.site_id))`, tenant, t.Address, actor, site)
	if e != nil {
		return t, 0, e
	}
	return t, tag.RowsAffected(), nil
}

// RemoveSource — удалить источник из центра (администратор, 16.12): сертификат отзывается (как «Вывести из работы»),
// источник уходит из списка; у коллектора удаляются его цели сбора (иначе они висели бы без исполнителя). Запись
// источника остаётся — на неё ссылаются наблюдения и происхождение данных хостов. Возвращает вид и число удалённых целей.
func (Store) RemoveSource(ctx context.Context, tx pgx.Tx, tenant, source, actor string) (string, int64, error) {
	if !identifier.Valid(source) {
		return "", 0, domain.NotFound
	}
	var kind string
	e := tx.QueryRow(ctx, `UPDATE sources.sources SET state='revoked',removed_at=now(),removed_by=left($3,128),revision=revision+1
WHERE tenant_id=$1 AND source_id=$2 AND removed_at IS NULL RETURNING source_kind`, tenant, source, actor).Scan(&kind)
	if errors.Is(e, pgx.ErrNoRows) {
		return "", 0, domain.NotFound
	}
	if e != nil {
		return "", 0, e
	}
	if _, e = tx.Exec(ctx, "UPDATE sources.machine_identities SET revoked=true WHERE tenant_id=$1 AND source_id=$2", tenant, source); e != nil {
		return kind, 0, e
	}
	if _, e = tx.Exec(ctx, "UPDATE sources.ingest_bindings SET active=false WHERE tenant_id=$1 AND source_id=$2", tenant, source); e != nil {
		return kind, 0, e
	}
	var targets int64
	if kind == "collector" {
		tag, e := tx.Exec(ctx, "DELETE FROM sources.remote_targets WHERE tenant_id=$1 AND collector_id=$2", tenant, source)
		if e != nil {
			return kind, 0, e
		}
		targets = tag.RowsAffected()
	}
	return kind, targets, nil
}

func (Store) collectorTargets(ctx context.Context, tx pgx.Tx, tenant, collector string) ([]MachineTarget, error) {
	rows, e := tx.Query(ctx, `SELECT t.target_id::text,t.kind,host(t.address),t.port,c.username,t.host_key_sha256,CASE WHEN t.tls_cert_origin='domain_ca' THEN (SELECT w.ca_pem FROM sources.winrm_trust w WHERE w.tenant_id=t.tenant_id) ELSE t.tls_ca_pem END,t.tls_server_name,t.tls_cert_sha256,t.tls_cert_origin,t.winrm_transport,t.collect_requested_at::text,t.interval_seconds,t.agent_source_id::text,t.state,s.site_id::text,
(SELECT n.scope_id::text FROM scope.network_scopes n WHERE n.tenant_id=s.tenant_id AND n.site_id=s.site_id ORDER BY n.scope_id LIMIT 1),t.tenant_id::text
FROM sources.remote_targets t JOIN sources.collect_credentials c ON c.tenant_id=t.tenant_id AND c.credential_id=t.credential_id JOIN sources.sources s ON s.tenant_id=t.tenant_id AND s.source_id=t.collector_id
WHERE t.tenant_id=$1 AND t.collector_id=$2 AND t.state<>'disabled' AND c.active ORDER BY t.target_id`, tenant, collector)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []MachineTarget{}
	for rows.Next() {
		var t MachineTarget
		if e = rows.Scan(&t.ID, &t.Kind, &t.Address, &t.Port, &t.Username, &t.HostKey, &t.CAPEM, &t.ServerName, &t.CertSHA256, &t.CertOrigin, &t.Transport, &t.CollectAt, &t.Interval, &t.Source, &t.State, &t.Site, &t.Scope, &t.Tenant); e != nil {
			return nil, e
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// CollectTargets — цели этого collector (mTLS).
func (s *MachineService) CollectTargets(ctx context.Context, fp string) ([]MachineTarget, error) {
	tx, e := s.Pool.Begin(ctx)
	if e != nil {
		return nil, e
	}
	defer tx.Rollback(ctx)
	actor, e := s.collectorActor(ctx, tx, fp)
	if e != nil {
		return nil, e
	}
	return Store{}.collectorTargets(ctx, tx, actor.Tenant, actor.Source)
}

// TargetGrantRequest — подготовленная collector личность агента цели (как у `surveyscan-agent prepare`).
type TargetGrantRequest struct {
	Source  string `json:"source_id"`
	CSRHash string `json:"csr_sha256"`
	Public  string `json:"signing_public_key"`
	// Platform — у цели SSH, если за SSH не Linux: windows/amd64 или network/snmp (сетевое устройство); пусто — по способу
	Platform string `json:"inventory_platform,omitempty"`
}

// TargetGrant выдаёт collector grant на источник-агент его цели (один раз; повтор — Conflict). Регистрация далее —
// обычным путём агента через этот collector.
func (s *MachineService) TargetGrant(ctx context.Context, fp, target string, req TargetGrantRequest) (contracts.EnrollmentGrant, error) {
	if !identifier.Valid(target) || !identifier.Valid(req.Source) {
		return contracts.EnrollmentGrant{}, domain.Invalid
	}
	tx, e := s.Pool.Begin(ctx)
	if e != nil {
		return contracts.EnrollmentGrant{}, e
	}
	defer tx.Rollback(ctx)
	actor, e := s.collectorActor(ctx, tx, fp)
	if e != nil {
		return contracts.EnrollmentGrant{}, e
	}
	var kind string
	var bound *string
	e = tx.QueryRow(ctx, "SELECT kind,agent_source_id::text FROM sources.remote_targets WHERE tenant_id=$1 AND target_id=$2 AND collector_id=$3 AND state='pending' FOR UPDATE", actor.Tenant, target, actor.Source).Scan(&kind, &bound)
	if errors.Is(e, pgx.ErrNoRows) {
		return contracts.EnrollmentGrant{}, domain.NotFound
	}
	if e != nil {
		return contracts.EnrollmentGrant{}, e
	}
	if kind == "vsphere" || kind == "ovirt" || kind == "proxmox" || kind == "redfish" || kind == "kubernetes" { // C57.03: у цели платформы нет источника-агента — только снимок платформы от collector
		return contracts.EnrollmentGrant{}, domain.Invalid
	}
	if bound != nil && *bound != req.Source {
		return contracts.EnrollmentGrant{}, domain.Conflict
	}
	var collectorID string
	if e = tx.QueryRow(ctx, "SELECT collector_id::text FROM sources.collectors WHERE tenant_id=$1 AND source_id=$2", actor.Tenant, actor.Source).Scan(&collectorID); e != nil {
		return contracts.EnrollmentGrant{}, domain.Unauthorized
	}
	if bound != nil { // прежний grant не завершён (сбой collector) — старый ожидающий источник освобождается
		if _, e = tx.Exec(ctx, "DELETE FROM sources.enrollment_grants WHERE tenant_id=$1 AND source_id=$2", actor.Tenant, *bound); e != nil {
			return contracts.EnrollmentGrant{}, e
		}
		return contracts.EnrollmentGrant{}, domain.Conflict
	}
	platform := map[string]string{"ssh": contracts.InventoryPlatformLinux12, "winrm": contracts.InventoryPlatform12, "snmp": contracts.InventoryPlatformNetwork12}[kind]
	if req.Platform != "" {
		if kind != "ssh" || req.Platform != contracts.InventoryPlatform12 && req.Platform != contracts.InventoryPlatformNetwork12 {
			return contracts.EnrollmentGrant{}, domain.Invalid
		}
		platform = req.Platform
	}
	grant, e := s.grantTx(ctx, tx, contracts.EnrollmentGrantRequest{TenantID: actor.Tenant, SourceID: req.Source, Kind: "agent", SiteID: actor.Site, TTL: 900, CSRHash: req.CSRHash, PublicKey: req.Public, CollectorID: &collectorID, InventoryPlatform: platform, Acquisition: kind}, platform, kind, "collector:"+actor.Source)
	if e != nil {
		return grant, e
	}
	if _, e = tx.Exec(ctx, "UPDATE sources.remote_targets SET agent_source_id=$3,revision=revision+1 WHERE tenant_id=$1 AND target_id=$2", actor.Tenant, target, req.Source); e != nil {
		return grant, e
	}
	return grant, tx.Commit(ctx)
}

// TargetReport — итог сбора цели от collector: активна (зарегистрирована) и время/ошибка последнего сбора.
func (s *MachineService) TargetReport(ctx context.Context, fp, target string, ok bool, problem string) error {
	tx, e := s.Pool.Begin(ctx)
	if e != nil {
		return e
	}
	defer tx.Rollback(ctx)
	actor, e := s.collectorActor(ctx, tx, fp)
	if e != nil {
		return e
	}
	if len(problem) > 128 {
		problem = problem[:128]
	}
	// vSphere, oVirt (C57.03): агента нет — цель активна после первого успешного снимка
	// C58.13: Kubernetes — тоже без агента; C58.15: автоцель — отказ входа переключает на следующую учётку в области
	var kind string
	var auto, never bool
	e = tx.QueryRow(ctx, `UPDATE sources.remote_targets SET state=CASE WHEN state='pending' AND kind IN ('vsphere','ovirt','proxmox','redfish','kubernetes') AND $4 THEN 'active' WHEN state='pending' AND agent_source_id IS NOT NULL AND EXISTS(SELECT 1 FROM sources.sources s WHERE s.tenant_id=$1 AND s.source_id=agent_source_id AND s.state='active') THEN 'active' ELSE state END,
last_collected_at=CASE WHEN $4 THEN now() ELSE last_collected_at END,last_error=NULLIF($5,'') WHERE tenant_id=$1 AND target_id=$2 AND collector_id=$3 AND state<>'disabled'
RETURNING kind,auto,last_collected_at IS NULL`, actor.Tenant, target, actor.Source, ok, problem).Scan(&kind, &auto, &never)
	if errors.Is(e, pgx.ErrNoRows) {
		return domain.NotFound
	}
	if e != nil {
		return e
	}
	// SNMPv3: отказ ключей не отличить от молчания — для ещё ни разу не собранной автоцели пробуется следующая учётка
	if !ok && auto && (authProblem(problem) || kind == "snmp" && never && problem != "" && problem != "collector:waiting_profile" && problem != "collector:delivery_pending") {
		if _, e = (Store{}).RotateAutoCredential(ctx, tx, actor.Tenant, target); e != nil {
			return e
		}
	}
	return tx.Commit(ctx)
}

// TargetForSecret — проверка, что цель принадлежит collector и активна; возвращает тип, логин и учётку.
func (s *MachineService) TargetForSecret(ctx context.Context, fp, target string) (tenant, source, kind, username, credential string, err error) {
	tx, e := s.Pool.Begin(ctx)
	if e != nil {
		return "", "", "", "", "", e
	}
	defer tx.Rollback(ctx)
	actor, e := s.collectorActor(ctx, tx, fp)
	if e != nil {
		return "", "", "", "", "", e
	}
	e = tx.QueryRow(ctx, `SELECT t.kind,c.username,c.credential_id::text FROM sources.remote_targets t JOIN sources.collect_credentials c ON c.tenant_id=t.tenant_id AND c.credential_id=t.credential_id
WHERE t.tenant_id=$1 AND t.target_id=$2 AND t.collector_id=$3 AND t.state<>'disabled' AND c.active
 AND (c.scope_all OR t.collector_id=ANY(c.scope_collectors) OR t.network_id=ANY(c.scope_networks))`, actor.Tenant, target, actor.Source).Scan(&kind, &username, &credential)
	if errors.Is(e, pgx.ErrNoRows) {
		return "", "", "", "", "", domain.NotFound
	}
	return actor.Tenant, actor.Source, kind, username, credential, e
}

func contractsCA(pemText string) (int, error) {
	n := 0
	rest := []byte(pemText)
	for {
		var b *pemBlock
		b, rest = decodePEM(rest)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			return 0, errors.New("not a certificate")
		}
		if _, err := parseCert(b.Bytes); err != nil {
			return 0, err
		}
		n++
	}
	if n == 0 {
		return 0, errors.New("no certificate")
	}
	return n, nil
}

// PinHostKey — collector сообщает отпечаток ключа SSH, прочитанный при первом подключении. Пустой отпечаток цели
// запоминается (first_use, аудит делает вызывающий); совпадающий — подтверждается; другой — Conflict (ключ сменился).
func (s *MachineService) PinHostKey(ctx context.Context, fp, target, fingerprint string) (pinned bool, tenant, collector string, err error) {
	if !identifier.Valid(target) || !hostKeyRe.MatchString(fingerprint) {
		return false, "", "", domain.Invalid
	}
	tx, e := s.Pool.Begin(ctx)
	if e != nil {
		return false, "", "", e
	}
	defer tx.Rollback(ctx)
	actor, e := s.collectorActor(ctx, tx, fp)
	if e != nil {
		return false, "", "", e
	}
	var current *string
	e = tx.QueryRow(ctx, "SELECT host_key_sha256 FROM sources.remote_targets WHERE tenant_id=$1 AND target_id=$2 AND collector_id=$3 AND kind='ssh' AND state<>'disabled' FOR UPDATE", actor.Tenant, target, actor.Source).Scan(&current)
	if errors.Is(e, pgx.ErrNoRows) {
		return false, "", "", domain.NotFound
	}
	if e != nil {
		return false, "", "", e
	}
	if current != nil {
		if *current != fingerprint {
			_, _ = tx.Exec(ctx, "UPDATE sources.remote_targets SET last_error='host_key_changed' WHERE tenant_id=$1 AND target_id=$2", actor.Tenant, target)
			_ = tx.Commit(ctx)
			return false, actor.Tenant, actor.Source, domain.Conflict
		}
		return false, actor.Tenant, actor.Source, nil
	}
	if _, e = tx.Exec(ctx, "UPDATE sources.remote_targets SET host_key_sha256=$3,host_key_origin='first_use',revision=revision+1 WHERE tenant_id=$1 AND target_id=$2", actor.Tenant, target, fingerprint); e != nil {
		return false, "", "", e
	}
	return true, actor.Tenant, actor.Source, tx.Commit(ctx)
}

// PinCert — collector сообщает отпечаток сертификата WinRM, vSphere или oVirt (C57.03), прочитанный при первом подключении (цель без PEM).
// Пустой — запоминается (first_use); совпадающий — подтверждается; другой — Conflict и last_error=cert_changed.
func (s *MachineService) PinCert(ctx context.Context, fp, target, sha string) (pinned bool, tenant, collector string, err error) {
	if !identifier.Valid(target) || !certPinRe.MatchString(sha) {
		return false, "", "", domain.Invalid
	}
	tx, e := s.Pool.Begin(ctx)
	if e != nil {
		return false, "", "", e
	}
	defer tx.Rollback(ctx)
	actor, e := s.collectorActor(ctx, tx, fp)
	if e != nil {
		return false, "", "", e
	}
	var current *string
	e = tx.QueryRow(ctx, "SELECT tls_cert_sha256 FROM sources.remote_targets WHERE tenant_id=$1 AND target_id=$2 AND collector_id=$3 AND (kind='winrm' AND winrm_transport='https' OR kind IN ('vsphere','ovirt','proxmox','redfish')) AND tls_ca_pem IS NULL AND tls_cert_origin IS DISTINCT FROM 'domain_ca' AND state<>'disabled' FOR UPDATE", actor.Tenant, target, actor.Source).Scan(&current)
	if errors.Is(e, pgx.ErrNoRows) {
		return false, "", "", domain.NotFound
	}
	if e != nil {
		return false, "", "", e
	}
	if current != nil {
		if *current != sha {
			_, _ = tx.Exec(ctx, "UPDATE sources.remote_targets SET last_error='cert_changed' WHERE tenant_id=$1 AND target_id=$2", actor.Tenant, target)
			_ = tx.Commit(ctx)
			return false, actor.Tenant, actor.Source, domain.Conflict
		}
		return false, actor.Tenant, actor.Source, nil
	}
	if _, e = tx.Exec(ctx, "UPDATE sources.remote_targets SET tls_cert_sha256=$3,tls_cert_origin='first_use',revision=revision+1 WHERE tenant_id=$1 AND target_id=$2", actor.Tenant, target, sha); e != nil {
		return false, "", "", e
	}
	return true, actor.Tenant, actor.Source, tx.Commit(ctx)
}

var certPinRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// fqdnRe — полное имя ПК для Kerberos (минимум два уровня, не адрес).
var fqdnRe = regexp.MustCompile(`^(?i)[a-z0-9]([a-z0-9-]{0,62})(\.[a-z0-9]([a-z0-9-]{0,62}))*\.[a-z][a-z0-9-]{0,62}$`)

// ErrCollectTooSoon — сбор этой цели уже запрошен меньше 2 минут назад (№272).
var ErrCollectTooSoon = errors.New("collect requested too soon")

// RequestCollect — «Собрать сейчас»: отключённая цель — Conflict, повтор раньше чем через 2 минуты — ErrCollectTooSoon.
func (Store) RequestCollect(ctx context.Context, tx pgx.Tx, tenant, id string) (RemoteTarget, error) {
	tag, e := tx.Exec(ctx, `UPDATE sources.remote_targets SET collect_requested_at=now()
WHERE tenant_id=$1 AND target_id=$2 AND state<>'disabled' AND (collect_requested_at IS NULL OR collect_requested_at < now()-interval '2 minutes')`, tenant, id)
	if e != nil {
		return RemoteTarget{}, e
	}
	t, e := (Store{}).Target(ctx, tx, tenant, id)
	if e != nil {
		return t, e
	}
	if tag.RowsAffected() != 1 {
		if t.State != "disabled" {
			return t, ErrCollectTooSoon
		}
		return t, domain.Conflict
	}
	return t, nil
}
