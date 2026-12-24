package sources

import (
	"context"
	"errors"
	"net/netip"
	"net/url"
	"strings"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
)

// Решение пользователя 16.12: «Источники → Установка → Установить удалённо» — агент или collector на узел по адресу,
// SSH (Linux) или WinRM HTTPS 5986 (Windows), учётка sudo/admin вводится один раз. Установку выполняет центр: учётка —
// только в памяти процесса центра, в БД — имя пользователя, шаг и код проблемы. Код регистрации — одноразовый (1 ч).

// RemoteInstallInput — что, куда и как ставить (без секрета).
type RemoteInstallInput struct {
	Component       string // agent | collector
	Site            string
	CollectorSource string // агент: активный collector площадки, через который он регистрируется
	Address         string
	Kind            string // ssh | winrm | smb
	Port            int
	Username        string
	RegisterURL     string // агент — адрес collector, collector — адрес центра
	Batch           string // макет 50: пакет установок одного запуска (пусто — пакет из одной установки)
}

// RemoteInstallJob — задание для исполнителя в центре (открытый код — только в памяти).
type RemoteInstallJob struct {
	ID          string
	Component   string
	Address     string
	Kind        string
	Port        int
	Username    string
	RegisterURL string
	Code        string
	HostKey     *string
	CertSHA256  *string
}

func validRegisterURL(s string) bool {
	u, e := url.Parse(s)
	return e == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && (u.Path == "" || u.Path == "/") && u.RawQuery == "" && u.Fragment == "" &&
		len(s) >= 8 && len(s) <= 256 && !strings.ContainsAny(s, "\x00\r\n'\"`$\\;&|<> ")
}

func validInstallUser(s string) bool {
	if s == "" || len(s) > 128 || strings.ContainsAny(s, "'\"`$;&|<>") {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return false
		}
	}
	return true
}

// closeStaleRemoteInstalls — установка дольше 30 мин от начала (центр перезапущен во время установки) или в очереди
// дольше 3 ч (центр перезапущен, учётка из памяти пропала) закрывается failed.
func closeStaleRemoteInstalls(ctx context.Context, tx pgx.Tx, tenant string) error {
	_, e := tx.Exec(ctx, `UPDATE sources.remote_installs SET state='failed',problem='center_interrupted',finished_at=now()
WHERE tenant_id=$1 AND state='running' AND (step='queued' AND requested_at < now()-interval '3 hours' OR step<>'queued' AND COALESCE(started_at,requested_at) < now()-interval '30 minutes')`, tenant)
	if e == nil {
		_, e = tx.Exec(ctx, `UPDATE sources.registration_codes c SET revoked_at=now() FROM sources.remote_installs i
WHERE i.tenant_id=$1 AND c.tenant_id=i.tenant_id AND c.code_id=i.code_id AND i.problem='center_interrupted' AND c.revoked_at IS NULL AND c.used=0`, tenant)
	}
	return e
}

// StartRemoteInstall — проверить ввод, создать одноразовый код и запись «идёт установка».
func (Store) StartRemoteInstall(ctx context.Context, tx pgx.Tx, tenant, actor string, in RemoteInstallInput) (RemoteInstallJob, error) {
	ip, e := netip.ParseAddr(in.Address)
	if in.Kind == "ssh" && in.Port == 0 {
		in.Port = 22
	}
	if in.Kind == "winrm" && in.Port == 0 {
		in.Port = 5986
	}
	if in.Kind == "smb" && in.Port == 0 {
		in.Port = 445
	}
	if in.Component != "agent" && in.Component != "collector" || !identifier.Valid(in.Site) || e != nil || !ip.Is4() || ip.IsUnspecified() || ip.IsLoopback() ||
		in.Kind != "ssh" && in.Kind != "winrm" && in.Kind != "smb" || in.Kind == "winrm" && in.Port != 5986 || in.Port < 1 || in.Port > 65535 ||
		!validInstallUser(in.Username) || !validRegisterURL(in.RegisterURL) || (in.Component == "agent") != (in.CollectorSource != "") ||
		in.CollectorSource != "" && !identifier.Valid(in.CollectorSource) {
		return RemoteInstallJob{}, domain.Invalid
	}
	if e = closeStaleRemoteInstalls(ctx, tx, tenant); e != nil {
		return RemoteInstallJob{}, e
	}
	var ok bool
	if e = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM scope.sites WHERE tenant_id=$1 AND site_id=$2)", tenant, in.Site).Scan(&ok); e != nil {
		return RemoteInstallJob{}, e
	}
	if !ok {
		return RemoteInstallJob{}, domain.Invalid
	}
	var collector *string
	if in.Component == "agent" {
		var id string
		e = tx.QueryRow(ctx, `SELECT c.collector_id::text FROM sources.collectors c JOIN sources.sources s USING(tenant_id,source_id)
WHERE c.tenant_id=$1 AND c.source_id=$2 AND s.site_id=$3 AND s.state='active'`, tenant, in.CollectorSource, in.Site).Scan(&id)
		if errors.Is(e, pgx.ErrNoRows) {
			return RemoteInstallJob{}, domain.Invalid // нет активного collector этой площадки
		}
		if e != nil {
			return RemoteInstallJob{}, e
		}
		collector = &id
	}
	j := RemoteInstallJob{ID: identifier.New(), Component: in.Component, Address: ip.String(), Kind: in.Kind, Port: in.Port, Username: in.Username, RegisterURL: in.RegisterURL, Code: newRegistrationCode()}
	// ключ хоста / сертификат WinRM — закреплённые у цели сбора или прошлой установки на этот адрес (иначе — при первом подключении)
	if j.HostKey, j.CertSHA256, e = PinnedRemoteKeys(ctx, tx, tenant, j.Address); e != nil {
		return RemoteInstallJob{}, e
	}
	codeID := identifier.New()
	if in.Batch == "" {
		in.Batch = j.ID
	} else if !identifier.Valid(in.Batch) {
		return RemoteInstallJob{}, domain.Invalid
	}
	if _, e = tx.Exec(ctx, `INSERT INTO sources.registration_codes(tenant_id,code_id,code_hash,source_kind,site_id,collector_id,max_uses,expires_at,comment,created_by)
VALUES($1,$2,$3,$4,$5,$6,1,clock_timestamp()+interval '3 hours',$7,$8)`, tenant, codeID, codeHash(j.Code), in.Component, in.Site, collector, "удалённая установка на "+j.Address, "user:"+actor); e != nil {
		return RemoteInstallJob{}, e
	}
	var source *string
	if in.Component == "agent" {
		source = &in.CollectorSource
	}
	_, e = tx.Exec(ctx, `INSERT INTO sources.remote_installs(tenant_id,install_id,component,site_id,collector_source_id,address,kind,port,username,register_url,step,code_id,requested_by,batch_id)
VALUES($1,$2,$3,$4,$5,$6::inet,$7,$8,$9,$10,'queued',$11,$12,$13)`, tenant, j.ID, in.Component, in.Site, source, j.Address, in.Kind, in.Port, in.Username, in.RegisterURL, codeID, actor, in.Batch)
	var pg *pgconn.PgError
	if errors.As(e, &pg) && pg.Code == "23505" {
		return RemoteInstallJob{}, domain.Conflict // на этот адрес установка уже идёт
	}
	return j, e
}

// PinnedRemoteKeys — ключ хоста / сертификат WinRM, закреплённые у цели сбора или прошлой установки на адрес
// (nil — будут запомнены при первом подключении).
func PinnedRemoteKeys(ctx context.Context, tx pgx.Tx, tenant, address string) (hostKey, cert *string, e error) {
	e = tx.QueryRow(ctx, `SELECT
 COALESCE((SELECT t.host_key_sha256 FROM sources.remote_targets t WHERE t.tenant_id=$1 AND t.address=$2::inet AND t.kind='ssh' AND t.host_key_sha256 IS NOT NULL LIMIT 1),
  (SELECT p.host_key_sha256 FROM sources.remote_installs p WHERE p.tenant_id=$1 AND p.address=$2::inet AND p.host_key_sha256 IS NOT NULL ORDER BY p.finished_at DESC NULLS LAST LIMIT 1),
  (SELECT p.host_key_sha256 FROM sources.agent_installs p WHERE p.tenant_id=$1 AND p.ip=$2::inet AND p.host_key_sha256 IS NOT NULL ORDER BY p.finished_at DESC NULLS LAST LIMIT 1)),
 COALESCE((SELECT t.tls_cert_sha256 FROM sources.remote_targets t WHERE t.tenant_id=$1 AND t.address=$2::inet AND t.kind='winrm' AND t.tls_cert_sha256 IS NOT NULL LIMIT 1),
  (SELECT p.tls_cert_sha256 FROM sources.remote_installs p WHERE p.tenant_id=$1 AND p.address=$2::inet AND p.tls_cert_sha256 IS NOT NULL ORDER BY p.finished_at DESC NULLS LAST LIMIT 1),
  (SELECT p.tls_cert_sha256 FROM sources.agent_installs p WHERE p.tenant_id=$1 AND p.ip=$2::inet AND p.tls_cert_sha256 IS NOT NULL ORDER BY p.finished_at DESC NULLS LAST LIMIT 1))`,
		tenant, address).Scan(&hostKey, &cert)
	return hostKey, cert, e
}

// ErrCredentialNotAllowed — учётка не «для установки», другого вида, отключена или адрес вне её области.
var ErrCredentialNotAllowed = errors.New("credential not allowed for address")

// RemoteInstallUser — №276: логин сохранённой учётки «для установки». Каждый адрес обязан лежать в активном сегменте
// из области учётки (сам сегмент или сегмент её коллектора), иначе сохранённый пароль ушёл бы на произвольный узел.
func (Store) RemoteInstallUser(ctx context.Context, tx pgx.Tx, tenant, credential, kind string, addrs []string) (string, error) {
	if !identifier.Valid(credential) {
		return "", domain.Invalid
	}
	var user string
	e := tx.QueryRow(ctx, `SELECT c.username FROM sources.collect_credentials c
WHERE c.tenant_id=$1 AND c.credential_id=$2 AND c.kind=$3 AND c.active AND c.purpose='install'
 AND NOT EXISTS(SELECT 1 FROM unnest($4::inet[]) a(ip) WHERE NOT EXISTS(SELECT 1 FROM sources.discovery_networks n
  WHERE n.tenant_id=c.tenant_id AND n.active AND a.ip<<=n.cidr AND (n.network_id=ANY(c.scope_networks) OR n.collector_id=ANY(c.scope_collectors))))`,
		tenant, credential, kind, addrs).Scan(&user)
	if errors.Is(e, pgx.ErrNoRows) {
		return "", ErrCredentialNotAllowed
	}
	return user, e
}

// ClaimRemoteInstall — центр берёт установку из очереди; false — её уже остановили или закрыли.
func (Store) ClaimRemoteInstall(ctx context.Context, tx pgx.Tx, tenant, id string) (bool, error) {
	tag, e := tx.Exec(ctx, `UPDATE sources.remote_installs SET step='connect',started_at=now() WHERE tenant_id=$1 AND install_id=$2 AND state='running' AND step='queued'`, tenant, id)
	return e == nil && tag.RowsAffected() == 1, e
}

// ProgressRemoteInstall — текущий шаг идущей установки (connect, upload, install, verify).
func (Store) ProgressRemoteInstall(ctx context.Context, tx pgx.Tx, tenant, id, step string) error {
	if !installWord.MatchString(step) {
		return domain.Invalid
	}
	_, e := tx.Exec(ctx, `UPDATE sources.remote_installs SET step=$3 WHERE tenant_id=$1 AND install_id=$2 AND state='running' AND step<>'queued'`, tenant, id, step)
	return e
}

// StopRemoteBatch — «Остановить» (макет 50): установки пакета, ещё стоящие в очереди, закрываются (problem stopped),
// их коды отзываются; уже начатые доводятся до конца. Возвращает число остановленных.
func (Store) StopRemoteBatch(ctx context.Context, tx pgx.Tx, tenant, batch string) (int, error) {
	if !identifier.Valid(batch) {
		return 0, domain.NotFound
	}
	var exists bool
	if e := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM sources.remote_installs WHERE tenant_id=$1 AND batch_id=$2)`, tenant, batch).Scan(&exists); e != nil || !exists {
		if e == nil {
			e = domain.NotFound
		}
		return 0, e
	}
	tag, e := tx.Exec(ctx, `UPDATE sources.remote_installs SET state='failed',problem='stopped',finished_at=now() WHERE tenant_id=$1 AND batch_id=$2 AND state='running' AND step='queued'`, tenant, batch)
	if e != nil {
		return 0, e
	}
	_, e = tx.Exec(ctx, `UPDATE sources.registration_codes c SET revoked_at=now() FROM sources.remote_installs i
WHERE i.tenant_id=$1 AND i.batch_id=$2 AND c.tenant_id=i.tenant_id AND c.code_id=i.code_id AND i.problem='stopped' AND c.revoked_at IS NULL`, tenant, batch)
	return int(tag.RowsAffected()), e
}

// FinishRemoteInstall — итог исполнителя; при неудаче код отзывается.
func (Store) FinishRemoteInstall(ctx context.Context, tx pgx.Tx, tenant, id string, r InstallReport) error {
	if !installWord.MatchString(r.Step) || r.Problem != "" && !installWord.MatchString(r.Problem) || r.OK && r.Problem != "" ||
		r.HostKey != "" && !hostKeyRe.MatchString(r.HostKey) || r.CertSHA256 != "" && len(r.CertSHA256) != 64 {
		return domain.Invalid
	}
	state := "failed"
	if r.OK {
		state = "done"
	}
	tag, e := tx.Exec(ctx, `UPDATE sources.remote_installs SET state=$3,step=$4,problem=NULLIF($5,''),host_key_sha256=COALESCE(NULLIF($6,''),host_key_sha256),
 tls_cert_sha256=COALESCE(NULLIF($7,''),tls_cert_sha256),finished_at=now() WHERE tenant_id=$1 AND install_id=$2 AND state='running'`, tenant, id, state, r.Step, r.Problem, r.HostKey, r.CertSHA256)
	if e != nil || tag.RowsAffected() == 0 {
		return e
	}
	if !r.OK {
		_, e = tx.Exec(ctx, `UPDATE sources.registration_codes SET revoked_at=now() WHERE tenant_id=$1 AND code_id=(SELECT code_id FROM sources.remote_installs WHERE tenant_id=$1 AND install_id=$2) AND revoked_at IS NULL`, tenant, id)
	}
	return e
}

// RemoteInstall — запись журнала удалённых установок.
type RemoteInstall struct {
	ID              string     `json:"install_id"`
	Component       string     `json:"component"`
	Site            string     `json:"site_id"`
	SiteName        string     `json:"site_name"`
	CollectorSource *string    `json:"collector_source_id"`
	Address         string     `json:"address"`
	Kind            string     `json:"kind"`
	Port            int        `json:"port"`
	Username        string     `json:"username"`
	RegisterURL     string     `json:"register_url"`
	State           string     `json:"state"`
	Step            *string    `json:"step"`
	Problem         *string    `json:"problem"`
	Source          *string    `json:"source_id"`
	RequestedBy     string     `json:"requested_by"`
	RequestedAt     time.Time  `json:"requested_at"`
	FinishedAt      *time.Time `json:"finished_at"`
	Batch           string     `json:"batch_id"`
	StartedAt       *time.Time `json:"started_at"`
	Host            *string    `json:"host"`             // имя хоста из регистрации по коду
	FirstCollectAt  *time.Time `json:"first_collect_at"` // первый успешный сбор зарегистрированного источника
}

// RemoteInstalls — последние 300 удалённых установок (новые сверху); source_id — источник, зарегистрированный кодом.
func (Store) RemoteInstalls(ctx context.Context, tx pgx.Tx, tenant string) ([]RemoteInstall, error) {
	if e := closeStaleRemoteInstalls(ctx, tx, tenant); e != nil {
		return nil, e
	}
	rows, e := tx.Query(ctx, `SELECT i.install_id::text,i.component,i.site_id::text,COALESCE(st.name,''),i.collector_source_id::text,host(i.address),i.kind,i.port,i.username,i.register_url,
 i.state,i.step,i.problem,u.source_id::text,i.requested_by,i.requested_at,i.finished_at,
 COALESCE(i.batch_id,i.install_id)::text,i.started_at,NULLIF(u.hostname,''),src.last_successful_inventory_at
FROM sources.remote_installs i LEFT JOIN scope.sites st ON st.tenant_id=i.tenant_id AND st.site_id=i.site_id
LEFT JOIN LATERAL (SELECT x.source_id,x.hostname FROM sources.registration_uses x WHERE x.tenant_id=i.tenant_id AND x.code_id=i.code_id LIMIT 1) u ON true
LEFT JOIN sources.sources src ON src.tenant_id=i.tenant_id AND src.source_id=u.source_id
WHERE i.tenant_id=$1 ORDER BY i.requested_at DESC,i.address,i.install_id LIMIT 300`, tenant)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []RemoteInstall{}
	for rows.Next() {
		var x RemoteInstall
		if e = rows.Scan(&x.ID, &x.Component, &x.Site, &x.SiteName, &x.CollectorSource, &x.Address, &x.Kind, &x.Port, &x.Username, &x.RegisterURL,
			&x.State, &x.Step, &x.Problem, &x.Source, &x.RequestedBy, &x.RequestedAt, &x.FinishedAt, &x.Batch, &x.StartedAt, &x.Host, &x.FirstCollectAt); e != nil {
			return nil, e
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

// WinRMAccess — способ подключения WinRM цели сбора на тот же адрес (№189): удалённая установка подключается так же
// (полное имя ПК, CA администратора или домена, Kerberos по HTTP), а не NTLM по IP с отпечатком.
type WinRMAccess struct {
	Port       int
	ServerName string
	CAPEM      []byte
	Kerberos   bool
}

// RemoteWinRMTrust — способ WinRM цели сбора по адресу (последняя изменённая цель); false — цели нет.
func RemoteWinRMTrust(ctx context.Context, tx pgx.Tx, tenant, address string) (WinRMAccess, bool, error) {
	var t WinRMAccess
	var name, ca, transport *string
	e := tx.QueryRow(ctx, `SELECT t.port,t.tls_server_name,CASE WHEN t.tls_cert_origin='domain_ca' THEN (SELECT w.ca_pem FROM sources.winrm_trust w WHERE w.tenant_id=t.tenant_id) ELSE t.tls_ca_pem END,t.winrm_transport
 FROM sources.remote_targets t WHERE t.tenant_id=$1 AND t.address=$2::inet AND t.kind='winrm' AND t.tls_server_name IS NOT NULL ORDER BY t.state='active' DESC,t.last_collected_at DESC NULLS LAST,t.created_at DESC LIMIT 1`, tenant, address).Scan(&t.Port, &name, &ca, &transport)
	if errors.Is(e, pgx.ErrNoRows) {
		return t, false, nil
	}
	if e != nil {
		return t, false, e
	}
	if name != nil {
		t.ServerName = *name
	}
	if ca != nil {
		t.CAPEM = []byte(*ca)
	}
	t.Kerberos = transport != nil && *transport == "http_kerberos"
	if !t.Kerberos && len(t.CAPEM) == 0 {
		return WinRMAccess{}, false, nil // https по отпечатку — как у установки (PinnedRemoteKeys)
	}
	return t, true, nil
}
