package sources

import (
	"context"
	"errors"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
)

// C58.05 «Установить агент» (decisions/C58-collector-discovery.md, раздел 7): задание на узел обнаружения, учётка
// purpose=install в области collector/сегмента, способ — по портам (5985/5986 → WinRM, 22 → SSH). Collector получает
// одноразовый код регистрации агента (1 установка, 1 ч) и секрет учётки только при выдаче задания; команды установки
// — фиксированные в collector. Источник агента — по использованию кода.

// InstallCredentialFor — учётка «для установки» способа kind в области collector/сегмента.
func InstallCredentialFor(ctx context.Context, tx pgx.Tx, tenant, kind, collector, network string) (string, error) {
	var id string
	e := tx.QueryRow(ctx, `SELECT credential_id::text FROM sources.collect_credentials
WHERE tenant_id=$1 AND kind=$2 AND active AND purpose='install' AND ($3::uuid=ANY(scope_collectors) OR $4::uuid=ANY(scope_networks))
ORDER BY ($4::uuid=ANY(scope_networks)) DESC,lower(name),credential_id LIMIT 1`, tenant, kind, collector, network).Scan(&id)
	if errors.Is(e, pgx.ErrNoRows) {
		return "", nil
	}
	return id, e
}

// InstallInput — «Установить агент» группой: способ auto (по портам) | ssh | winrm; учётка — заданная или по области.
type InstallInput struct {
	Kind       string
	Credential string
}

// installKind — WinRM только HTTPS 5986 (NTLM по HTTP не используется, Kerberos требует имени ПК), иначе SSH 22.
func installKind(ports []int32) (string, int) {
	for _, p := range ports {
		if p == 5986 {
			return "winrm", 5986
		}
	}
	for _, p := range ports {
		if p == 22 {
			return "ssh", 22
		}
	}
	return "", 0
}

// InstallDevices — поставить задания установки; узел пропускается с кодом: игнорирован, нет способа, нет учётки,
// установка уже идёт, агент уже есть (актив узла получает данные от агента).
func (Store) InstallDevices(ctx context.Context, tx pgx.Tx, tenant, actor string, items []DeviceRef, in InstallInput) ([]DeviceOutcome, error) {
	if in.Kind != "" && in.Kind != "auto" && in.Kind != "ssh" && in.Kind != "winrm" || in.Credential != "" && !identifier.Valid(in.Credential) {
		return nil, domain.Invalid
	}
	out := []DeviceOutcome{}
	for _, x := range items {
		o := DeviceOutcome{Network: x.Network, IP: x.IP, Result: "skipped"}
		var collector, disposition string
		var ports []int32
		var agent bool
		e := tx.QueryRow(ctx, `SELECT n.collector_id::text,h.ports,h.disposition,
 EXISTS(SELECT 1 FROM assets.source_records r JOIN sources.sources s ON s.tenant_id=r.tenant_id AND s.source_id=r.source_id
  WHERE r.tenant_id=h.tenant_id AND r.asset_uid=h.asset_uid AND s.source_kind='agent' AND s.state='active'
  AND NOT EXISTS(SELECT 1 FROM sources.remote_targets t WHERE t.tenant_id=s.tenant_id AND t.agent_source_id=s.source_id))
FROM sources.discovery_hosts h JOIN sources.discovery_networks n USING(tenant_id,network_id)
WHERE h.tenant_id=$1 AND h.network_id=$2 AND h.ip=$3::inet AND n.active`, tenant, x.Network, x.IP).Scan(&collector, &ports, &disposition, &agent)
		switch {
		case errors.Is(e, pgx.ErrNoRows):
			o.Code = "NOT_FOUND"
		case e != nil:
			return nil, e
		case disposition == "ignored":
			o.Code = "IGNORED"
		case agent:
			o.Code = "AGENT_PRESENT"
		}
		if o.Code != "" {
			out = append(out, o)
			continue
		}
		kind, port := installKind(ports)
		if in.Kind == "ssh" {
			kind, port = "ssh", 22
		} else if in.Kind == "winrm" {
			kind, port = "winrm", 5986
		}
		if kind == "" {
			o.Code = "NO_METHOD"
			out = append(out, o)
			continue
		}
		cred := in.Credential
		if cred == "" {
			if cred, e = InstallCredentialFor(ctx, tx, tenant, kind, collector, x.Network); e != nil {
				return nil, e
			}
		} else {
			var ok bool
			if e = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM sources.collect_credentials WHERE tenant_id=$1 AND credential_id=$2 AND kind=$3 AND active AND purpose='install'
AND ($4::uuid=ANY(scope_collectors) OR $5::uuid=ANY(scope_networks)))`, tenant, cred, kind, collector, x.Network).Scan(&ok); e != nil {
				return nil, e
			}
			if !ok {
				cred = ""
			}
		}
		if cred == "" {
			o.Code = "NO_CREDENTIAL"
			out = append(out, o)
			continue
		}
		id := identifier.New()
		tag, e := tx.Exec(ctx, `INSERT INTO sources.agent_installs(tenant_id,install_id,collector_id,network_id,ip,kind,port,credential_id,requested_by)
VALUES($1,$2,$3,$4,$5::inet,$6,$7,$8,$9) ON CONFLICT DO NOTHING`, tenant, id, collector, x.Network, x.IP, kind, port, cred, actor)
		if e != nil {
			return nil, e
		}
		if tag.RowsAffected() == 0 {
			o.Code = "INSTALL_RUNNING"
			out = append(out, o)
			continue
		}
		o.Result, o.Code, o.Install = "done", "QUEUED", &id
		out = append(out, o)
	}
	return out, nil
}

// Install — задание установки в списке.
type Install struct {
	ID          string     `json:"install_id"`
	Collector   string     `json:"collector_id"`
	Network     string     `json:"network_id"`
	NetworkName string     `json:"network_name"`
	Site        string     `json:"site_id"`
	SiteName    string     `json:"site_name"`
	IP          string     `json:"ip"`
	Kind        string     `json:"kind"`
	Port        int        `json:"port"`
	Credential  string     `json:"credential_id"`
	CredName    string     `json:"credential_name"`
	State       string     `json:"state"`
	Step        *string    `json:"step"`
	Problem     *string    `json:"problem"`
	AgentSource *string    `json:"agent_source_id"`
	RequestedBy string     `json:"requested_by"`
	RequestedAt time.Time  `json:"requested_at"`
	FinishedAt  *time.Time `json:"finished_at"`
}

type InstallQuery struct {
	Site, Collector, Network, State, Q string
	Sort                               string // requested_at|ip|state|finished_at
	Desc                               bool
	Offset, Limit                      int
}

func ValidInstallQuery(q InstallQuery) bool {
	for _, id := range []string{q.Site, q.Collector, q.Network} {
		if id != "" && !identifier.Valid(id) {
			return false
		}
	}
	states := map[string]bool{"": true, "queued": true, "running": true, "done": true, "failed": true, "cancelled": true, "open": true}
	sorts := map[string]bool{"": true, "requested_at": true, "ip": true, "state": true, "finished_at": true}
	return states[q.State] && sorts[q.Sort] && len(q.Q) <= 64 && q.Offset >= 0 && q.Limit >= 1 && q.Limit <= 500
}

// Installs — задания установки с фильтрами (по умолчанию новые сверху); q — адрес, диапазон или подсеть.
func (Store) Installs(ctx context.Context, tx pgx.Tx, tenant string, q InstallQuery) ([]Install, int, error) {
	from, to, _ := deviceQ(q.Q)
	desc := q.Desc
	if q.Sort == "" {
		desc = !desc
	}
	rows, e := tx.Query(ctx, `SELECT i.install_id::text,i.collector_id::text,i.network_id::text,n.name,n.site_id::text,COALESCE(st.name,''),host(i.ip),i.kind,i.port,i.credential_id::text,c.name,
 i.state,i.step,i.problem,(SELECT u.source_id::text FROM sources.registration_uses u WHERE u.tenant_id=i.tenant_id AND u.code_id=i.code_id LIMIT 1),i.requested_by,i.requested_at,i.finished_at,count(*) OVER()
FROM sources.agent_installs i JOIN sources.discovery_networks n ON n.tenant_id=i.tenant_id AND n.network_id=i.network_id
JOIN sources.collect_credentials c ON c.tenant_id=i.tenant_id AND c.credential_id=i.credential_id LEFT JOIN scope.sites st ON st.tenant_id=n.tenant_id AND st.site_id=n.site_id
WHERE i.tenant_id=$1 AND ($2='' OR n.site_id::text=$2) AND ($3='' OR i.collector_id::text=$3) AND ($4='' OR i.network_id::text=$4)
 AND ($5='' OR i.state=$5 OR ($5='open' AND i.state IN ('queued','running'))) AND ($6='' OR i.ip BETWEEN NULLIF($6,'')::inet AND NULLIF($7,'')::inet)
ORDER BY
 CASE WHEN $8 IN ('','requested_at') AND NOT $9 THEN i.requested_at END, CASE WHEN $8 IN ('','requested_at') AND $9 THEN i.requested_at END DESC,
 CASE WHEN $8='ip' AND NOT $9 THEN i.ip END, CASE WHEN $8='ip' AND $9 THEN i.ip END DESC,
 CASE WHEN $8='state' AND NOT $9 THEN i.state END, CASE WHEN $8='state' AND $9 THEN i.state END DESC,
 CASE WHEN $8='finished_at' AND NOT $9 THEN i.finished_at END, CASE WHEN $8='finished_at' AND $9 THEN i.finished_at END DESC NULLS LAST,
 i.install_id
OFFSET $10 LIMIT $11`, tenant, q.Site, q.Collector, q.Network, q.State, from, to, q.Sort, desc, q.Offset, q.Limit)
	if e != nil {
		return nil, 0, e
	}
	defer rows.Close()
	out, total := []Install{}, 0
	for rows.Next() {
		var x Install
		if e = rows.Scan(&x.ID, &x.Collector, &x.Network, &x.NetworkName, &x.Site, &x.SiteName, &x.IP, &x.Kind, &x.Port, &x.Credential, &x.CredName,
			&x.State, &x.Step, &x.Problem, &x.AgentSource, &x.RequestedBy, &x.RequestedAt, &x.FinishedAt, &total); e != nil {
			return nil, 0, e
		}
		out = append(out, x)
	}
	return out, total, rows.Err()
}

// CancelInstall — снять установку, которую collector ещё не взял.
func (Store) CancelInstall(ctx context.Context, tx pgx.Tx, tenant, id string) error {
	if !identifier.Valid(id) {
		return domain.NotFound
	}
	tag, e := tx.Exec(ctx, `UPDATE sources.agent_installs SET state='cancelled',finished_at=now() WHERE tenant_id=$1 AND install_id=$2 AND state='queued'`, tenant, id)
	if e != nil {
		return e
	}
	if tag.RowsAffected() == 0 {
		var ok bool
		if e = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM sources.agent_installs WHERE tenant_id=$1 AND install_id=$2)`, tenant, id).Scan(&ok); e != nil {
			return e
		}
		if !ok {
			return domain.NotFound
		}
		return domain.Conflict
	}
	return nil
}

// InstallJob — задание collector (секрет учётки добавляет вызывающий из хранилища секретов).
type InstallJob struct {
	ID         string  `json:"install_id"`
	IP         string  `json:"ip"`
	Kind       string  `json:"kind"`
	Port       int     `json:"port"`
	Username   string  `json:"username"`
	Code       string  `json:"registration_code"`
	HostKey    *string `json:"host_key_sha256"` // SSH: закреплённый у цели сбора этого адреса (иначе — при первом подключении)
	CertSHA256 *string `json:"tls_cert_sha256"` // WinRM HTTPS: так же
	Credential string  `json:"-"`
	Tenant     string  `json:"-"`
	Source     string  `json:"-"`
}

// ClaimInstall — следующее задание collector: одноразовый код регистрации агента этого collector (1 установка, 1 ч)
// создаётся при выдаче; открытый код уходит только collector. Зависшие (running дольше 30 мин) закрываются failed.
func (s *MachineService) ClaimInstall(ctx context.Context, fp string) (*InstallJob, error) {
	tx, e := s.Pool.Begin(ctx)
	if e != nil {
		return nil, e
	}
	defer tx.Rollback(ctx)
	actor, e := s.collectorActor(ctx, tx, fp)
	if e != nil {
		return nil, e
	}
	if _, e = tx.Exec(ctx, `UPDATE sources.agent_installs SET state='failed',problem='collector_timeout',finished_at=now() WHERE tenant_id=$1 AND collector_id=$2 AND state='running' AND claimed_at < now()-interval '30 minutes'`, actor.Tenant, actor.Source); e != nil {
		return nil, e
	}
	var j InstallJob
	var site string
	e = tx.QueryRow(ctx, `SELECT i.install_id::text,host(i.ip),i.kind,i.port,c.username,c.credential_id::text,n.site_id::text,
 COALESCE((SELECT t.host_key_sha256 FROM sources.remote_targets t WHERE t.tenant_id=i.tenant_id AND t.address=i.ip AND t.kind='ssh' AND t.host_key_sha256 IS NOT NULL AND sources.same_place(i.tenant_id,t.site_id,i.ip,n.site_id) LIMIT 1),
  (SELECT p.host_key_sha256 FROM sources.agent_installs p JOIN sources.discovery_networks pn ON pn.tenant_id=p.tenant_id AND pn.network_id=p.network_id AND pn.site_id=n.site_id WHERE p.tenant_id=i.tenant_id AND p.ip=i.ip AND p.host_key_sha256 IS NOT NULL ORDER BY p.finished_at DESC NULLS LAST LIMIT 1)),
 COALESCE((SELECT t.tls_cert_sha256 FROM sources.remote_targets t WHERE t.tenant_id=i.tenant_id AND t.address=i.ip AND t.kind='winrm' AND t.tls_cert_sha256 IS NOT NULL AND sources.same_place(i.tenant_id,t.site_id,i.ip,n.site_id) LIMIT 1),
  (SELECT p.tls_cert_sha256 FROM sources.agent_installs p JOIN sources.discovery_networks pn ON pn.tenant_id=p.tenant_id AND pn.network_id=p.network_id AND pn.site_id=n.site_id WHERE p.tenant_id=i.tenant_id AND p.ip=i.ip AND p.tls_cert_sha256 IS NOT NULL ORDER BY p.finished_at DESC NULLS LAST LIMIT 1))
FROM sources.agent_installs i JOIN sources.collect_credentials c ON c.tenant_id=i.tenant_id AND c.credential_id=i.credential_id
JOIN sources.discovery_networks n ON n.tenant_id=i.tenant_id AND n.network_id=i.network_id
WHERE i.tenant_id=$1 AND i.collector_id=$2 AND i.state='queued' AND c.active AND c.purpose='install' AND (i.collector_id=ANY(c.scope_collectors) OR i.network_id=ANY(c.scope_networks))
ORDER BY i.requested_at,i.install_id LIMIT 1 FOR UPDATE OF i SKIP LOCKED`, actor.Tenant, actor.Source).
		Scan(&j.ID, &j.IP, &j.Kind, &j.Port, &j.Username, &j.Credential, &site, &j.HostKey, &j.CertSHA256)
	if errors.Is(e, pgx.ErrNoRows) {
		return nil, tx.Commit(ctx)
	}
	if e != nil {
		return nil, e
	}
	if actor.Collector == nil {
		return nil, domain.Unauthorized
	}
	code, codeID := newRegistrationCode(), identifier.New()
	if _, e = tx.Exec(ctx, `INSERT INTO sources.registration_codes(tenant_id,code_id,code_hash,source_kind,site_id,collector_id,max_uses,expires_at,comment,created_by)
VALUES($1,$2,$3,'agent',$4,$5,1,clock_timestamp()+interval '1 hour',$6,$7)`, actor.Tenant, codeID, codeHash(code), site, *actor.Collector, "установка агента на "+j.IP, "collector:"+actor.Source); e != nil {
		return nil, e
	}
	if _, e = tx.Exec(ctx, `UPDATE sources.agent_installs SET state='running',claimed_at=now(),code_id=$3,step='claimed' WHERE tenant_id=$1 AND install_id=$2`, actor.Tenant, j.ID, codeID); e != nil {
		return nil, e
	}
	j.Code, j.Tenant, j.Source = code, actor.Tenant, actor.Source
	return &j, tx.Commit(ctx)
}

// InstallReport — итог collector: шаг, на котором остановился, и код проблемы (без текста от узла).
type InstallReport struct {
	OK         bool   `json:"ok"`
	Step       string `json:"step"`
	Problem    string `json:"problem,omitempty"`
	HostKey    string `json:"host_key_sha256,omitempty"` // запомнен при первом подключении
	CertSHA256 string `json:"tls_cert_sha256,omitempty"`
}

var installWord = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

// ReportInstall — collector сообщает итог своей установки; повтор по завершённой — без изменений.
func (s *MachineService) ReportInstall(ctx context.Context, fp, id string, r InstallReport) (tenant, collector string, err error) {
	if !identifier.Valid(id) || !installWord.MatchString(r.Step) || r.Problem != "" && !installWord.MatchString(r.Problem) || r.OK && r.Problem != "" ||
		r.HostKey != "" && !hostKeyRe.MatchString(r.HostKey) || r.CertSHA256 != "" && !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(r.CertSHA256) {
		return "", "", domain.Invalid
	}
	tx, e := s.Pool.Begin(ctx)
	if e != nil {
		return "", "", e
	}
	defer tx.Rollback(ctx)
	actor, e := s.collectorActor(ctx, tx, fp)
	if e != nil {
		return "", "", e
	}
	state := "failed"
	if r.OK {
		state = "done"
	}
	tag, e := tx.Exec(ctx, `UPDATE sources.agent_installs SET state=$4,step=$5,problem=NULLIF($6,''),host_key_sha256=COALESCE(NULLIF($7,''),host_key_sha256),
 tls_cert_sha256=COALESCE(NULLIF($8,''),tls_cert_sha256),finished_at=now() WHERE tenant_id=$1 AND install_id=$2 AND collector_id=$3 AND state='running'`,
		actor.Tenant, id, actor.Source, state, r.Step, r.Problem, r.HostKey, r.CertSHA256)
	if e != nil {
		return "", "", e
	}
	if tag.RowsAffected() == 0 {
		var ok bool
		if e = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM sources.agent_installs WHERE tenant_id=$1 AND install_id=$2 AND collector_id=$3)`, actor.Tenant, id, actor.Source).Scan(&ok); e != nil {
			return "", "", e
		}
		if !ok {
			return "", "", domain.NotFound
		}
		return actor.Tenant, actor.Source, nil
	}
	// установка не удалась — код больше не нужен, отзываем (при успехе он уже использован агентом или истечёт за час)
	if !r.OK {
		if _, e = tx.Exec(ctx, `UPDATE sources.registration_codes SET revoked_at=now() WHERE tenant_id=$1 AND code_id=(SELECT code_id FROM sources.agent_installs WHERE tenant_id=$1 AND install_id=$2) AND revoked_at IS NULL`, actor.Tenant, id); e != nil {
			return "", "", e
		}
	}
	return actor.Tenant, actor.Source, tx.Commit(ctx)
}
