package sources

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
	"github.com/jackc/pgx/v5"
)

// C58.14 (итоговый макет 36): учётные записи облаков РФ (Yandex Cloud, VK Cloud, SberCloud). Сбор ведёт центр (роль
// worker) по расписанию и по «Собрать сейчас»; здесь — хранение, выбор очередной учётной записи и итог сбора.

var (
	cloudScopeRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	cloudRegionRe = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)
)

type CloudAccount struct {
	ID             string            `json:"account_id"`
	Provider       string            `json:"provider"`
	Name           string            `json:"name"`
	Credential     string            `json:"credential_id"`
	CredentialName string            `json:"credential_name"`
	Username       string            `json:"credential_username"`
	Scopes         []string          `json:"scopes"`
	Region         *string           `json:"region"`
	Interval       int               `json:"interval_seconds"`
	State          string            `json:"state"`
	CollectAt      *time.Time        `json:"collect_requested_at"`
	LastAttempt    *time.Time        `json:"last_attempt_at"`
	LastCollected  *time.Time        `json:"last_collected_at"`
	LastError      *string           `json:"last_error"`
	Org            *string           `json:"org"`
	ScopeNames     map[string]string `json:"scope_names"`
	Counts         map[string]int    `json:"counts"`
	Instance       *string           `json:"instance_id"`
	Revision       string            `json:"revision"`
}

type CloudAccountInput struct {
	Provider   string   `json:"provider"`
	Name       string   `json:"name"`
	Credential string   `json:"credential_id"`
	Scopes     []string `json:"scopes"`
	Region     *string  `json:"region,omitempty"`
	Interval   int      `json:"interval_seconds,omitempty"`
}

type CloudAccountPatch struct {
	Revision   string    `json:"revision"`
	Name       *string   `json:"name,omitempty"`
	Credential *string   `json:"credential_id,omitempty"`
	Scopes     *[]string `json:"scopes,omitempty"`
	Region     *string   `json:"region,omitempty"`
	Interval   *int      `json:"interval_seconds,omitempty"`
	Active     *bool     `json:"active,omitempty"`
}

func cleanScopes(in []string) ([]string, bool) {
	out := []string{}
	seen := map[string]bool{}
	for _, s := range in {
		s = strings.TrimSpace(s)
		if !cloudScopeRe.MatchString(s) {
			return nil, false
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out, len(out) >= 1 && len(out) <= 32
}

func (Store) cloudCredentialOK(ctx context.Context, tx pgx.Tx, tenant, credential, provider string) error {
	if !identifier.Valid(credential) {
		return domain.Invalid
	}
	var ok bool
	e := tx.QueryRow(ctx, "SELECT active AND purpose='collect' FROM sources.collect_credentials WHERE tenant_id=$1 AND credential_id=$2 AND kind=$3", tenant, credential, provider).Scan(&ok)
	if errors.Is(e, pgx.ErrNoRows) || e == nil && !ok {
		return domain.Invalid
	}
	return e
}

func (s Store) CreateCloudAccount(ctx context.Context, tx pgx.Tx, tenant string, in CloudAccountInput) (CloudAccount, error) {
	name, ok := cleanText(in.Name, 128)
	scopes, sok := cleanScopes(in.Scopes)
	if !CloudKind(in.Provider) || !ok || !sok || in.Region != nil && !cloudRegionRe.MatchString(*in.Region) {
		return CloudAccount{}, domain.Invalid
	}
	if in.Interval == 0 {
		in.Interval = 3600
	}
	if in.Interval < 900 || in.Interval > 86400 {
		return CloudAccount{}, domain.Invalid
	}
	if e := s.cloudCredentialOK(ctx, tx, tenant, in.Credential, in.Provider); e != nil {
		return CloudAccount{}, e
	}
	id := identifier.New()
	if _, e := tx.Exec(ctx, `INSERT INTO sources.cloud_accounts(tenant_id,account_id,provider,name,credential_id,scopes,region,interval_seconds,collect_requested_at)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,now())`, tenant, id, in.Provider, name, in.Credential, scopes, in.Region, in.Interval); e != nil {
		return CloudAccount{}, discoveryConflict(e)
	}
	return s.CloudAccount(ctx, tx, tenant, id)
}

func (s Store) UpdateCloudAccount(ctx context.Context, tx pgx.Tx, tenant, id string, p CloudAccountPatch) (CloudAccount, error) {
	cur, e := s.CloudAccount(ctx, tx, tenant, id)
	if e != nil {
		return cur, e
	}
	if p.Revision != cur.Revision {
		return cur, domain.Conflict
	}
	name, scopes, region, interval, cred, state := cur.Name, cur.Scopes, cur.Region, cur.Interval, cur.Credential, cur.State
	if p.Name != nil {
		n, ok := cleanText(*p.Name, 128)
		if !ok {
			return cur, domain.Invalid
		}
		name = n
	}
	if p.Scopes != nil {
		sc, ok := cleanScopes(*p.Scopes)
		if !ok {
			return cur, domain.Invalid
		}
		scopes = sc
	}
	if p.Region != nil {
		if *p.Region == "" {
			region = nil
		} else if !cloudRegionRe.MatchString(*p.Region) {
			return cur, domain.Invalid
		} else {
			region = p.Region
		}
	}
	if p.Interval != nil {
		if *p.Interval < 900 || *p.Interval > 86400 {
			return cur, domain.Invalid
		}
		interval = *p.Interval
	}
	if p.Credential != nil {
		if e = s.cloudCredentialOK(ctx, tx, tenant, *p.Credential, cur.Provider); e != nil {
			return cur, e
		}
		cred = *p.Credential
	}
	if p.Active != nil {
		state = map[bool]string{true: "active", false: "disabled"}[*p.Active]
	}
	if _, e = tx.Exec(ctx, `UPDATE sources.cloud_accounts SET name=$3,scopes=$4,region=$5,interval_seconds=$6,credential_id=$7,state=$8,revision=revision+1
WHERE tenant_id=$1 AND account_id=$2`, tenant, id, name, scopes, region, interval, cred, state); e != nil {
		return cur, discoveryConflict(e)
	}
	return s.CloudAccount(ctx, tx, tenant, id)
}

func scanCloud(r pgx.Row) (CloudAccount, error) {
	var a CloudAccount
	var names, counts []byte
	e := r.Scan(&a.ID, &a.Provider, &a.Name, &a.Credential, &a.CredentialName, &a.Username, &a.Scopes, &a.Region, &a.Interval, &a.State, &a.CollectAt,
		&a.LastAttempt, &a.LastCollected, &a.LastError, &a.Org, &names, &counts, &a.Instance, &a.Revision)
	a.ScopeNames, a.Counts = map[string]string{}, map[string]int{}
	_ = json.Unmarshal(names, &a.ScopeNames)
	_ = json.Unmarshal(counts, &a.Counts)
	return a, e
}

func (Store) CloudAccount(ctx context.Context, tx pgx.Tx, tenant, id string) (CloudAccount, error) {
	if !identifier.Valid(id) {
		return CloudAccount{}, domain.NotFound
	}
	a, e := scanCloud(tx.QueryRow(ctx, `SELECT a.account_id::text,a.provider,a.name,a.credential_id::text,c.name,c.username,a.scopes,a.region,a.interval_seconds,a.state,a.collect_requested_at,
 a.last_attempt_at,a.last_collected_at,a.last_error,a.org,a.scope_names,a.counts,a.instance_id::text,a.revision::text
FROM sources.cloud_accounts a JOIN sources.collect_credentials c ON c.tenant_id=a.tenant_id AND c.credential_id=a.credential_id
WHERE a.tenant_id=$1 AND a.account_id=$2`, tenant, id))
	if errors.Is(e, pgx.ErrNoRows) {
		return a, domain.NotFound
	}
	return a, e
}

func (Store) CloudAccounts(ctx context.Context, tx pgx.Tx, tenant string) ([]CloudAccount, error) {
	rows, e := tx.Query(ctx, `SELECT a.account_id::text,a.provider,a.name,a.credential_id::text,c.name,c.username,a.scopes,a.region,a.interval_seconds,a.state,a.collect_requested_at,
 a.last_attempt_at,a.last_collected_at,a.last_error,a.org,a.scope_names,a.counts,a.instance_id::text,a.revision::text
FROM sources.cloud_accounts a JOIN sources.collect_credentials c ON c.tenant_id=a.tenant_id AND c.credential_id=a.credential_id
WHERE a.tenant_id=$1 ORDER BY a.provider,lower(a.name)`, tenant)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []CloudAccount{}
	for rows.Next() {
		a, e := scanCloud(rows)
		if e != nil {
			return nil, e
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// RequestCloudCollect — «Собрать сейчас»: worker заберёт учётную запись в ближайшую минуту.
func (s Store) RequestCloudCollect(ctx context.Context, tx pgx.Tx, tenant, id string) (CloudAccount, error) {
	if !identifier.Valid(id) {
		return CloudAccount{}, domain.NotFound
	}
	tag, e := tx.Exec(ctx, "UPDATE sources.cloud_accounts SET collect_requested_at=now() WHERE tenant_id=$1 AND account_id=$2 AND state='active'", tenant, id)
	if e != nil {
		return CloudAccount{}, e
	}
	if tag.RowsAffected() == 0 {
		return CloudAccount{}, domain.NotFound
	}
	return s.CloudAccount(ctx, tx, tenant, id)
}

// CloudJob — очередная учётная запись для сбора (без секрета: секрет worker читает из хранилища центра).
type CloudJob struct {
	Tenant, ID, Provider, Name, Credential, Username string
	Scopes                                           []string
	Region                                           string
}

// ClaimCloudAccounts — до limit учётных записей, которым пора собираться (по запросу или расписанию); отметка попытки
// ставится сразу, чтобы другой процесс центра не взял ту же запись.
func (Store) ClaimCloudAccounts(ctx context.Context, tx pgx.Tx, limit int) ([]CloudJob, error) {
	rows, e := tx.Query(ctx, `UPDATE sources.cloud_accounts a SET last_attempt_at=now(),collect_requested_at=NULL
FROM sources.collect_credentials c
WHERE c.tenant_id=a.tenant_id AND c.credential_id=a.credential_id AND (a.tenant_id,a.account_id) IN (
 SELECT x.tenant_id,x.account_id FROM sources.cloud_accounts x WHERE x.state='active'
  AND (x.collect_requested_at IS NOT NULL OR x.last_attempt_at IS NULL OR x.last_attempt_at + make_interval(secs => x.interval_seconds) <= now())
 ORDER BY x.collect_requested_at NULLS LAST, x.last_attempt_at NULLS FIRST LIMIT $1 FOR UPDATE OF x SKIP LOCKED)
 AND c.active
RETURNING a.tenant_id::text,a.account_id::text,a.provider,a.name,a.credential_id::text,c.username,a.scopes,coalesce(a.region,'')`, limit)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []CloudJob{}
	for rows.Next() {
		var j CloudJob
		if e = rows.Scan(&j.Tenant, &j.ID, &j.Provider, &j.Name, &j.Credential, &j.Username, &j.Scopes, &j.Region); e != nil {
			return nil, e
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// CloudResult — итог сбора или проверки подключения.
type CloudResult struct {
	Error       string
	Org         string
	ScopeNames  map[string]string
	Counts      map[string]int
	Instance    string
	CollectedAt time.Time
}

func (Store) FinishCloudAccount(ctx context.Context, tx pgx.Tx, tenant, id string, r CloudResult) error {
	if r.Error != "" { // ошибка — прежние «Собрано» и имена каталогов остаются, пока сбор не пройдёт
		_, e := tx.Exec(ctx, "UPDATE sources.cloud_accounts SET last_error=$3 WHERE tenant_id=$1 AND account_id=$2", tenant, id, cut(r.Error, 128))
		return e
	}
	names, _ := json.Marshal(r.ScopeNames)
	counts, _ := json.Marshal(r.Counts)
	var inst *string
	if r.Instance != "" {
		inst = &r.Instance
	}
	_, e := tx.Exec(ctx, `UPDATE sources.cloud_accounts SET last_error=NULL,last_collected_at=$3,org=nullif($4,''),scope_names=$5::jsonb,counts=$6::jsonb,instance_id=coalesce($7::uuid,instance_id)
WHERE tenant_id=$1 AND account_id=$2`, tenant, id, r.CollectedAt, cut(r.Org, 256), string(names), string(counts), inst)
	return e
}

func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for len(s) > 0 && s[len(s)-1]&0xC0 == 0x80 {
		s = s[:len(s)-1]
	}
	return s
}

// PlatformTarget — цель сбора платформы на коллекторе (vSphere, zVirt, Proxmox, Kubernetes, Redfish) для списка
// «Источники → Платформы» (макет 36): площадка — по коллектору.
type PlatformTarget struct {
	ID            string
	Kind          string
	Address       string
	State         string
	Interval      int
	LastCollected *time.Time
	LastError     *string
	SiteName      string
}

func (Store) PlatformTargets(ctx context.Context, tx pgx.Tx, tenant string) ([]PlatformTarget, error) {
	rows, e := tx.Query(ctx, `SELECT t.target_id::text,t.kind,host(t.address),t.state,t.interval_seconds,t.last_collected_at,t.last_error,COALESCE(st.name,'')
FROM sources.remote_targets t JOIN sources.sources s ON s.tenant_id=t.tenant_id AND s.source_id=t.collector_id
LEFT JOIN scope.sites st ON st.tenant_id=s.tenant_id AND st.site_id=s.site_id
WHERE t.tenant_id=$1 AND t.kind IN ('vsphere','ovirt','proxmox','redfish','kubernetes') ORDER BY t.kind,t.address`, tenant)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []PlatformTarget{}
	for rows.Next() {
		var t PlatformTarget
		if e = rows.Scan(&t.ID, &t.Kind, &t.Address, &t.State, &t.Interval, &t.LastCollected, &t.LastError, &t.SiteName); e != nil {
			return nil, e
		}
		out = append(out, t)
	}
	return out, rows.Err()
}
