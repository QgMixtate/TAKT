package sources

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
	"github.com/jackc/pgx/v5"
)

// C51.03: учётки сбора — только описание (название, тип, логин); секрет хранится в хранилище секретов центра.

type CollectCredential struct {
	ID            string    `json:"credential_id"`
	Name          string    `json:"name"`
	Kind          string    `json:"kind"`
	Username      string    `json:"username"`
	Active        bool      `json:"active"`
	Revision      string    `json:"revision"`
	SecretChanged time.Time `json:"secret_changed_at"`
	Targets       int       `json:"targets"`
	// PublicKey — открытый ключ, сгенерированный центром (строка для authorized_keys); nil — секрет задан вручную
	PublicKey *string `json:"public_key"`
	// C58.04: назначение (collect — сбор на чтение, install — установка агента) и область «этот коллектор, эти сети»
	Purpose string          `json:"purpose"`
	Scope   CredentialScope `json:"scope"`
}

func validKind(k string) bool {
	return k == "ssh" || k == "winrm" || k == "snmp" || k == "vsphere" || k == "ovirt" || k == "proxmox" || k == "redfish" || k == "kubernetes" || CloudKind(k)
}

// CloudKind — учётка облака РФ (C58.14): собирает центр, целей сбора на коллекторе нет.
func CloudKind(k string) bool { return k == "yandex_cloud" || k == "vk_cloud" || k == "sber_cloud" }

func cleanText(s string, max int) (string, bool) {
	s = strings.TrimSpace(s)
	return s, s != "" && len([]rune(s)) <= max && !strings.ContainsAny(s, "\x00\r\n")
}

// CredentialSecretKey — имя секрета учётки в хранилище секретов.
func CredentialSecretKey(id string) string { return "collect-" + id }

func (Store) CreateCredential(ctx context.Context, tx pgx.Tx, tenant, id, name, kind, username string, publicKey *string) (CollectCredential, error) {
	return Store{}.CreateCredentialScoped(ctx, tx, tenant, id, name, kind, username, publicKey, "collect", nil)
}

// CreateCredentialScoped — C58.04: учётка с назначением и областью (nil — все collector; для install область обязательна,
// способ — только ssh или winrm).
func (st Store) CreateCredentialScoped(ctx context.Context, tx pgx.Tx, tenant, id, name, kind, username string, publicKey *string, purpose string, scope *CredentialScope) (CollectCredential, error) {
	n, ok1 := cleanText(name, 128)
	u, ok2 := cleanText(username, 256)
	if purpose == "" {
		purpose = "collect"
	}
	if !ok1 || !ok2 || !validKind(kind) || !identifier.Valid(id) || (purpose != "collect" && purpose != "install") ||
		purpose == "install" && (scope == nil || scope.All || kind != "ssh" && kind != "winrm") {
		return CollectCredential{}, domain.Invalid
	}
	sc := CredentialScope{All: true}
	if scope != nil {
		var e error
		if sc, e = checkScope(ctx, tx, tenant, *scope); e != nil {
			return CollectCredential{}, e
		}
	}
	if _, e := tx.Exec(ctx, `INSERT INTO sources.collect_credentials(tenant_id,credential_id,name,kind,username,public_key,purpose,scope_all,scope_collectors,scope_networks)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9::uuid[],$10::uuid[])`, tenant, id, n, kind, u, publicKey, purpose, sc.All, nonNil(sc.Collectors), nonNil(sc.Networks)); e != nil {
		return CollectCredential{}, discoveryConflict(e)
	}
	return st.Credential(ctx, tx, tenant, id)
}

// PatchCredential меняет описание; secretChanged — секрет перезаписан (отметка времени смены).
func (Store) PatchCredential(ctx context.Context, tx pgx.Tx, tenant, id, revision string, name, username *string, active *bool, secretChanged bool, publicKey *string) (CollectCredential, error) {
	if !identifier.Valid(id) {
		return CollectCredential{}, domain.NotFound
	}
	if name != nil {
		n, ok := cleanText(*name, 128)
		if !ok {
			return CollectCredential{}, domain.Invalid
		}
		name = &n
	}
	if username != nil {
		u, ok := cleanText(*username, 256)
		if !ok {
			return CollectCredential{}, domain.Invalid
		}
		username = &u
	}
	tag, e := tx.Exec(ctx, `UPDATE sources.collect_credentials SET name=COALESCE($4,name),username=COALESCE($5,username),active=COALESCE($6,active),
secret_changed_at=CASE WHEN $7 THEN now() ELSE secret_changed_at END,public_key=CASE WHEN $7 THEN $8 ELSE public_key END,
revision=revision+1 WHERE tenant_id=$1 AND credential_id=$2 AND revision::text=$3`, tenant, id, revision, name, username, active, secretChanged, publicKey)
	if e != nil {
		return CollectCredential{}, discoveryConflict(e)
	}
	if tag.RowsAffected() == 0 {
		if _, e = (Store{}).Credential(ctx, tx, tenant, id); e != nil {
			return CollectCredential{}, e
		}
		return CollectCredential{}, domain.Revision
	}
	return (Store{}).Credential(ctx, tx, tenant, id)
}

func (Store) Credential(ctx context.Context, tx pgx.Tx, tenant, id string) (CollectCredential, error) {
	var c CollectCredential
	if !identifier.Valid(id) {
		return c, domain.NotFound
	}
	e := tx.QueryRow(ctx, `SELECT c.credential_id::text,c.name,c.kind,c.username,c.active,c.revision::text,c.secret_changed_at,
(SELECT count(*) FROM sources.remote_targets t WHERE t.tenant_id=c.tenant_id AND t.credential_id=c.credential_id AND t.state<>'disabled')::int,c.public_key,
c.purpose,c.scope_all,c.scope_collectors::text[],c.scope_networks::text[]
FROM sources.collect_credentials c WHERE c.tenant_id=$1 AND c.credential_id=$2`, tenant, id).Scan(&c.ID, &c.Name, &c.Kind, &c.Username, &c.Active, &c.Revision, &c.SecretChanged, &c.Targets, &c.PublicKey,
		&c.Purpose, &c.Scope.All, &c.Scope.Collectors, &c.Scope.Networks)
	if errors.Is(e, pgx.ErrNoRows) {
		return c, domain.NotFound
	}
	return c, e
}

func (Store) Credentials(ctx context.Context, tx pgx.Tx, tenant string) ([]CollectCredential, error) {
	rows, e := tx.Query(ctx, `SELECT c.credential_id::text,c.name,c.kind,c.username,c.active,c.revision::text,c.secret_changed_at,
(SELECT count(*) FROM sources.remote_targets t WHERE t.tenant_id=c.tenant_id AND t.credential_id=c.credential_id AND t.state<>'disabled')::int,c.public_key,
c.purpose,c.scope_all,c.scope_collectors::text[],c.scope_networks::text[]
FROM sources.collect_credentials c WHERE c.tenant_id=$1 ORDER BY c.active DESC, lower(c.name), c.credential_id`, tenant)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []CollectCredential{}
	for rows.Next() {
		var c CollectCredential
		if e = rows.Scan(&c.ID, &c.Name, &c.Kind, &c.Username, &c.Active, &c.Revision, &c.SecretChanged, &c.Targets, &c.PublicKey,
			&c.Purpose, &c.Scope.All, &c.Scope.Collectors, &c.Scope.Networks); e != nil {
			return nil, e
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
