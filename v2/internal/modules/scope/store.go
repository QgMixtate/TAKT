package scope

import (
	"context"
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
)

// Store — модуль scope (C58.01, ISSUES №156): площадки организации. Пишет только в схему scope.
// Площадка создаётся вместе с сетевой областью «default» — без неё collector и агенты площадки не регистрируются
// (выдача grant берёт единственную область площадки). Удалить можно только пустую площадку (FK RESTRICT).
type Store struct{}

// ErrNotEmpty — на площадке есть collector, агенты, активы, подсети или объекты инфраструктуры.
var ErrNotEmpty = errors.New("site is not empty")

type Site struct {
	ID         string `json:"site_id"`
	Name       string `json:"name"`
	FallbackID string `json:"fallback_subject_id"`
	Fallback   string `json:"fallback_name"`
	Revision   string `json:"revision"`
	Collectors int    `json:"collectors"`
	Agents     int    `json:"agents"`
	Assets     int    `json:"assets"`
	Networks   int    `json:"networks"`
}

type SiteInput struct {
	Name       string `json:"name"`
	FallbackID string `json:"fallback_subject_id"`
}

type SitePatch struct {
	Name       *string `json:"name,omitempty"`
	FallbackID *string `json:"fallback_subject_id,omitempty"`
}

func cleanName(s string) (string, bool) {
	s = strings.TrimSpace(s)
	n := utf8.RuneCountInString(s)
	return s, n >= 1 && n <= 128 && !strings.ContainsAny(s, "\r\n\t")
}

// siteRows — площадки организации (site пусто — все).
func siteRows(ctx context.Context, tx pgx.Tx, tenant, site string) ([]Site, error) {
	rows, e := tx.Query(ctx, `SELECT s.site_id::text,s.name,s.fallback_subject_id::text,COALESCE(t.name,''),s.revision::text,
(SELECT count(*) FROM sources.sources x WHERE x.tenant_id=s.tenant_id AND x.site_id=s.site_id AND x.source_kind='collector' AND x.state IN ('pending','active')),
(SELECT count(*) FROM sources.sources x WHERE x.tenant_id=s.tenant_id AND x.site_id=s.site_id AND x.source_kind='agent' AND x.state IN ('pending','active')),
(SELECT count(*) FROM assets.assets a WHERE a.tenant_id=s.tenant_id AND a.site_id=s.site_id AND a.merged_into IS NULL AND a.retired_at IS NULL),
(SELECT count(*) FROM sources.discovery_networks n WHERE n.tenant_id=s.tenant_id AND n.site_id=s.site_id AND n.active)
FROM scope.sites s LEFT JOIN responsibility.subjects t ON t.tenant_id=s.tenant_id AND t.subject_id=s.fallback_subject_id
WHERE s.tenant_id=$1 AND ($2='' OR s.site_id::text=$2) ORDER BY lower(s.name),s.site_id`, tenant, site)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []Site{}
	for rows.Next() {
		var x Site
		if e = rows.Scan(&x.ID, &x.Name, &x.FallbackID, &x.Fallback, &x.Revision, &x.Collectors, &x.Agents, &x.Assets, &x.Networks); e != nil {
			return nil, e
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

// Sites — площадки организации по имени.
func (Store) Sites(ctx context.Context, tx pgx.Tx, tenant string) ([]Site, error) {
	return siteRows(ctx, tx, tenant, "")
}

func (Store) Site(ctx context.Context, tx pgx.Tx, tenant, id string) (Site, error) {
	if !identifier.Valid(id) {
		return Site{}, domain.NotFound
	}
	list, e := siteRows(ctx, tx, tenant, id)
	if e != nil {
		return Site{}, e
	}
	if len(list) == 0 {
		return Site{}, domain.NotFound
	}
	return list[0], nil
}

// nameTaken — имя площадки уникально в организации без учёта регистра (транзакция держит блокировку реестра).
func nameTaken(ctx context.Context, tx pgx.Tx, tenant, name, except string) (bool, error) {
	var taken bool
	e := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM scope.sites WHERE tenant_id=$1 AND lower(name)=lower($2) AND site_id::text<>$3)`, tenant, name, except).Scan(&taken)
	return taken, e
}

func pgError(e error) error {
	var pg *pgconn.PgError
	if errors.As(e, &pg) {
		switch pg.Code {
		case "23514": // резервная команда не активна или не команда (site_fallback_guard)
			return domain.Invalid
		case "23503":
			return domain.Invalid
		}
	}
	return e
}

// Create — новая площадка с сетевой областью «default». Резервная команда — действующая команда (проверяет триггер).
func (Store) Create(ctx context.Context, tx pgx.Tx, tenant string, in SiteInput) (Site, error) {
	name, ok := cleanName(in.Name)
	if !ok || !identifier.Valid(in.FallbackID) {
		return Site{}, domain.Invalid
	}
	if taken, e := nameTaken(ctx, tx, tenant, name, ""); e != nil {
		return Site{}, e
	} else if taken {
		return Site{}, domain.Conflict
	}
	id := identifier.New()
	if _, e := tx.Exec(ctx, `INSERT INTO scope.sites(tenant_id,site_id,name,fallback_subject_id) VALUES($1,$2,$3,$4)`, tenant, id, name, in.FallbackID); e != nil {
		return Site{}, pgError(e)
	}
	if _, e := tx.Exec(ctx, `INSERT INTO scope.network_scopes(tenant_id,scope_id,site_id,namespace) VALUES($1,$2,$3,'default')`, tenant, identifier.New(), id); e != nil {
		return Site{}, e
	}
	return Store{}.Site(ctx, tx, tenant, id)
}

// Update — переименовать площадку и/или сменить резервную команду.
func (st Store) Update(ctx context.Context, tx pgx.Tx, tenant, id string, in SitePatch) (Site, error) {
	cur, e := st.Site(ctx, tx, tenant, id)
	if e != nil {
		return cur, e
	}
	if in.Name == nil && in.FallbackID == nil {
		return cur, domain.Invalid
	}
	name, fallback := cur.Name, cur.FallbackID
	if in.Name != nil {
		var ok bool
		if name, ok = cleanName(*in.Name); !ok {
			return cur, domain.Invalid
		}
		if taken, e := nameTaken(ctx, tx, tenant, name, id); e != nil {
			return cur, e
		} else if taken {
			return cur, domain.Conflict
		}
	}
	if in.FallbackID != nil {
		if !identifier.Valid(*in.FallbackID) {
			return cur, domain.Invalid
		}
		fallback = *in.FallbackID
	}
	if name == cur.Name && fallback == cur.FallbackID {
		return cur, nil
	}
	if _, e = tx.Exec(ctx, `UPDATE scope.sites SET name=$3,fallback_subject_id=$4,revision=revision+1 WHERE tenant_id=$1 AND site_id=$2`, tenant, id, name, fallback); e != nil {
		return cur, pgError(e)
	}
	return st.Site(ctx, tx, tenant, id)
}

// Delete — удалить пустую площадку вместе с её сетевыми областями. Последнюю площадку организации не удаляем.
func (st Store) Delete(ctx context.Context, tx pgx.Tx, tenant, id string) error {
	cur, e := st.Site(ctx, tx, tenant, id)
	if e != nil {
		return e
	}
	var total int
	if e = tx.QueryRow(ctx, `SELECT count(*) FROM scope.sites WHERE tenant_id=$1`, tenant).Scan(&total); e != nil {
		return e
	}
	if total <= 1 || cur.Collectors+cur.Agents+cur.Assets+cur.Networks > 0 {
		return ErrNotEmpty
	}
	// Остальные ссылки (выведенные источники и активы, привязки, объекты инфраструктуры) — FK RESTRICT; откат точки
	// сохранения оставляет транзакцию пригодной.
	if _, e = tx.Exec(ctx, `SAVEPOINT site_delete`); e != nil {
		return e
	}
	_, e = tx.Exec(ctx, `DELETE FROM scope.network_scopes WHERE tenant_id=$1 AND site_id=$2`, tenant, id)
	if e == nil {
		_, e = tx.Exec(ctx, `DELETE FROM scope.sites WHERE tenant_id=$1 AND site_id=$2`, tenant, id)
	}
	var pg *pgconn.PgError
	if errors.As(e, &pg) && pg.Code == "23503" {
		if _, re := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT site_delete`); re != nil {
			return re
		}
		return ErrNotEmpty
	}
	return e
}
