package scope

import (
	"context"
	"errors"
	"sort"
	"strings"
	"time"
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

// collectorOnline — collector «в сети», если связь была не позже (как sources.CollectorOnline); связь — как sources.ContactSQL.
const collectorOnline = 5 * time.Minute

// ErrNotEmpty — площадку держат collector, агенты, активы, подсети, стойки, история или она последняя (см. Blockers).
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
	Infra      int    `json:"infra_objects"`
	// C58.07 (итоговый макет 13): код, адрес, организация, помещения/стойки, системы, коллекторы без связи, сети
	// ждут решения; State — точка площадки: unknown (нет коллектора), failure (коллектор без связи > 5 мин),
	// warning (сети ждут решения или сегменты больше не сообщаются), ok.
	Code         string     `json:"code"`
	Address      string     `json:"address"`
	Organization string     `json:"organization"`
	Rooms        int        `json:"rooms"`
	Racks        int        `json:"racks"`
	Systems      int        `json:"systems"`
	Offline      int        `json:"collectors_offline"`
	OfflineSince *time.Time `json:"offline_since"`
	Waiting      int        `json:"networks_waiting"`
	Stale        int        `json:"networks_stale"`
	State        string     `json:"state"`
	// Blockers — почему площадку нельзя удалить (пусто — можно): collectors, agents, assets, networks, infra_objects,
	// history (выведенные источники/активы, прежние подсети), last_site (единственная площадка организации).
	Blockers []string `json:"blockers"`
}

type SiteInput struct {
	Name       string `json:"name"`
	FallbackID string `json:"fallback_subject_id"`
	Code       string `json:"code,omitempty"`
	Address    string `json:"address,omitempty"`
}

type SitePatch struct {
	Revision   string  `json:"revision"`
	Name       *string `json:"name,omitempty"`
	FallbackID *string `json:"fallback_subject_id,omitempty"`
	Code       *string `json:"code,omitempty"`
	Address    *string `json:"address,omitempty"`
}

// cleanText — код (≤ 32) или адрес (≤ 256) площадки: одна строка, пусто — нет.
func cleanText(s string, max int) (string, bool) {
	s = strings.TrimSpace(s)
	return s, utf8.RuneCountInString(s) <= max && !strings.ContainsAny(s, "\r\n\t")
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
(SELECT count(*) FROM sources.discovery_networks n WHERE n.tenant_id=s.tenant_id AND n.site_id=s.site_id AND n.active),
(SELECT count(*) FROM infra.objects o WHERE o.tenant_id=s.tenant_id AND o.site_id=s.site_id AND o.retired_at IS NULL),
EXISTS(SELECT 1 FROM sources.sources x WHERE x.tenant_id=s.tenant_id AND x.site_id=s.site_id)
 OR EXISTS(SELECT 1 FROM assets.assets a WHERE a.tenant_id=s.tenant_id AND a.site_id=s.site_id)
 OR EXISTS(SELECT 1 FROM sources.discovery_networks n WHERE n.tenant_id=s.tenant_id AND n.site_id=s.site_id)
 OR EXISTS(SELECT 1 FROM infra.objects o WHERE o.tenant_id=s.tenant_id AND o.site_id=s.site_id),
(SELECT count(*) FROM scope.sites z WHERE z.tenant_id=s.tenant_id),
s.code,s.address,COALESCE(tn.name,''),
(SELECT count(*) FROM infra.objects o WHERE o.tenant_id=s.tenant_id AND o.site_id=s.site_id AND o.retired_at IS NULL AND o.kind='room'),
(SELECT count(*) FROM infra.objects o WHERE o.tenant_id=s.tenant_id AND o.site_id=s.site_id AND o.retired_at IS NULL AND o.kind='rack'),
(SELECT count(DISTINCT e.service_uid) FROM cmdb.bindings b JOIN cmdb.components c ON c.tenant_id=b.tenant_id AND c.component_id=b.component_id AND c.retired_at IS NULL
  JOIN cmdb.environments e ON e.tenant_id=c.tenant_id AND e.environment_id=c.environment_id AND e.retired_at IS NULL
  JOIN assets.assets a ON a.tenant_id=b.tenant_id AND a.asset_uid=b.asset_uid AND a.merged_into IS NULL AND a.retired_at IS NULL
  WHERE b.tenant_id=s.tenant_id AND a.site_id=s.site_id AND b.status='active' AND b.valid_to IS NULL),
(SELECT count(*) FROM sources.sources x WHERE x.tenant_id=s.tenant_id AND x.site_id=s.site_id AND x.source_kind='collector' AND x.state IN ('pending','active')
  AND (GREATEST(x.last_contact_at,(SELECT h.last_contact_at FROM sources.heartbeat_state h WHERE h.tenant_id=x.tenant_id AND h.source_id=x.source_id AND h.generation_id=x.generation_id),(SELECT d.received_at FROM sources.runtime_diagnostics d WHERE d.tenant_id=x.tenant_id AND d.source_id=x.source_id AND d.generation_id=x.generation_id),(SELECT r.received_at FROM sources.collector_network_reports r WHERE r.tenant_id=x.tenant_id AND r.collector_id=x.source_id)) IS NULL OR GREATEST(x.last_contact_at,(SELECT h.last_contact_at FROM sources.heartbeat_state h WHERE h.tenant_id=x.tenant_id AND h.source_id=x.source_id AND h.generation_id=x.generation_id),(SELECT d.received_at FROM sources.runtime_diagnostics d WHERE d.tenant_id=x.tenant_id AND d.source_id=x.source_id AND d.generation_id=x.generation_id),(SELECT r.received_at FROM sources.collector_network_reports r WHERE r.tenant_id=x.tenant_id AND r.collector_id=x.source_id)) < now()-$3::interval)),
(SELECT min(GREATEST(x.last_contact_at,(SELECT h.last_contact_at FROM sources.heartbeat_state h WHERE h.tenant_id=x.tenant_id AND h.source_id=x.source_id AND h.generation_id=x.generation_id),(SELECT d.received_at FROM sources.runtime_diagnostics d WHERE d.tenant_id=x.tenant_id AND d.source_id=x.source_id AND d.generation_id=x.generation_id),(SELECT r.received_at FROM sources.collector_network_reports r WHERE r.tenant_id=x.tenant_id AND r.collector_id=x.source_id))) FROM sources.sources x WHERE x.tenant_id=s.tenant_id AND x.site_id=s.site_id AND x.source_kind='collector' AND x.state IN ('pending','active')
  AND GREATEST(x.last_contact_at,(SELECT h.last_contact_at FROM sources.heartbeat_state h WHERE h.tenant_id=x.tenant_id AND h.source_id=x.source_id AND h.generation_id=x.generation_id),(SELECT d.received_at FROM sources.runtime_diagnostics d WHERE d.tenant_id=x.tenant_id AND d.source_id=x.source_id AND d.generation_id=x.generation_id),(SELECT r.received_at FROM sources.collector_network_reports r WHERE r.tenant_id=x.tenant_id AND r.collector_id=x.source_id)) < now()-$3::interval),
(SELECT count(*) FROM sources.segment_proposals p WHERE p.tenant_id=s.tenant_id AND p.site_id=s.site_id AND p.state='proposed'),
(SELECT count(*) FROM sources.discovery_networks n WHERE n.tenant_id=s.tenant_id AND n.site_id=s.site_id AND n.active AND n.origin='reported'
  AND n.reported_at < (SELECT max(r.received_at) FROM sources.collector_network_reports r WHERE r.tenant_id=n.tenant_id AND r.collector_id=n.collector_id))
FROM scope.sites s LEFT JOIN responsibility.subjects t ON t.tenant_id=s.tenant_id AND t.subject_id=s.fallback_subject_id
LEFT JOIN access.tenants tn ON tn.tenant_id=s.tenant_id
WHERE s.tenant_id=$1 AND ($2='' OR s.site_id::text=$2) ORDER BY lower(s.name),s.site_id`, tenant, site, collectorOnline.String())
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []Site{}
	for rows.Next() {
		var x Site
		var history bool
		var total int
		if e = rows.Scan(&x.ID, &x.Name, &x.FallbackID, &x.Fallback, &x.Revision, &x.Collectors, &x.Agents, &x.Assets, &x.Networks, &x.Infra, &history, &total,
			&x.Code, &x.Address, &x.Organization, &x.Rooms, &x.Racks, &x.Systems, &x.Offline, &x.OfflineSince, &x.Waiting, &x.Stale); e != nil {
			return nil, e
		}
		switch {
		case x.Collectors == 0:
			x.State = "unknown"
		case x.Offline > 0:
			x.State = "failure"
		case x.Waiting > 0 || x.Stale > 0:
			x.State = "warning"
		default:
			x.State = "ok"
		}
		x.Blockers = []string{}
		for _, b := range []struct {
			n    int
			code string
		}{{x.Collectors, "collectors"}, {x.Agents, "agents"}, {x.Assets, "assets"}, {x.Networks, "networks"}, {x.Infra, "infra_objects"}} {
			if b.n > 0 {
				x.Blockers = append(x.Blockers, b.code)
			}
		}
		if history && len(x.Blockers) == 0 {
			x.Blockers = append(x.Blockers, "history")
		}
		if total <= 1 {
			x.Blockers = append(x.Blockers, "last_site")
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
	code, okCode := cleanText(in.Code, 32)
	address, okAddr := cleanText(in.Address, 256)
	if !ok || !okCode || !okAddr || !identifier.Valid(in.FallbackID) {
		return Site{}, domain.Invalid
	}
	if taken, e := nameTaken(ctx, tx, tenant, name, ""); e != nil {
		return Site{}, e
	} else if taken {
		return Site{}, domain.Conflict
	}
	id := identifier.New()
	if _, e := tx.Exec(ctx, `INSERT INTO scope.sites(tenant_id,site_id,name,fallback_subject_id,code,address) VALUES($1,$2,$3,$4,$5,$6)`, tenant, id, name, in.FallbackID, code, address); e != nil {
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
	if in.Name == nil && in.FallbackID == nil && in.Code == nil && in.Address == nil {
		return cur, domain.Invalid
	}
	if in.Revision != cur.Revision {
		return cur, domain.Revision
	}
	name, fallback, code, address := cur.Name, cur.FallbackID, cur.Code, cur.Address
	for _, f := range []struct {
		in  *string
		dst *string
		max int
	}{{in.Code, &code, 32}, {in.Address, &address, 256}} {
		if f.in != nil {
			v, ok := cleanText(*f.in, f.max)
			if !ok {
				return cur, domain.Invalid
			}
			*f.dst = v
		}
	}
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
	if name == cur.Name && fallback == cur.FallbackID && code == cur.Code && address == cur.Address {
		return cur, nil
	}
	if _, e = tx.Exec(ctx, `UPDATE scope.sites SET name=$3,fallback_subject_id=$4,code=$5,address=$6,revision=revision+1 WHERE tenant_id=$1 AND site_id=$2`, tenant, id, name, fallback, code, address); e != nil {
		return cur, pgError(e)
	}
	return st.Site(ctx, tx, tenant, id)
}

// Delete — удалить пустую площадку (Blockers пусто) вместе с её сетевыми областями; revision — как в ответе списка.
func (st Store) Delete(ctx context.Context, tx pgx.Tx, tenant, id, revision string) (Site, error) {
	cur, e := st.Site(ctx, tx, tenant, id)
	if e != nil {
		return cur, e
	}
	if revision != cur.Revision {
		return cur, domain.Revision
	}
	if len(cur.Blockers) > 0 {
		return cur, ErrNotEmpty
	}
	// Прочие ссылки (если появятся в других модулях) — FK RESTRICT; откат точки сохранения оставляет транзакцию пригодной.
	if _, e = tx.Exec(ctx, `SAVEPOINT site_delete`); e != nil {
		return cur, e
	}
	_, e = tx.Exec(ctx, `DELETE FROM scope.network_scopes WHERE tenant_id=$1 AND site_id=$2`, tenant, id)
	if e == nil {
		_, e = tx.Exec(ctx, `DELETE FROM scope.sites WHERE tenant_id=$1 AND site_id=$2`, tenant, id)
	}
	var pg *pgconn.PgError
	if errors.As(e, &pg) && pg.Code == "23503" {
		if _, re := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT site_delete`); re != nil {
			return cur, re
		}
		cur.Blockers = append(cur.Blockers, "history")
		return cur, ErrNotEmpty
	}
	return cur, e
}

// SiteQuery — фильтры и сортировка списка площадок (решение пользователя 04.12: фильтрация во всех списках).
type SiteQuery struct {
	Q        string // часть имени, кода, адреса площадки или резервной команды, без учёта регистра
	State    string // ok|warning|failure|unknown (C58.07: «Состояние ▾»)
	Has      string // collectors|agents|assets|networks|infra_objects|empty|deletable
	Fallback string // резервная команда (subject_id)
	Sort     string // name|collectors|agents|assets|networks|infra_objects|systems|fallback
	Desc     bool
	Offset   int
	Limit    int
}

var siteSorts = map[string]func(Site) int{
	"collectors": func(s Site) int { return s.Collectors }, "agents": func(s Site) int { return s.Agents },
	"assets": func(s Site) int { return s.Assets }, "networks": func(s Site) int { return s.Networks },
	"infra_objects": func(s Site) int { return s.Infra }, "systems": func(s Site) int { return s.Systems },
}

// ValidSiteQuery — известные значения фильтров и сортировки.
func ValidSiteQuery(q SiteQuery) bool {
	_, numeric := siteSorts[q.Sort]
	switch q.Has {
	case "", "collectors", "agents", "assets", "networks", "infra_objects", "empty", "deletable":
	default:
		return false
	}
	switch q.State {
	case "", "ok", "warning", "failure", "unknown":
	default:
		return false
	}
	return (q.Sort == "" || q.Sort == "name" || q.Sort == "fallback" || numeric) && (q.Fallback == "" || identifier.Valid(q.Fallback)) &&
		q.Offset >= 0 && q.Limit >= 1 && q.Limit <= 500
}

// Filter — площадок немного (десятки), поэтому фильтр и сортировка — в памяти над полным списком; total — до страницы.
func Filter(all []Site, q SiteQuery) (page []Site, total int) {
	needle := strings.ToLower(strings.TrimSpace(q.Q))
	out := []Site{}
	for _, s := range all {
		if needle != "" && !strings.Contains(strings.ToLower(s.Name+"\x00"+s.Fallback+"\x00"+s.Code+"\x00"+s.Address), needle) {
			continue
		}
		if q.State != "" && s.State != q.State {
			continue
		}
		if q.Fallback != "" && s.FallbackID != q.Fallback {
			continue
		}
		ok := true
		switch q.Has {
		case "collectors":
			ok = s.Collectors > 0
		case "agents":
			ok = s.Agents > 0
		case "assets":
			ok = s.Assets > 0
		case "networks":
			ok = s.Networks > 0
		case "infra_objects":
			ok = s.Infra > 0
		case "empty":
			ok = s.Collectors+s.Agents+s.Assets+s.Networks+s.Infra == 0
		case "deletable":
			ok = len(s.Blockers) == 0
		}
		if ok {
			out = append(out, s)
		}
	}
	key := func(s Site) string { return strings.ToLower(s.Name) }
	if q.Sort == "fallback" {
		key = func(s Site) string { return strings.ToLower(s.Fallback) + "\x00" + strings.ToLower(s.Name) }
	}
	num := siteSorts[q.Sort]
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if q.Desc {
			a, b = b, a
		}
		if num != nil && num(a) != num(b) {
			return num(a) < num(b)
		}
		if key(a) != key(b) {
			return key(a) < key(b)
		}
		return a.ID < b.ID
	})
	total = len(out)
	if q.Offset >= total {
		return []Site{}, total
	}
	end := q.Offset + q.Limit
	if end > total {
		end = total
	}
	return out[q.Offset:end], total
}
