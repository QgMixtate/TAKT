package cmdb

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
	"github.com/jackc/pgx/v5"
)

// C57.04 — метки организации (решение пользователя 02.12): справочник ведёт администратор, метки ставятся на
// системы, компоненты и хосты; метки вида platform ставит центр (снимок платформы) и вручную они не снимаются.

var (
	labelColors      = map[string]bool{"magenta": true, "blue": true, "green": true, "amber": true, "violet": true, "teal": true, "grey": true}
	labelObjectKinds = map[string]bool{"system": true, "component": true, "host": true}
)

// MaxObjectLabels — меток на одном объекте не больше.
const MaxObjectLabels = 16

type LabelRef struct {
	ID    string `json:"label_id"`
	Name  string `json:"name"`
	Color string `json:"color"`
	Kind  string `json:"kind"`
}

type Label struct {
	LabelRef
	Revision  string         `json:"revision"`
	CreatedAt time.Time      `json:"created_at"`
	RetiredAt *time.Time     `json:"retired_at"`
	Counts    map[string]int `json:"counts"`
}

type LabelInput struct {
	Name  *string `json:"name,omitempty"`
	Color *string `json:"color,omitempty"`
}

func cleanLabel(in LabelInput, create bool) bool {
	if create && (in.Name == nil || in.Color == nil) {
		return false
	}
	if in.Name != nil {
		n := strings.TrimSpace(*in.Name)
		if n == "" || len([]rune(n)) > 64 || strings.ContainsAny(n, "\x00\r\n") {
			return false
		}
		*in.Name = n
	}
	return in.Color == nil || labelColors[*in.Color]
}

func (s Store) label(ctx context.Context, tx pgx.Tx, tenant, id string) (Label, error) {
	var l Label
	if !identifier.Valid(id) {
		return l, domain.NotFound
	}
	var sys, comp, host int
	e := tx.QueryRow(ctx, `SELECT l.label_id::text,l.name,l.color,l.kind,l.revision::text,l.created_at,l.retired_at,
 count(k.*) FILTER (WHERE k.object_kind='system'),count(k.*) FILTER (WHERE k.object_kind='component'),count(k.*) FILTER (WHERE k.object_kind='host')
FROM cmdb.labels l LEFT JOIN cmdb.label_links k ON k.tenant_id=l.tenant_id AND k.label_id=l.label_id
WHERE l.tenant_id=$1 AND l.label_id=$2 GROUP BY l.tenant_id,l.label_id`, tenant, id).Scan(&l.ID, &l.Name, &l.Color, &l.Kind, &l.Revision, &l.CreatedAt, &l.RetiredAt, &sys, &comp, &host)
	if errors.Is(e, pgx.ErrNoRows) {
		return l, domain.NotFound
	}
	l.Counts = map[string]int{"system": sys, "component": comp, "host": host}
	return l, e
}

// Labels — справочник меток (действующие; retired — и выведенные), с числом объектов.
func (s Store) Labels(ctx context.Context, tx pgx.Tx, tenant string, retired bool) ([]Label, error) {
	rows, e := tx.Query(ctx, `SELECT l.label_id::text,l.name,l.color,l.kind,l.revision::text,l.created_at,l.retired_at,
 count(k.*) FILTER (WHERE k.object_kind='system'),count(k.*) FILTER (WHERE k.object_kind='component'),count(k.*) FILTER (WHERE k.object_kind='host')
FROM cmdb.labels l LEFT JOIN cmdb.label_links k ON k.tenant_id=l.tenant_id AND k.label_id=l.label_id
WHERE l.tenant_id=$1 AND ($2 OR l.retired_at IS NULL) GROUP BY l.tenant_id,l.label_id ORDER BY l.retired_at IS NOT NULL,l.kind DESC,lower(l.name)`, tenant, retired)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []Label{}
	for rows.Next() {
		var l Label
		var sys, comp, host int
		if e = rows.Scan(&l.ID, &l.Name, &l.Color, &l.Kind, &l.Revision, &l.CreatedAt, &l.RetiredAt, &sys, &comp, &host); e != nil {
			return nil, e
		}
		l.Counts = map[string]int{"system": sys, "component": comp, "host": host}
		out = append(out, l)
	}
	return out, rows.Err()
}

func (s Store) CreateLabel(ctx context.Context, tx pgx.Tx, tenant, actor string, in LabelInput) (Label, error) {
	if !cleanLabel(in, true) {
		return Label{}, domain.Invalid
	}
	return s.createLabel(ctx, tx, tenant, actor, *in.Name, *in.Color, "user")
}

func (s Store) createLabel(ctx context.Context, tx pgx.Tx, tenant, actor, name, color, kind string) (Label, error) {
	id := identifier.New()
	if _, e := tx.Exec(ctx, "INSERT INTO cmdb.labels(tenant_id,label_id,name,color,kind) VALUES($1,$2,$3,$4,$5)", tenant, id, name, color, kind); e != nil {
		if uniqueViolation(e) {
			return Label{}, domain.Conflict
		}
		return Label{}, e
	}
	if e := s.change(ctx, tx, tenant, "label", id, "created", actor, map[string]string{"name": name, "color": color, "kind": kind}); e != nil {
		return Label{}, e
	}
	return s.label(ctx, tx, tenant, id)
}

// UpdateLabel — переименовать, сменить цвет или вывести (retire — метка снимается со всех объектов). Метки платформ
// не переименовываются и не выводятся вручную.
func (s Store) UpdateLabel(ctx context.Context, tx pgx.Tx, tenant, id, revision, actor string, in LabelInput, retire bool) (Label, error) {
	if !cleanLabel(in, false) || !identifier.Valid(id) {
		return Label{}, domain.Invalid
	}
	cur, e := s.label(ctx, tx, tenant, id)
	if e != nil {
		return cur, e
	}
	if cur.RetiredAt != nil || cur.Kind == "platform" && (in.Name != nil || retire) {
		return cur, domain.Conflict
	}
	tag, e := tx.Exec(ctx, `UPDATE cmdb.labels SET name=COALESCE($4,name),color=COALESCE($5,color),retired_at=CASE WHEN $6 THEN now() ELSE retired_at END,revision=revision+1
WHERE tenant_id=$1 AND label_id=$2 AND revision::text=$3 AND retired_at IS NULL`, tenant, id, revision, in.Name, in.Color, retire)
	if e != nil {
		if uniqueViolation(e) {
			return Label{}, domain.Conflict
		}
		return Label{}, e
	}
	if tag.RowsAffected() == 0 {
		return cur, domain.Revision
	}
	action := "updated"
	if retire {
		action = "retired"
		if _, e = tx.Exec(ctx, "DELETE FROM cmdb.label_links WHERE tenant_id=$1 AND label_id=$2", tenant, id); e != nil {
			return Label{}, e
		}
	}
	if e = s.change(ctx, tx, tenant, "label", id, action, actor, in); e != nil {
		return Label{}, e
	}
	return s.label(ctx, tx, tenant, id)
}

// labelObjectExists — объект метки существует и действует: система (сервис), компонент, хост (актив реестра).
func labelObjectExists(ctx context.Context, tx pgx.Tx, tenant, kind, id string) (bool, error) {
	var ok bool
	e := tx.QueryRow(ctx, `SELECT CASE $3
 WHEN 'system' THEN EXISTS(SELECT 1 FROM cmdb.services WHERE tenant_id=$1 AND service_uid=$2 AND retired_at IS NULL)
 WHEN 'component' THEN EXISTS(SELECT 1 FROM cmdb.components WHERE tenant_id=$1 AND component_id=$2 AND retired_at IS NULL)
 WHEN 'host' THEN EXISTS(SELECT 1 FROM assets.assets WHERE tenant_id=$1 AND asset_uid=$2 AND merged_into IS NULL AND retired_at IS NULL)
 ELSE false END`, tenant, id, kind).Scan(&ok)
	return ok, e
}

// SetObjectLabels — заменить пользовательские метки объекта набором ids (метки платформ не трогаются и вручную не
// ставятся). Возвращает итоговые метки объекта.
func (s Store) SetObjectLabels(ctx context.Context, tx pgx.Tx, tenant, kind, object, actor string, ids []string) ([]LabelRef, error) {
	if !labelObjectKinds[kind] || !identifier.Valid(object) || len(ids) > MaxObjectLabels {
		return nil, domain.Invalid
	}
	seen := map[string]bool{}
	for _, id := range ids {
		if !identifier.Valid(id) || seen[id] {
			return nil, domain.Invalid
		}
		seen[id] = true
	}
	ok, e := labelObjectExists(ctx, tx, tenant, kind, object)
	if e != nil {
		return nil, e
	}
	if !ok {
		return nil, domain.NotFound
	}
	var usable int
	if e = tx.QueryRow(ctx, "SELECT count(*) FROM cmdb.labels WHERE tenant_id=$1 AND label_id=ANY($2::uuid[]) AND kind='user' AND retired_at IS NULL", tenant, ids).Scan(&usable); e != nil {
		return nil, e
	}
	if usable != len(ids) {
		return nil, domain.Invalid
	}
	if _, e = tx.Exec(ctx, `DELETE FROM cmdb.label_links k USING cmdb.labels l WHERE k.tenant_id=$1 AND k.object_kind=$2 AND k.object_id=$3 AND l.tenant_id=k.tenant_id AND l.label_id=k.label_id
AND l.kind='user' AND NOT (k.label_id=ANY($4::uuid[]))`, tenant, kind, object, ids); e != nil {
		return nil, e
	}
	if _, e = tx.Exec(ctx, `INSERT INTO cmdb.label_links(tenant_id,label_id,object_kind,object_id,created_by) SELECT $1,x,$2,$3,$5 FROM unnest($4::uuid[]) x ON CONFLICT DO NOTHING`, tenant, kind, object, ids, actor); e != nil {
		return nil, e
	}
	m, e := s.ObjectLabels(ctx, tx, tenant, kind, []string{object})
	if e != nil {
		return nil, e
	}
	return m[object], nil
}

// ObjectLabels — метки объектов одного вида: object_id → метки (по имени; платформенные первыми).
func (Store) ObjectLabels(ctx context.Context, tx pgx.Tx, tenant, kind string, ids []string) (map[string][]LabelRef, error) {
	out := map[string][]LabelRef{}
	for _, id := range ids {
		out[id] = []LabelRef{}
	}
	if len(ids) == 0 {
		return out, nil
	}
	rows, e := tx.Query(ctx, `SELECT k.object_id::text,l.label_id::text,l.name,l.color,l.kind FROM cmdb.label_links k JOIN cmdb.labels l ON l.tenant_id=k.tenant_id AND l.label_id=k.label_id
WHERE k.tenant_id=$1 AND k.object_kind=$2 AND k.object_id=ANY($3::uuid[]) AND l.retired_at IS NULL ORDER BY l.kind DESC,lower(l.name)`, tenant, kind, ids)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	for rows.Next() {
		var obj string
		var l LabelRef
		if e = rows.Scan(&obj, &l.ID, &l.Name, &l.Color, &l.Kind); e != nil {
			return nil, e
		}
		out[obj] = append(out[obj], l)
	}
	return out, rows.Err()
}
