package infra

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
)

// Store — модуль infra (C55.03): помещения, стойки, устройства и размещение по юнитам. Пишет только в схему infra.
type Store struct{}

// Kinds — виды объектов; устройства — всё, кроме помещения и стойки.
var Kinds = map[string]bool{"room": true, "rack": true, "chassis": true, "storage": true, "ups": true, "switch": true, "pdu": true, "other": true}

func device(kind string) bool { return kind != "room" && kind != "rack" && Kinds[kind] }

type Object struct {
	ID        string     `json:"object_id"`
	Kind      string     `json:"kind"`
	Name      string     `json:"name"`
	SiteID    string     `json:"site_id"`
	ParentID  *string    `json:"parent_id"`
	HeightU   *int       `json:"height_u"`
	Model     string     `json:"model"`
	Note      string     `json:"note"`
	Origin    string     `json:"origin"`
	Revision  string     `json:"revision"`
	RetiredAt *time.Time `json:"retired_at"`
}

type ObjectInput struct {
	Kind     string  `json:"kind"`
	Name     string  `json:"name"`
	SiteID   string  `json:"site_id"`
	ParentID *string `json:"parent_id,omitempty"`
	HeightU  *int    `json:"height_u,omitempty"`
	Model    string  `json:"model,omitempty"`
	Note     string  `json:"note,omitempty"`
}

func scanObject(r pgx.Row) (Object, error) {
	var o Object
	var h *int16
	e := r.Scan(&o.ID, &o.Kind, &o.Name, &o.SiteID, &o.ParentID, &h, &o.Model, &o.Note, &o.Origin, &o.Revision, &o.RetiredAt)
	if h != nil {
		v := int(*h)
		o.HeightU = &v
	}
	return o, e
}

func conflict(e error) error {
	var pg *pgconn.PgError
	if errors.As(e, &pg) && pg.Code == "23505" {
		return domain.Conflict
	}
	return e
}

func (st Store) Object(ctx context.Context, tx pgx.Tx, tenant, id string) (Object, error) {
	if !identifier.Valid(id) {
		return Object{}, domain.NotFound
	}
	o, e := scanObject(tx.QueryRow(ctx, `SELECT object_id::text,kind,name,site_id::text,parent_id::text,height_u,model,note,origin,revision::text,retired_at FROM infra.objects WHERE tenant_id=$1 AND object_id=$2`, tenant, id))
	if errors.Is(e, pgx.ErrNoRows) {
		return o, domain.NotFound
	}
	return o, e
}

// Objects — действующие объекты организации (site — фильтр площадки, пусто — все).
func (Store) Objects(ctx context.Context, tx pgx.Tx, tenant, site string) ([]Object, error) {
	if site != "" && !identifier.Valid(site) {
		return nil, domain.Invalid
	}
	rows, e := tx.Query(ctx, `SELECT object_id::text,kind,name,site_id::text,parent_id::text,height_u,model,note,origin,revision::text,retired_at FROM infra.objects
WHERE tenant_id=$1 AND retired_at IS NULL AND ($2='' OR site_id::text=$2) ORDER BY array_position(ARRAY['room','rack','chassis','storage','ups','switch','pdu','other'],kind),lower(name) LIMIT 20000`, tenant, site)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []Object{}
	for rows.Next() {
		o, e := scanObject(rows)
		if e != nil {
			return nil, e
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

func clean(s string, max int) (string, bool) {
	s = strings.TrimSpace(s)
	return s, len([]rune(s)) <= max
}

// checkParent — у помещения родителя нет; у стойки — помещение той же площадки или нет; у устройства — нет (место
// устройства — размещение в стойке).
func (st Store) checkParent(ctx context.Context, tx pgx.Tx, tenant, kind, site string, parent *string) error {
	if parent == nil {
		return nil
	}
	if kind != "rack" {
		return domain.Invalid
	}
	p, e := st.Object(ctx, tx, tenant, *parent)
	if e != nil {
		return e
	}
	if p.Kind != "room" || p.SiteID != site || p.RetiredAt != nil {
		return domain.Invalid
	}
	return nil
}

func (st Store) Create(ctx context.Context, tx pgx.Tx, tenant, actor, origin string, in ObjectInput) (Object, error) {
	name, ok1 := clean(in.Name, 128)
	model, ok2 := clean(in.Model, 128)
	note, ok3 := clean(in.Note, 512)
	if !ok1 || !ok2 || !ok3 || name == "" || !Kinds[in.Kind] || !identifier.Valid(in.SiteID) || (in.Kind == "rack") != (in.HeightU != nil) ||
		(in.HeightU != nil && (*in.HeightU < 1 || *in.HeightU > 60)) || (origin != "manual" && origin != "csv") {
		return Object{}, domain.Invalid
	}
	var site bool
	if e := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM scope.sites WHERE tenant_id=$1 AND site_id=$2)`, tenant, in.SiteID).Scan(&site); e != nil {
		return Object{}, e
	}
	if !site {
		return Object{}, domain.NotFound
	}
	if e := st.checkParent(ctx, tx, tenant, in.Kind, in.SiteID, in.ParentID); e != nil {
		return Object{}, e
	}
	id := identifier.New()
	if _, e := tx.Exec(ctx, `INSERT INTO infra.objects(tenant_id,object_id,kind,name,site_id,parent_id,height_u,model,note,origin,created_by) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
		tenant, id, in.Kind, name, in.SiteID, in.ParentID, in.HeightU, model, note, origin, actor); e != nil {
		return Object{}, conflict(e)
	}
	return st.Object(ctx, tx, tenant, id)
}

type ObjectPatch struct {
	Revision string  `json:"revision"`
	Name     *string `json:"name,omitempty"`
	Model    *string `json:"model,omitempty"`
	Note     *string `json:"note,omitempty"`
	HeightU  *int    `json:"height_u,omitempty"`
	ParentID *string `json:"parent_id,omitempty"` // "" — убрать из помещения
	Retired  bool    `json:"retired,omitempty"`
}

// Update — изменить или вывести объект. Выводится только пустой объект: без действующих размещений и вложенных.
func (st Store) Update(ctx context.Context, tx pgx.Tx, tenant, id string, p ObjectPatch) (Object, error) {
	o, e := st.Object(ctx, tx, tenant, id)
	if e != nil {
		return o, e
	}
	if o.RetiredAt != nil {
		return o, domain.NotFound
	}
	if o.Revision != p.Revision {
		return o, domain.Revision
	}
	if p.Retired {
		var busy bool
		if e = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM infra.placements WHERE tenant_id=$1 AND valid_to IS NULL AND (rack_id=$2 OR (item_kind='object' AND item_id=$2)))
 OR EXISTS(SELECT 1 FROM infra.objects WHERE tenant_id=$1 AND parent_id=$2 AND retired_at IS NULL)`, tenant, id).Scan(&busy); e != nil {
			return o, e
		}
		if busy {
			return o, domain.Conflict
		}
		_, e = tx.Exec(ctx, `UPDATE infra.objects SET retired_at=now(),revision=revision+1 WHERE tenant_id=$1 AND object_id=$2`, tenant, id)
		if e != nil {
			return o, e
		}
		return st.Object(ctx, tx, tenant, id)
	}
	name, model, note, height, parent := o.Name, o.Model, o.Note, o.HeightU, o.ParentID
	ok := true
	if p.Name != nil {
		var k bool
		name, k = clean(*p.Name, 128)
		ok = ok && k && name != ""
	}
	if p.Model != nil {
		var k bool
		model, k = clean(*p.Model, 128)
		ok = ok && k
	}
	if p.Note != nil {
		var k bool
		note, k = clean(*p.Note, 512)
		ok = ok && k
	}
	if p.HeightU != nil {
		ok = ok && o.Kind == "rack" && *p.HeightU >= 1 && *p.HeightU <= 60
		height = p.HeightU
		var top int
		if e = tx.QueryRow(ctx, `SELECT COALESCE(max(unit_to),0) FROM infra.placements WHERE tenant_id=$1 AND rack_id=$2 AND valid_to IS NULL`, tenant, id).Scan(&top); e != nil {
			return o, e
		}
		ok = ok && top <= *p.HeightU
	}
	if p.ParentID != nil {
		parent = p.ParentID
		if *p.ParentID == "" {
			parent = nil
		}
		if e = st.checkParent(ctx, tx, tenant, o.Kind, o.SiteID, parent); e != nil {
			return o, e
		}
	}
	if !ok {
		return o, domain.Invalid
	}
	if _, e = tx.Exec(ctx, `UPDATE infra.objects SET name=$3,model=$4,note=$5,height_u=$6,parent_id=$7,revision=revision+1 WHERE tenant_id=$1 AND object_id=$2`,
		tenant, id, name, model, note, height, parent); e != nil {
		return o, conflict(e)
	}
	return st.Object(ctx, tx, tenant, id)
}

type Placement struct {
	ID       string    `json:"placement_id"`
	RackID   string    `json:"rack_id"`
	ItemKind string    `json:"item_kind"`
	ItemID   string    `json:"item_id"`
	UnitFrom int       `json:"unit_from"`
	UnitTo   int       `json:"unit_to"`
	Since    time.Time `json:"since"`
}

type PlaceInput struct {
	ItemKind string `json:"item_kind"`
	ItemID   string `json:"item_id"`
	UnitFrom int    `json:"unit_from"`
	UnitTo   int    `json:"unit_to"`
}

// Place — поставить хост или устройство в стойку (юниты не заняты и в пределах высоты); прежнее место закрывается.
func (st Store) Place(ctx context.Context, tx pgx.Tx, tenant, actor, rack string, in PlaceInput) (Placement, error) {
	r, e := st.Object(ctx, tx, tenant, rack)
	if e != nil {
		return Placement{}, e
	}
	if r.Kind != "rack" || r.RetiredAt != nil || !identifier.Valid(in.ItemID) || in.UnitFrom < 1 || in.UnitTo < in.UnitFrom || in.UnitTo > *r.HeightU {
		return Placement{}, domain.Invalid
	}
	if _, e = tx.Exec(ctx, `SELECT 1 FROM infra.objects WHERE tenant_id=$1 AND object_id=$2 FOR UPDATE`, tenant, rack); e != nil {
		return Placement{}, e
	}
	switch in.ItemKind {
	case "host":
		var ok bool
		if e = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM assets.assets WHERE tenant_id=$1 AND asset_uid=$2 AND merged_into IS NULL AND retired_at IS NULL)`, tenant, in.ItemID).Scan(&ok); e != nil {
			return Placement{}, e
		}
		if !ok {
			return Placement{}, domain.NotFound
		}
	case "object":
		d, e := st.Object(ctx, tx, tenant, in.ItemID)
		if e != nil {
			return Placement{}, e
		}
		if !device(d.Kind) || d.RetiredAt != nil || d.SiteID != r.SiteID {
			return Placement{}, domain.Invalid
		}
	default:
		return Placement{}, domain.Invalid
	}
	var busy bool
	if e = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM infra.placements WHERE tenant_id=$1 AND rack_id=$2 AND valid_to IS NULL AND NOT (item_kind=$3 AND item_id=$4)
 AND unit_from<=$6 AND unit_to>=$5)`, tenant, rack, in.ItemKind, in.ItemID, in.UnitFrom, in.UnitTo).Scan(&busy); e != nil {
		return Placement{}, e
	}
	if busy {
		return Placement{}, domain.Conflict
	}
	if _, e = tx.Exec(ctx, `UPDATE infra.placements SET valid_to=now() WHERE tenant_id=$1 AND item_kind=$2 AND item_id=$3 AND valid_to IS NULL`, tenant, in.ItemKind, in.ItemID); e != nil {
		return Placement{}, e
	}
	id := identifier.New()
	if _, e = tx.Exec(ctx, `INSERT INTO infra.placements(tenant_id,placement_id,rack_id,item_kind,item_id,unit_from,unit_to,actor_ref) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`,
		tenant, id, rack, in.ItemKind, in.ItemID, in.UnitFrom, in.UnitTo, actor); e != nil {
		return Placement{}, conflict(e)
	}
	return Placement{ID: id, RackID: rack, ItemKind: in.ItemKind, ItemID: in.ItemID, UnitFrom: in.UnitFrom, UnitTo: in.UnitTo, Since: time.Now().UTC()}, nil
}

// Unplace — убрать из стойки (размещение закрывается, история остаётся).
func (Store) Unplace(ctx context.Context, tx pgx.Tx, tenant, placement string) error {
	if !identifier.Valid(placement) {
		return domain.NotFound
	}
	tag, e := tx.Exec(ctx, `UPDATE infra.placements SET valid_to=now() WHERE tenant_id=$1 AND placement_id=$2 AND valid_to IS NULL`, tenant, placement)
	if e == nil && tag.RowsAffected() == 0 {
		return domain.NotFound
	}
	return e
}

// Placements — действующие размещения (rack — одна стойка, пусто — все стойки организации).
func (Store) Placements(ctx context.Context, tx pgx.Tx, tenant, rack string) ([]Placement, error) {
	rows, e := tx.Query(ctx, `SELECT placement_id::text,rack_id::text,item_kind,item_id::text,unit_from,unit_to,valid_from FROM infra.placements
WHERE tenant_id=$1 AND valid_to IS NULL AND ($2='' OR rack_id::text=$2) ORDER BY rack_id,unit_to DESC LIMIT 50000`, tenant, rack)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []Placement{}
	for rows.Next() {
		var p Placement
		var a, b int16
		if e = rows.Scan(&p.ID, &p.RackID, &p.ItemKind, &p.ItemID, &a, &b, &p.Since); e != nil {
			return nil, e
		}
		p.UnitFrom, p.UnitTo = int(a), int(b)
		out = append(out, p)
	}
	return out, rows.Err()
}

// HostPlacement — где стоит хост (для карточки хоста): стойка, юниты.
func (Store) HostPlacement(ctx context.Context, tx pgx.Tx, tenant, asset string) (*Placement, error) {
	var p Placement
	var a, b int16
	e := tx.QueryRow(ctx, `SELECT placement_id::text,rack_id::text,item_kind,item_id::text,unit_from,unit_to,valid_from FROM infra.placements
WHERE tenant_id=$1 AND item_kind='host' AND item_id=$2 AND valid_to IS NULL`, tenant, asset).Scan(&p.ID, &p.RackID, &p.ItemKind, &p.ItemID, &a, &b, &p.Since)
	if errors.Is(e, pgx.ErrNoRows) {
		return nil, nil
	}
	p.UnitFrom, p.UnitTo = int(a), int(b)
	return &p, e
}
