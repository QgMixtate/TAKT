package app

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"

	accessport "github.com/QgMixtate/surveyscan/v2/internal/modules/access/port"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/infra"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
)

// C55.03 — ось «Инфраструктура» (макет 17): помещение → стойка → устройство/хост по юнитам, кластеры и гипервизоры из
// платформ C57; цвет хоста — РСМ, устройства — «нет данных» до источников (Redfish/SNMP), стойки и помещения — худший
// цвет вложенных; «если отключится» — хосты, ВМ на них и системы.

type InfraSite struct {
	ID   string `json:"site_id"`
	Name string `json:"name"`
}

// InfraNode — строка дерева (плоский список с глубиной; родитель — ближайшая строка выше с depth-1).
type InfraNode struct {
	Depth    int            `json:"depth"`
	Kind     string         `json:"kind"` // room|rack|chassis|storage|ups|switch|pdu|other|host|cluster|platform
	ObjectID *string        `json:"object_id"`
	AssetUID *string        `json:"asset_uid"`
	Name     string         `json:"name"`
	Detail   string         `json:"detail"`
	Units    string         `json:"units"`
	Color    string         `json:"color"`
	Reason   *RSMReason     `json:"reason"`
	Via      string         `json:"via"` // имя вложенного объекта, из-за которого такой цвет
	Counts   map[string]int `json:"counts"`
}

type InfraTree struct {
	Sites    []InfraSite    `json:"sites"`
	Items    []InfraNode    `json:"items"`
	Counters map[string]int `json:"counters"`
}

type infraItem struct {
	node     InfraNode
	children []*infraItem
}

func (n *infraItem) roll() {
	if len(n.children) == 0 {
		return
	}
	color, via, reason, any := "grey", "", (*RSMReason)(nil), false
	counts := map[string]int{}
	for _, c := range n.children {
		c.roll()
		counts[c.node.Kind]++
		for k, v := range c.node.Counts {
			if k == "host" || k == "vm" {
				counts[k] += v
			}
		}
		if c.node.Color == "grey" {
			continue
		}
		if !any || colorWeight[c.node.Color] > colorWeight[color] {
			color, via, reason, any = c.node.Color, c.node.Name, c.node.Reason, true
		}
	}
	if n.node.Kind == "room" || n.node.Kind == "rack" || n.node.Kind == "cluster" || n.node.Kind == "platform" {
		n.node.Color, n.node.Via, n.node.Reason = color, via, reason
		if color == "green" {
			n.node.Via, n.node.Reason = "", nil
		}
	}
	n.node.Counts = counts
}

func flatten(list []*infraItem, depth int, problems bool, out *[]InfraNode) {
	for _, n := range list {
		if problems && n.node.Color == "green" {
			continue
		}
		n.node.Depth = depth
		*out = append(*out, n.node)
		flatten(n.children, depth+1, problems, out)
	}
}

type infraHostColor struct {
	color  string
	reason *RSMReason
}

func (r *Registry) hostColors(ctx context.Context, tx pgx.Tx, tenant string, uids []string) (map[string]infraHostColor, error) {
	out := map[string]infraHostColor{}
	if len(uids) == 0 {
		return out, nil
	}
	rows, e := tx.Query(ctx, `SELECT asset_uid::text,color,reasons FROM cmdb.host_states WHERE tenant_id=$1 AND asset_uid=ANY($2::uuid[])`, tenant, uids)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	for rows.Next() {
		var uid, color string
		var raw []byte
		if e = rows.Scan(&uid, &color, &raw); e != nil {
			return nil, e
		}
		var reasons []RSMReason
		_ = json.Unmarshal(raw, &reasons)
		h := infraHostColor{color: color}
		// причина — самая важная: тревога, затем прочие (первая)
		for i := range reasons {
			if strings.HasPrefix(reasons[i].Code, "ALARM_CRIT") {
				h.reason = &reasons[i]
				break
			}
		}
		if h.reason == nil && len(reasons) > 0 {
			h.reason = &reasons[0]
		}
		out[uid] = h
	}
	return out, rows.Err()
}

func unitsText(p infra.Placement) string {
	if p.UnitFrom == p.UnitTo {
		return "U" + strconv.Itoa(p.UnitFrom)
	}
	return "U" + strconv.Itoa(p.UnitFrom) + "–" + strconv.Itoa(p.UnitTo)
}

// InfraTree — дерево оси «Инфраструктура» площадки (site пусто — все), problems — только не зелёные.
func (r *Registry) InfraTree(ctx context.Context, id accessport.Identity, site string, problems bool) (InfraTree, error) {
	out := InfraTree{Sites: []InfraSite{}, Items: []InfraNode{}, Counters: map[string]int{"green": 0, "yellow": 0, "red": 0, "grey": 0}}
	tx, e := r.readTx(ctx, id)
	if e != nil {
		return out, e
	}
	defer tx.Rollback(ctx)
	rows, e := tx.Query(ctx, `SELECT site_id::text,name FROM scope.sites WHERE tenant_id=$1 ORDER BY name`, id.TenantID)
	if e != nil {
		return out, e
	}
	for rows.Next() {
		var s InfraSite
		if e = rows.Scan(&s.ID, &s.Name); e != nil {
			rows.Close()
			return out, e
		}
		out.Sites = append(out.Sites, s)
	}
	rows.Close()
	objects, e := r.Infra.Objects(ctx, tx, id.TenantID, site)
	if e != nil {
		return out, e
	}
	placements, e := r.Infra.Placements(ctx, tx, id.TenantID, "")
	if e != nil {
		return out, e
	}
	uids := []string{}
	for _, p := range placements {
		if p.ItemKind == "host" {
			uids = append(uids, p.ItemID)
		}
	}
	// кластеры и гипервизоры платформ C57 (не AD, не Redfish)
	type platHost struct{ group, groupKind, groupName, groupDetail, name, asset string }
	ph := []platHost{}
	prow, e := tx.Query(ctx, `SELECT COALESCE(c.instance_id::text||':'||c.ref,i.instance_id::text),CASE WHEN c.ref IS NULL THEN 'platform' ELSE 'cluster' END,
 COALESCE(i.name||' · '||c.name,i.name),i.platform,h.name,h.asset_uid::text
FROM cmdb.platform_objects h JOIN cmdb.platform_instances i ON i.tenant_id=h.tenant_id AND i.instance_id=h.instance_id
LEFT JOIN cmdb.platform_relations m ON m.tenant_id=h.tenant_id AND m.instance_id=h.instance_id AND m.from_ref=h.ref AND m.rel_type='member_of'
LEFT JOIN cmdb.platform_objects c ON c.tenant_id=m.tenant_id AND c.instance_id=m.instance_id AND c.ref=m.to_ref AND c.kind='cluster' AND c.removed_at IS NULL
WHERE h.tenant_id=$1 AND h.kind='host' AND h.removed_at IS NULL AND i.platform NOT IN ('ad','redfish','kubernetes') ORDER BY 3,5 LIMIT 5000`, id.TenantID)
	if e != nil {
		return out, e
	}
	for prow.Next() {
		var x platHost
		var asset *string
		if e = prow.Scan(&x.group, &x.groupKind, &x.groupName, &x.groupDetail, &x.name, &asset); e != nil {
			prow.Close()
			return out, e
		}
		if asset != nil {
			x.asset = *asset
			uids = append(uids, *asset)
		}
		ph = append(ph, x)
	}
	prow.Close()
	colors, e := r.hostColors(ctx, tx, id.TenantID, uids)
	if e != nil {
		return out, e
	}
	names, e := rsmNames(ctx, tx, id.TenantID, uids)
	if e != nil {
		return out, e
	}
	vmCount := map[string]int{}
	if len(uids) > 0 {
		vrows, e := tx.Query(ctx, `SELECT h.asset_uid::text,count(*) FROM cmdb.platform_objects h JOIN cmdb.platform_relations rl ON rl.tenant_id=h.tenant_id AND rl.instance_id=h.instance_id AND rl.to_ref=h.ref AND rl.rel_type='runs_on'
JOIN cmdb.platform_objects vm ON vm.tenant_id=rl.tenant_id AND vm.instance_id=rl.instance_id AND vm.ref=rl.from_ref AND vm.kind='vm' AND vm.removed_at IS NULL
WHERE h.tenant_id=$1 AND h.asset_uid=ANY($2::uuid[]) AND h.removed_at IS NULL GROUP BY 1`, id.TenantID, uids)
		if e != nil {
			return out, e
		}
		for vrows.Next() {
			var uid string
			var n int
			if e = vrows.Scan(&uid, &n); e != nil {
				vrows.Close()
				return out, e
			}
			vmCount[uid] = n
		}
		vrows.Close()
	}
	hostNode := func(uid, fallback string) *infraItem {
		c, ok := colors[uid]
		if !ok {
			c = infraHostColor{color: "grey"}
		}
		name := names[uid]
		if name == "" {
			name = fallback
		}
		u := uid
		n := &infraItem{node: InfraNode{Kind: "host", AssetUID: &u, Name: name, Color: c.color, Reason: c.reason, Counts: map[string]int{}}}
		if vmCount[uid] > 0 {
			n.node.Detail = "гипервизор · " + strconv.Itoa(vmCount[uid]) + " ВМ"
			n.node.Counts["vm"] = vmCount[uid]
		}
		return n
	}
	items := map[string]*infraItem{}
	byKind := map[string]infra.Object{}
	for _, o := range objects {
		oid := o.ID
		n := &infraItem{node: InfraNode{Kind: o.Kind, ObjectID: &oid, Name: o.Name, Detail: o.Model, Color: "grey", Counts: map[string]int{}}}
		if o.Kind == "rack" {
			n.node.Detail = strconv.Itoa(*o.HeightU) + "U"
		}
		items[o.ID], byKind[o.ID] = n, o
	}
	placed := map[string]bool{}
	for _, p := range placements {
		rack, ok := items[p.RackID]
		if !ok {
			continue
		}
		var child *infraItem
		if p.ItemKind == "host" {
			child = hostNode(p.ItemID, p.ItemID)
		} else if d, ok := items[p.ItemID]; ok {
			child = d
			placed[p.ItemID] = true
		}
		if child == nil {
			continue
		}
		child.node.Units = unitsText(p)
		rack.children = append(rack.children, child)
	}
	roots := []*infraItem{}
	for _, o := range objects {
		n := items[o.ID]
		switch {
		case o.Kind == "room":
			roots = append(roots, n)
		case o.Kind == "rack" && o.ParentID != nil && items[*o.ParentID] != nil:
			items[*o.ParentID].children = append(items[*o.ParentID].children, n)
		case o.Kind == "rack":
			roots = append(roots, n)
		case !placed[o.ID]:
			roots = append(roots, n)
		}
	}
	for _, n := range items {
		sort.SliceStable(n.children, func(i, j int) bool {
			a, b := n.children[i].node, n.children[j].node
			if a.Kind == "rack" || b.Kind == "rack" {
				return a.Name < b.Name
			}
			return a.Units > b.Units
		})
	}
	if site == "" {
		groups := map[string]*infraItem{}
		order := []string{}
		for _, x := range ph {
			g, ok := groups[x.group]
			if !ok {
				g = &infraItem{node: InfraNode{Kind: x.groupKind, Name: x.groupName, Detail: x.groupDetail, Color: "grey", Counts: map[string]int{}}}
				groups[x.group] = g
				order = append(order, x.group)
			}
			if x.asset != "" {
				g.children = append(g.children, hostNode(x.asset, x.name))
			} else {
				g.children = append(g.children, &infraItem{node: InfraNode{Kind: "host", Name: x.name, Detail: "не в учёте", Color: "grey", Counts: map[string]int{}}})
			}
		}
		for _, k := range order {
			roots = append(roots, groups[k])
		}
	}
	for _, n := range roots {
		n.roll()
		out.Counters[n.node.Color]++
	}
	flatten(roots, 0, problems, &out.Items)
	if len(out.Items) > 20000 {
		out.Items = out.Items[:20000]
	}
	return out, nil
}

// InfraCard — карточка объекта (макет 17 справа): путь, юниты, «если отключится», открытые тревоги.
type InfraUnit struct {
	PlacementID string  `json:"placement_id"`
	ItemKind    string  `json:"item_kind"`
	ItemID      string  `json:"item_id"`
	Name        string  `json:"name"`
	Model       string  `json:"model"`
	Kind        string  `json:"kind"`
	UnitFrom    int     `json:"unit_from"`
	UnitTo      int     `json:"unit_to"`
	Color       string  `json:"color"`
	AssetUID    *string `json:"asset_uid"`
}

type InfraImpact struct {
	Physical int           `json:"physical_hosts"`
	VMs      int           `json:"vms"`
	Hosts    int           `json:"hosts_total"`
	Systems  []AlarmSystem `json:"systems"`
}

type InfraCard struct {
	Object   infra.Object `json:"object"`
	SiteName string       `json:"site_name"`
	RoomName *string      `json:"room_name"`
	Color    string       `json:"color"`
	Units    []InfraUnit  `json:"units"`
	UsedU    int          `json:"used_u"`
	Racks    []InfraNode  `json:"racks"`
	Rack     *InfraUnit   `json:"placed_in"`
	Impact   InfraImpact  `json:"impact"`
	Alarms   []AlarmView  `json:"alarms"`
}

func (r *Registry) InfraCard(ctx context.Context, id accessport.Identity, objectID string) (InfraCard, error) {
	out := InfraCard{Units: []InfraUnit{}, Racks: []InfraNode{}, Alarms: []AlarmView{}, Impact: InfraImpact{Systems: []AlarmSystem{}}, Color: "grey"}
	tx, e := r.readTx(ctx, id)
	if e != nil {
		return out, e
	}
	defer tx.Rollback(ctx)
	o, e := r.Infra.Object(ctx, tx, id.TenantID, objectID)
	if e != nil {
		return out, e
	}
	if o.RetiredAt != nil {
		return out, domain.NotFound
	}
	out.Object = o
	if e = tx.QueryRow(ctx, `SELECT name FROM scope.sites WHERE tenant_id=$1 AND site_id=$2`, id.TenantID, o.SiteID).Scan(&out.SiteName); e != nil {
		return out, e
	}
	if o.ParentID != nil {
		var n string
		if tx.QueryRow(ctx, `SELECT name FROM infra.objects WHERE tenant_id=$1 AND object_id=$2`, id.TenantID, *o.ParentID).Scan(&n) == nil {
			out.RoomName = &n
		}
	}
	racks := []string{}
	switch o.Kind {
	case "rack":
		racks = append(racks, o.ID)
	case "room":
		objs, e := r.Infra.Objects(ctx, tx, id.TenantID, o.SiteID)
		if e != nil {
			return out, e
		}
		for _, x := range objs {
			if x.Kind == "rack" && x.ParentID != nil && *x.ParentID == o.ID {
				racks = append(racks, x.ID)
				xid := x.ID
				out.Racks = append(out.Racks, InfraNode{Kind: "rack", ObjectID: &xid, Name: x.Name, Detail: strconv.Itoa(*x.HeightU) + "U", Color: "grey", Counts: map[string]int{}})
			}
		}
	default:
		var p infra.Placement
		var a, b int16
		var rackName string
		e = tx.QueryRow(ctx, `SELECT p.placement_id::text,p.rack_id::text,p.unit_from,p.unit_to,r.name FROM infra.placements p JOIN infra.objects r ON r.tenant_id=p.tenant_id AND r.object_id=p.rack_id
WHERE p.tenant_id=$1 AND p.item_kind='object' AND p.item_id=$2 AND p.valid_to IS NULL`, id.TenantID, o.ID).Scan(&p.ID, &p.RackID, &a, &b, &rackName)
		if e == nil {
			rid := p.RackID
			out.Rack = &InfraUnit{PlacementID: p.ID, ItemKind: "rack", ItemID: rid, Name: rackName, UnitFrom: int(a), UnitTo: int(b), Kind: "rack", Color: "grey"}
		} else if !errors.Is(e, pgx.ErrNoRows) {
			return out, e
		}
	}
	physical := []string{}
	rackColor := map[string]string{}
	for _, rk := range racks {
		pl, e := r.Infra.Placements(ctx, tx, id.TenantID, rk)
		if e != nil {
			return out, e
		}
		for _, p := range pl {
			u := InfraUnit{PlacementID: p.ID, ItemKind: p.ItemKind, ItemID: p.ItemID, UnitFrom: p.UnitFrom, UnitTo: p.UnitTo, Color: "grey"}
			if p.ItemKind == "host" {
				physical = append(physical, p.ItemID)
				a := p.ItemID
				u.AssetUID, u.Kind = &a, "host"
			} else if d, e := r.Infra.Object(ctx, tx, id.TenantID, p.ItemID); e == nil {
				u.Name, u.Model, u.Kind = d.Name, d.Model, d.Kind
			}
			if rk == o.ID || o.Kind == "rack" {
				out.Units = append(out.Units, u)
				out.UsedU += p.UnitTo - p.UnitFrom + 1
			}
			rackColor[p.ItemID] = rk
		}
	}
	colors, e := r.hostColors(ctx, tx, id.TenantID, physical)
	if e != nil {
		return out, e
	}
	names, e := rsmNames(ctx, tx, id.TenantID, physical)
	if e != nil {
		return out, e
	}
	worst := func(cur, c string) string {
		if c == "grey" {
			return cur
		}
		if cur == "grey" || colorWeight[c] > colorWeight[cur] {
			return c
		}
		return cur
	}
	perRack := map[string]string{}
	for i, u := range out.Units {
		if u.AssetUID != nil {
			out.Units[i].Name = names[*u.AssetUID]
			if c, ok := colors[*u.AssetUID]; ok {
				out.Units[i].Color = c.color
			}
		}
		out.Color = worst(out.Color, out.Units[i].Color)
	}
	for _, uid := range physical {
		if c, ok := colors[uid]; ok {
			perRack[rackColor[uid]] = worst(perRack[rackColor[uid]], c.color)
			if o.Kind == "room" {
				out.Color = worst(out.Color, c.color)
			}
		}
	}
	for i := range out.Racks {
		if c := perRack[*out.Racks[i].ObjectID]; c != "" {
			out.Racks[i].Color = c
		}
	}
	// влияние: физические хосты → ВМ на них (C57) → системы
	affected := append([]string(nil), physical...)
	if len(physical) > 0 {
		vrows, e := tx.Query(ctx, `SELECT vm.asset_uid::text FROM cmdb.platform_objects h JOIN cmdb.platform_relations rl ON rl.tenant_id=h.tenant_id AND rl.instance_id=h.instance_id AND rl.to_ref=h.ref AND rl.rel_type='runs_on'
JOIN cmdb.platform_objects vm ON vm.tenant_id=rl.tenant_id AND vm.instance_id=rl.instance_id AND vm.ref=rl.from_ref AND vm.kind='vm' AND vm.removed_at IS NULL
WHERE h.tenant_id=$1 AND h.asset_uid=ANY($2::uuid[]) AND h.removed_at IS NULL`, id.TenantID, physical)
		if e != nil {
			return out, e
		}
		for vrows.Next() {
			var a *string
			if e = vrows.Scan(&a); e != nil {
				vrows.Close()
				return out, e
			}
			out.Impact.VMs++
			if a != nil {
				affected = append(affected, *a)
			}
		}
		vrows.Close()
	}
	out.Impact.Physical, out.Impact.Hosts = len(physical), len(physical)+out.Impact.VMs
	systems, e := alarmSystems(ctx, tx, id.TenantID, affected)
	if e != nil {
		return out, e
	}
	seen := map[string]bool{}
	for _, uid := range affected {
		for _, s := range systems[uid] {
			if !seen[s.UID] {
				seen[s.UID] = true
				out.Impact.Systems = append(out.Impact.Systems, s)
			}
		}
	}
	sort.SliceStable(out.Impact.Systems, func(i, j int) bool {
		return critRank[out.Impact.Systems[i].Criticality] > critRank[out.Impact.Systems[j].Criticality]
	})
	for _, uid := range physical {
		list, _, e := r.Monitoring.Alarms(ctx, tx, id.TenantID, monitoringOpen(uid))
		if e != nil {
			return out, e
		}
		views, e := r.alarmViews(ctx, tx, id.TenantID, list)
		if e != nil {
			return out, e
		}
		out.Alarms = append(out.Alarms, views...)
		if len(out.Alarms) >= 50 {
			out.Alarms = out.Alarms[:50]
			break
		}
	}
	return out, nil
}

// InfraImportResult — импорт CSV: строки, созданные объекты, размещения, ошибки по строкам.
type InfraImportError struct {
	Line   int    `json:"line"`
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

type InfraImportResult struct {
	Rows    int                `json:"rows"`
	Created int                `json:"created_objects"`
	Placed  int                `json:"placed"`
	Errors  []InfraImportError `json:"errors"`
}

// InfraImport — CSV (разделитель «;» или «,», заголовок обязателен): site;room;rack;height_u;unit_from;unit_to;kind;name;model.
// Помещения и стойки создаются по имени в площадке (площадка — по имени); kind=host — хост реестра по имени (полному
// или короткому, однозначно), иначе устройство с этим именем в стойке. Строка с ошибкой пропускается, остальные — да.
func (r *Registry) InfraImport(ctx context.Context, id accessport.Identity, text string) (InfraImportResult, error) {
	out := InfraImportResult{Errors: []InfraImportError{}}
	if len(text) > 2<<20 {
		return out, domain.Invalid
	}
	sep := ';'
	if first, _, _ := strings.Cut(text, "\n"); !strings.Contains(first, ";") {
		sep = ','
	}
	rd := csv.NewReader(strings.NewReader(text))
	rd.Comma, rd.FieldsPerRecord, rd.TrimLeadingSpace = sep, -1, true
	records, e := rd.ReadAll()
	if e != nil || len(records) < 2 {
		return out, domain.Invalid
	}
	col := map[string]int{}
	for i, h := range records[0] {
		col[strings.ToLower(strings.TrimSpace(strings.TrimPrefix(h, "\ufeff")))] = i
	}
	for _, need := range []string{"site", "rack", "kind", "name"} {
		if _, ok := col[need]; !ok {
			return out, domain.Invalid
		}
	}
	if len(records) > 5001 {
		return out, domain.Invalid
	}
	tx, e := r.assetOperationTx(ctx, id)
	if e != nil {
		return out, e
	}
	defer tx.Rollback(ctx)
	get := func(rec []string, k string) string {
		if i, ok := col[k]; ok && i < len(rec) {
			return strings.TrimSpace(rec[i])
		}
		return ""
	}
	sites := map[string]string{}
	srows, e := tx.Query(ctx, `SELECT lower(name),site_id::text FROM scope.sites WHERE tenant_id=$1`, id.TenantID)
	if e != nil {
		return out, e
	}
	for srows.Next() {
		var n, s string
		if e = srows.Scan(&n, &s); e != nil {
			srows.Close()
			return out, e
		}
		sites[n] = s
	}
	srows.Close()
	find := func(tx pgx.Tx, kind, site string, parent *string, name string) (string, error) {
		var oid string
		e := tx.QueryRow(ctx, `SELECT object_id::text FROM infra.objects WHERE tenant_id=$1 AND site_id=$2 AND kind=$3 AND parent_id IS NOT DISTINCT FROM $4::uuid AND lower(name)=lower($5) AND retired_at IS NULL`,
			id.TenantID, site, kind, parent, name).Scan(&oid)
		if errors.Is(e, pgx.ErrNoRows) {
			return "", nil
		}
		return oid, e
	}
	for i, rec := range records[1:] {
		line := i + 2
		out.Rows++
		fail := func(code, detail string) {
			out.Errors = append(out.Errors, InfraImportError{Line: line, Code: code, Detail: detail})
		}
		site := sites[strings.ToLower(get(rec, "site"))]
		if site == "" {
			fail("SITE_NOT_FOUND", get(rec, "site"))
			continue
		}
		sp, e := tx.Begin(ctx)
		if e != nil {
			return out, e
		}
		created, placed, code, detail := r.infraImportRow(ctx, sp, id, site, get, rec, find)
		if code != "" {
			_ = sp.Rollback(ctx)
			fail(code, detail)
			continue
		}
		if e = sp.Commit(ctx); e != nil {
			return out, e
		}
		out.Created += created
		out.Placed += placed
	}
	if e = r.Audit.Record(ctx, tx, id.TenantID, id.UserID, "infra.csv_imported", "infra", identifier.New()); e != nil {
		return out, e
	}
	return out, tx.Commit(ctx)
}

func (r *Registry) infraImportRow(ctx context.Context, tx pgx.Tx, id accessport.Identity, site string, get func([]string, string) string, rec []string,
	find func(pgx.Tx, string, string, *string, string) (string, error)) (created, placed int, code, detail string) {
	ensure := func(kind, name string, parent *string, height *int) (string, error) {
		oid, e := find(tx, kind, site, parent, name)
		if e != nil || oid != "" {
			return oid, e
		}
		o, e := r.Infra.Create(ctx, tx, id.TenantID, id.UserID, "csv", infra.ObjectInput{Kind: kind, Name: name, SiteID: site, ParentID: parent, HeightU: height})
		if e != nil {
			return "", e
		}
		created++
		return o.ID, nil
	}
	var room *string
	if n := get(rec, "room"); n != "" {
		rid, e := ensure("room", n, nil, nil)
		if e != nil {
			return 0, 0, "ROOM_INVALID", n
		}
		room = &rid
	}
	height := 42
	if h := get(rec, "height_u"); h != "" {
		v, e := strconv.Atoi(h)
		if e != nil || v < 1 || v > 60 {
			return 0, 0, "HEIGHT_INVALID", h
		}
		height = v
	}
	rackName := get(rec, "rack")
	if rackName == "" {
		return 0, 0, "RACK_REQUIRED", ""
	}
	rack, e := ensure("rack", rackName, room, &height)
	if e != nil {
		return 0, 0, "RACK_INVALID", rackName
	}
	kind, name := strings.ToLower(get(rec, "kind")), get(rec, "name")
	if kind == "" && name == "" {
		return created, 0, "", "" // строка только про стойку
	}
	from, e1 := strconv.Atoi(get(rec, "unit_from"))
	to, e2 := strconv.Atoi(get(rec, "unit_to"))
	if get(rec, "unit_to") == "" {
		to, e2 = from, e1
	}
	if e1 != nil || e2 != nil || name == "" {
		return 0, 0, "UNITS_INVALID", get(rec, "unit_from") + "–" + get(rec, "unit_to")
	}
	item := ""
	if kind == "host" {
		var n int
		e = tx.QueryRow(ctx, `SELECT count(*),min(asset_uid::text) FROM cmdb.host_registry WHERE tenant_id=$1 AND (name_key=lower($2) OR split_part(name_key,'.',1)=lower($2))`, id.TenantID, name).Scan(&n, new(*string))
		if e != nil || n != 1 {
			return 0, 0, "HOST_NOT_FOUND", fmt.Sprintf("%s (совпадений: %d)", name, n)
		}
		_ = tx.QueryRow(ctx, `SELECT asset_uid::text FROM cmdb.host_registry WHERE tenant_id=$1 AND (name_key=lower($2) OR split_part(name_key,'.',1)=lower($2))`, id.TenantID, name).Scan(&item)
	} else {
		if !infra.Kinds[kind] || kind == "room" || kind == "rack" {
			return 0, 0, "KIND_INVALID", kind
		}
		oid, e := find(tx, kind, site, nil, name)
		if e != nil {
			return 0, 0, "OBJECT_INVALID", name
		}
		if oid == "" {
			o, e := r.Infra.Create(ctx, tx, id.TenantID, id.UserID, "csv", infra.ObjectInput{Kind: kind, Name: name, SiteID: site, Model: get(rec, "model")})
			if e != nil {
				return 0, 0, "OBJECT_INVALID", name
			}
			created++
			oid = o.ID
		}
		item, kind = oid, "object"
	}
	if _, e = r.Infra.Place(ctx, tx, id.TenantID, id.UserID, rack, infra.PlaceInput{ItemKind: kind, ItemID: item, UnitFrom: from, UnitTo: to}); e != nil {
		if errors.Is(e, domain.Conflict) {
			return 0, 0, "UNITS_BUSY", fmt.Sprintf("U%d–%d", from, to)
		}
		return 0, 0, "UNITS_INVALID", fmt.Sprintf("U%d–%d", from, to)
	}
	return created, 1, "", ""
}

func (r *Registry) infraHandlers(h map[string]rsmRoute, read rsmRead, write rsmWriteRoute, reply, created rsmReply) {
	h["GET /api/v1/infra/tree"] = read(func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity) {
		q, ok := queryOnly(w, req, "site", "problems")
		if !ok {
			return
		}
		out, e := r.InfraTree(ctx, id, q.Get("site"), q.Get("problems") == "true")
		reply(w, req, out, e)
	})
	h["GET /api/v1/infra/objects/{object_id}"] = read(func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity) {
		if _, ok := queryOnly(w, req); !ok {
			return
		}
		out, e := r.InfraCard(ctx, id, req.PathValue("object_id"))
		reply(w, req, out, e)
	})
	h["POST /api/v1/infra/objects"] = write(func() any { return &infra.ObjectInput{} }, func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity, body any) {
		var out infra.Object
		e := r.monitoringWrite(ctx, id, "infra.object_created", "infra_object", func(tx pgx.Tx) (string, error) {
			var e error
			out, e = r.Infra.Create(ctx, tx, id.TenantID, id.UserID, "manual", *body.(*infra.ObjectInput))
			return out.ID, e
		})
		created(w, req, out, e)
	})
	h["PATCH /api/v1/infra/objects/{object_id}"] = write(func() any { return &infra.ObjectPatch{} }, func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity, body any) {
		var out infra.Object
		uid := req.PathValue("object_id")
		e := r.monitoringWrite(ctx, id, "infra.object_updated", "infra_object", func(tx pgx.Tx) (string, error) {
			var e error
			out, e = r.Infra.Update(ctx, tx, id.TenantID, uid, *body.(*infra.ObjectPatch))
			return uid, e
		})
		reply(w, req, out, e)
	})
	h["POST /api/v1/infra/objects/{object_id}/placements"] = write(func() any { return &infra.PlaceInput{} }, func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity, body any) {
		var out infra.Placement
		rack := req.PathValue("object_id")
		e := r.monitoringWrite(ctx, id, "infra.placed", "infra_placement", func(tx pgx.Tx) (string, error) {
			var e error
			out, e = r.Infra.Place(ctx, tx, id.TenantID, id.UserID, rack, *body.(*infra.PlaceInput))
			return out.ID, e
		})
		created(w, req, out, e)
	})
	h["POST /api/v1/infra/placements/{placement_id}/remove"] = write(func() any { return &struct{}{} }, func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity, _ any) {
		pid := req.PathValue("placement_id")
		e := r.monitoringWrite(ctx, id, "infra.unplaced", "infra_placement", func(tx pgx.Tx) (string, error) {
			return pid, r.Infra.Unplace(ctx, tx, id.TenantID, pid)
		})
		reply(w, req, map[string]bool{"done": true}, e)
	})
	type importBody struct {
		CSV string `json:"csv"`
	}
	h["POST /api/v1/infra/import"] = write(func() any { return &importBody{} }, func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity, body any) {
		out, e := r.InfraImport(ctx, id, body.(*importBody).CSV)
		reply(w, req, out, e)
	})
}
