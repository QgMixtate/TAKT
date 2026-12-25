package cmdb

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
	"github.com/jackc/pgx/v5"
)

// Макет 34 — поля актива: определения ведёт администратор, значения ставятся на хосты и системы.

// FieldError — отказ с причиной для пользователя (код ответа API, 409).
type FieldError struct{ Code string }

func (e FieldError) Error() string { return "asset field: " + e.Code }

type AssetFieldInput struct {
	Name      string   `json:"name"`
	Kind      string   `json:"kind"` // text | list | person | date
	Unique    bool     `json:"unique"`
	Options   []string `json:"options"`
	Objects   []string `json:"objects"` // host | system
	InFilters bool     `json:"in_filters"`
	Required  bool     `json:"required"`
}

type AssetField struct {
	ID string `json:"field_id"`
	AssetFieldInput
	Revision string `json:"revision"`
	Filled   int    `json:"filled"`
}

type FieldValue struct {
	AssetField
	Value string `json:"value"` // "" — не заполнено
	Name  string `json:"value_name"`
}

func oneLine(v string, max int) (string, bool) {
	v = strings.TrimSpace(v)
	return v, v != "" && len([]rune(v)) <= max && !strings.ContainsAny(v, "\x00\r\n\t")
}

func (in *AssetFieldInput) clean() bool {
	var ok bool
	if in.Name, ok = oneLine(in.Name, 64); !ok || !slices.Contains([]string{"text", "list", "person", "date"}, in.Kind) || in.Unique && in.Kind != "text" ||
		(in.Kind == "list") != (len(in.Options) > 0) || len(in.Options) > 200 || len(in.Objects) == 0 || in.Required && !slices.Contains(in.Objects, "host") {
		return false
	}
	seen := map[string]bool{}
	options := []string{}
	for _, o := range in.Options {
		if o, ok = oneLine(o, 64); !ok || seen[strings.ToLower(o)] {
			return false
		}
		seen[strings.ToLower(o)] = true
		options = append(options, o)
	}
	in.Options = options
	for i, o := range in.Objects {
		if o != "host" && o != "system" || slices.Contains(in.Objects[:i], o) {
			return false
		}
	}
	return true
}

// AssetFields — определения по имени и число заполненных действующих объектов.
func (Store) AssetFields(ctx context.Context, tx pgx.Tx, tenant string) ([]AssetField, error) {
	rows, e := tx.Query(ctx, `SELECT f.field_id::text,f.name,f.kind,f.is_unique,f.options,f.objects,f.in_filters,f.required,f.revision::text,
(SELECT count(*) FROM cmdb.asset_field_values v WHERE v.tenant_id=f.tenant_id AND v.field_id=f.field_id AND CASE v.object_kind
 WHEN 'host' THEN EXISTS(SELECT 1 FROM assets.assets a WHERE a.tenant_id=v.tenant_id AND a.asset_uid=v.object_id AND a.merged_into IS NULL AND a.retired_at IS NULL)
 ELSE EXISTS(SELECT 1 FROM cmdb.services s WHERE s.tenant_id=v.tenant_id AND s.service_uid=v.object_id AND s.retired_at IS NULL) END)
FROM cmdb.asset_fields f WHERE f.tenant_id=$1 ORDER BY lower(f.name),f.field_id`, tenant)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []AssetField{}
	for rows.Next() {
		var f AssetField
		if e = rows.Scan(&f.ID, &f.Name, &f.Kind, &f.Unique, &f.Options, &f.Objects, &f.InFilters, &f.Required, &f.Revision, &f.Filled); e != nil {
			return nil, e
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// fieldDefs — определения без счётчиков.
func fieldDefs(ctx context.Context, tx pgx.Tx, tenant string) ([]AssetField, error) {
	rows, e := tx.Query(ctx, "SELECT field_id::text,name,kind,is_unique,options,objects,in_filters,required,revision::text FROM cmdb.asset_fields WHERE tenant_id=$1 ORDER BY lower(name),field_id", tenant)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []AssetField{}
	for rows.Next() {
		var f AssetField
		if e = rows.Scan(&f.ID, &f.Name, &f.Kind, &f.Unique, &f.Options, &f.Objects, &f.InFilters, &f.Required, &f.Revision); e != nil {
			return nil, e
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

const maxAssetFields = 100

func (s Store) CreateAssetField(ctx context.Context, tx pgx.Tx, tenant, actor string, in AssetFieldInput) (string, error) {
	if !in.clean() {
		return "", domain.Invalid
	}
	var n int
	if e := tx.QueryRow(ctx, "SELECT count(*) FROM cmdb.asset_fields WHERE tenant_id=$1", tenant).Scan(&n); e != nil {
		return "", e
	}
	if n >= maxAssetFields {
		return "", FieldError{"FIELD_LIMIT"}
	}
	id := identifier.New()
	if _, e := tx.Exec(ctx, "INSERT INTO cmdb.asset_fields(tenant_id,field_id,name,kind,is_unique,options,objects,in_filters,required) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)",
		tenant, id, in.Name, in.Kind, in.Unique, in.Options, in.Objects, in.InFilters, in.Required); e != nil {
		if uniqueViolation(e) {
			return "", FieldError{"FIELD_NAME_TAKEN"}
		}
		return "", e
	}
	return id, s.change(ctx, tx, tenant, "asset_field", id, "created", actor, in)
}

// UpdateAssetField — правка без потери значений: тип меняется, пока поле нигде не заполнено; вид объекта и значение
// списка убираются, пока их никто не использует.
func (s Store) UpdateAssetField(ctx context.Context, tx pgx.Tx, tenant, id, revision, actor string, in AssetFieldInput) error {
	if !in.clean() {
		return domain.Invalid
	}
	if !identifier.Valid(id) {
		return domain.NotFound
	}
	var kind, current string
	var unique bool
	e := tx.QueryRow(ctx, "SELECT kind,is_unique,revision::text FROM cmdb.asset_fields WHERE tenant_id=$1 AND field_id=$2 FOR UPDATE", tenant, id).Scan(&kind, &unique, &current)
	if errors.Is(e, pgx.ErrNoRows) {
		return domain.NotFound
	}
	if e != nil {
		return e
	}
	if current != revision {
		return domain.Revision
	}
	var any, lost bool
	if e = tx.QueryRow(ctx, `SELECT count(*)>0,COALESCE(bool_or(NOT object_kind=ANY($3::text[]) OR $4 AND NOT value=ANY($5::text[])),false) FROM (
SELECT object_kind,value FROM cmdb.asset_field_values WHERE tenant_id=$1 AND field_id=$2 UNION ALL SELECT 'host',value FROM cmdb.asset_field_pending WHERE tenant_id=$1 AND field_id=$2) v`,
		tenant, id, in.Objects, in.Kind == "list" && kind == "list", in.Options).Scan(&any, &lost); e != nil {
		return e
	}
	if any && kind != in.Kind {
		return FieldError{"FIELD_HAS_VALUES"}
	}
	if lost {
		return FieldError{"FIELD_VALUE_IN_USE"}
	}
	if _, e = tx.Exec(ctx, `UPDATE cmdb.asset_fields SET name=$3,kind=$4,is_unique=$5,options=$6,objects=$7,in_filters=$8,required=$9,revision=revision+1 WHERE tenant_id=$1 AND field_id=$2`,
		tenant, id, in.Name, in.Kind, in.Unique, in.Options, in.Objects, in.InFilters, in.Required); e != nil {
		if uniqueViolation(e) {
			return FieldError{"FIELD_NAME_TAKEN"}
		}
		return e
	}
	if unique != in.Unique {
		if _, e = tx.Exec(ctx, "UPDATE cmdb.asset_field_values SET unique_key=CASE WHEN $3 THEN lower(value) END WHERE tenant_id=$1 AND field_id=$2", tenant, id, in.Unique); e != nil {
			if uniqueViolation(e) {
				return FieldError{"FIELD_NOT_UNIQUE"}
			}
			return e
		}
	}
	return s.change(ctx, tx, tenant, "asset_field", id, "updated", actor, in)
}

func (s Store) DeleteAssetField(ctx context.Context, tx pgx.Tx, tenant, id, revision, actor string) error {
	if !identifier.Valid(id) {
		return domain.NotFound
	}
	var name, current string
	e := tx.QueryRow(ctx, "SELECT name,revision::text FROM cmdb.asset_fields WHERE tenant_id=$1 AND field_id=$2 FOR UPDATE", tenant, id).Scan(&name, &current)
	if errors.Is(e, pgx.ErrNoRows) {
		return domain.NotFound
	}
	if e != nil {
		return e
	}
	if current != revision {
		return domain.Revision
	}
	if _, e = tx.Exec(ctx, "DELETE FROM cmdb.asset_fields WHERE tenant_id=$1 AND field_id=$2", tenant, id); e != nil {
		return e
	}
	return s.change(ctx, tx, tenant, "asset_field", id, "retired", actor, map[string]string{"name": name})
}

// ObjectFields — поля вида объекта со значениями объектов: object_id → все поля этого вида (пустые — тоже).
func (Store) ObjectFields(ctx context.Context, tx pgx.Tx, tenant, kind string, ids []string) (map[string][]FieldValue, error) {
	defs, e := fieldDefs(ctx, tx, tenant)
	if e != nil {
		return nil, e
	}
	defs = slices.DeleteFunc(defs, func(f AssetField) bool { return !slices.Contains(f.Objects, kind) })
	out := map[string][]FieldValue{}
	at := map[string]int{}
	for i, f := range defs {
		at[f.ID] = i
	}
	for _, id := range ids {
		out[id] = make([]FieldValue, len(defs))
		for i, f := range defs {
			out[id][i].AssetField = f
		}
	}
	if len(defs) == 0 || len(ids) == 0 {
		return out, nil
	}
	rows, e := tx.Query(ctx, `SELECT v.object_id::text,v.field_id::text,v.value,COALESCE(s.name,v.value) FROM cmdb.asset_field_values v JOIN cmdb.asset_fields f ON f.tenant_id=v.tenant_id AND f.field_id=v.field_id
LEFT JOIN responsibility.subjects s ON f.kind='person' AND s.tenant_id=v.tenant_id AND s.subject_id::text=v.value WHERE v.tenant_id=$1 AND v.object_kind=$2 AND v.object_id=ANY($3::uuid[])`, tenant, kind, ids)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	for rows.Next() {
		var object, field, value, name string
		if e = rows.Scan(&object, &field, &value, &name); e != nil {
			return nil, e
		}
		if i, ok := at[field]; ok {
			out[object][i].Value, out[object][i].Name = value, name
		}
	}
	return out, rows.Err()
}

// checkFieldValues — значения приведены к виду хранения; неизвестное поле или негодное значение — Invalid.
func checkFieldValues(ctx context.Context, tx pgx.Tx, tenant, kind string, values map[string]string) (map[string]AssetField, map[string]string, error) {
	defs, e := fieldDefs(ctx, tx, tenant)
	if e != nil {
		return nil, nil, e
	}
	known, out := map[string]AssetField{}, map[string]string{}
	for _, f := range defs {
		if slices.Contains(f.Objects, kind) {
			known[f.ID] = f
		}
	}
	for id, v := range values {
		f, ok := known[id]
		if !ok {
			return nil, nil, domain.Invalid
		}
		if strings.TrimSpace(v) == "" {
			out[id] = ""
			continue
		}
		if v, ok = oneLine(v, 256); !ok {
			return nil, nil, domain.Invalid
		}
		switch f.Kind {
		case "list":
			ok = slices.Contains(f.Options, v)
		case "date":
			d, e := time.Parse("2006-01-02", v)
			ok = e == nil && d.Year() >= 1900
		case "person":
			if ok = identifier.Valid(v); ok {
				if e = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM responsibility.subjects WHERE tenant_id=$1 AND subject_id=$2 AND kind='person')", tenant, v).Scan(&ok); e != nil {
					return nil, nil, e
				}
			}
		}
		if !ok {
			return nil, nil, domain.Invalid
		}
		out[id] = v
	}
	return known, out, nil
}

// FieldObject — объект с полями существует и действует.
func (Store) FieldObject(ctx context.Context, tx pgx.Tx, tenant, kind, object string) error {
	if kind != "host" && kind != "system" || !identifier.Valid(object) {
		return domain.NotFound
	}
	ok, e := labelObjectExists(ctx, tx, tenant, kind, object)
	if e == nil && !ok {
		e = domain.NotFound
	}
	return e
}

// SetFieldValues — записать значения объекта ("" — очистить); поля, которых нет в values, не меняются.
func (s Store) SetFieldValues(ctx context.Context, tx pgx.Tx, tenant, kind, object, actor string, values map[string]string) error {
	if len(values) > maxAssetFields {
		return domain.Invalid
	}
	if e := s.FieldObject(ctx, tx, tenant, kind, object); e != nil {
		return e
	}
	defs, values, e := checkFieldValues(ctx, tx, tenant, kind, values)
	if e != nil {
		return e
	}
	for id, v := range values {
		if v == "" {
			if _, e = tx.Exec(ctx, "DELETE FROM cmdb.asset_field_values WHERE tenant_id=$1 AND field_id=$2 AND object_kind=$3 AND object_id=$4", tenant, id, kind, object); e != nil {
				return e
			}
			continue
		}
		if _, e = tx.Exec(ctx, `INSERT INTO cmdb.asset_field_values(tenant_id,field_id,object_kind,object_id,value,unique_key,updated_by) VALUES($1,$2,$3,$4,$5,CASE WHEN $6 THEN lower($5) END,$7)
ON CONFLICT (tenant_id,field_id,object_kind,object_id) DO UPDATE SET value=excluded.value,unique_key=excluded.unique_key,updated_at=now(),updated_by=excluded.updated_by`, tenant, id, kind, object, v, defs[id].Unique, actor); e != nil {
			if uniqueViolation(e) {
				return FieldError{"FIELD_VALUE_TAKEN"}
			}
			return e
		}
	}
	return nil
}

// TakeFieldValues — проверка значений для «Взять в учёт»: обязательные заполнены, уникальное не занято и не
// повторится у нескольких хостов сразу. Возвращает приведённые непустые значения.
func (Store) TakeFieldValues(ctx context.Context, tx pgx.Tx, tenant string, hosts int, required bool, values map[string]string) (map[string]string, error) {
	defs, values, e := checkFieldValues(ctx, tx, tenant, "host", values)
	if e != nil {
		return nil, e
	}
	for id, f := range defs {
		if values[id] == "" {
			if f.Required && required {
				return nil, FieldError{"FIELDS_REQUIRED"}
			}
			delete(values, id)
			continue
		}
		if !f.Unique {
			continue
		}
		if hosts > 1 {
			return nil, FieldError{"FIELD_UNIQUE_ONE_HOST"}
		}
		var taken bool
		if e = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM cmdb.asset_field_values WHERE tenant_id=$1 AND field_id=$2 AND unique_key=lower($3)) OR EXISTS(SELECT 1 FROM cmdb.asset_field_pending WHERE tenant_id=$1 AND field_id=$2 AND lower(value)=lower($3))`, tenant, id, values[id]).Scan(&taken); e != nil {
			return nil, e
		}
		if taken {
			return nil, FieldError{"FIELD_VALUE_TAKEN"}
		}
	}
	return values, nil
}

// HoldFieldValues — отложить значения узла до появления хоста.
func (Store) HoldFieldValues(ctx context.Context, tx pgx.Tx, tenant, network, ip, actor string, values map[string]string) error {
	for id, v := range values {
		if _, e := tx.Exec(ctx, `INSERT INTO cmdb.asset_field_pending(tenant_id,network_id,ip,field_id,value,actor_ref) VALUES($1,$2,$3,$4,$5,$6)
ON CONFLICT (tenant_id,network_id,ip,field_id) DO UPDATE SET value=excluded.value,actor_ref=excluded.actor_ref,created_at=now()`, tenant, network, ip, id, v, actor); e != nil {
			return e
		}
	}
	return nil
}

// ReleaseFieldValues — отложенные значения узла: забрать и поставить на созданный хост.
func (s Store) ReleaseFieldValues(ctx context.Context, tx pgx.Tx, tenant, network, ip, asset string) error {
	rows, e := tx.Query(ctx, "DELETE FROM cmdb.asset_field_pending WHERE tenant_id=$1 AND network_id=$2 AND ip=$3 RETURNING field_id::text,value,actor_ref", tenant, network, ip)
	if e != nil {
		return e
	}
	values, actor := map[string]string{}, ""
	for rows.Next() {
		var id, v string
		if e = rows.Scan(&id, &v, &actor); e != nil {
			rows.Close()
			return e
		}
		values[id] = v
	}
	rows.Close()
	if e = rows.Err(); e != nil || len(values) == 0 {
		return e
	}
	return s.SetFieldValues(ctx, tx, tenant, "host", asset, actor, values)
}

// RetargetFieldValues — слияние хостов: значения поглощённого заполняют пустые поля целевого, остальные снимаются.
func (Store) RetargetFieldValues(ctx context.Context, tx pgx.Tx, tenant, from, to string) error {
	if _, e := tx.Exec(ctx, `UPDATE cmdb.asset_field_values v SET object_id=$3 WHERE v.tenant_id=$1 AND v.object_kind='host' AND v.object_id=$2
AND NOT EXISTS(SELECT 1 FROM cmdb.asset_field_values t WHERE t.tenant_id=$1 AND t.object_kind='host' AND t.object_id=$3 AND t.field_id=v.field_id)`, tenant, from, to); e != nil {
		return e
	}
	_, e := tx.Exec(ctx, "DELETE FROM cmdb.asset_field_values WHERE tenant_id=$1 AND object_kind='host' AND object_id=$2", tenant, from)
	return e
}

// validFields — фильтр по полям: field_id → значение ("" — не заполнено).
func validFields(f map[string]string) bool {
	if len(f) > 10 {
		return false
	}
	for id, v := range f {
		if !identifier.Valid(id) || len(v) > 1024 {
			return false
		}
	}
	return true
}

// FieldsArg — параметр фильтра по полям для запросов ("" — без фильтра).
func FieldsArg(f map[string]string) string {
	if len(f) == 0 {
		return ""
	}
	raw, _ := json.Marshal(f)
	return string(raw)
}
