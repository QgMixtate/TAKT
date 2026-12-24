package reports

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
)

// Store — модуль reports: шаблоны своих отчётов и формы Word. Пишет только в схему reports.
type Store struct{}

const (
	MaxForm              = 5 << 20
	maxTemplates         = 200
	maxBlocks, maxFields = 50, 40
)

// Block — настройка блока: что показать, а не сами данные. Наборы и поля знает Web.
type Block struct {
	Kind    string              `json:"kind"`
	Title   string              `json:"title"`
	Text    string              `json:"text,omitempty"`
	Dataset string              `json:"dataset,omitempty"`
	Columns []string            `json:"columns,omitempty"`
	Filters map[string][]string `json:"filters,omitempty"`
	Query   string              `json:"query,omitempty"`
	Sort    string              `json:"sort,omitempty"`
	Desc    bool                `json:"desc,omitempty"`
	Group   string              `json:"group,omitempty"`
	Site    string              `json:"site,omitempty"`
	Signers [][2]string         `json:"signers,omitempty"` // должность и ФИО
}

type Template struct {
	ID        string    `json:"template_id"`
	Name      string    `json:"name"`
	Blocks    []Block   `json:"blocks"`
	FormName  *string   `json:"form_name"`
	FormMarks []string  `json:"form_marks"`
	Revision  string    `json:"revision"`
	UpdatedAt time.Time `json:"updated_at"`
}

type Input struct {
	Revision string  `json:"revision,omitempty"`
	Name     string  `json:"name"`
	Blocks   []Block `json:"blocks"`
}

var field = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

func short(s string, max int) bool { return len([]rune(s)) <= max }

func (b Block) valid() bool {
	if !short(b.Title, 128) || !short(b.Text, 8000) || !short(b.Query, 128) || len(b.Columns) > maxFields || len(b.Filters) > maxFields || len(b.Signers) > 20 {
		return false
	}
	for _, f := range append([]string{b.Dataset, b.Sort, b.Group}, b.Columns...) {
		if f != "" && !field.MatchString(f) {
			return false
		}
	}
	for k, values := range b.Filters {
		if !field.MatchString(k) || len(values) > 200 {
			return false
		}
		for _, v := range values {
			if !short(v, 256) {
				return false
			}
		}
	}
	for _, s := range b.Signers {
		if !short(s[0], 128) || !short(s[1], 128) {
			return false
		}
	}
	switch b.Kind {
	case "heading", "text", "signatures":
		return true
	case "table":
		return b.Dataset != "" && len(b.Columns) > 0
	case "number":
		return b.Dataset != ""
	case "metrics":
		return b.Dataset != "" && b.Group != ""
	case "map":
		return b.Site == "" || identifier.Valid(b.Site)
	}
	return false
}

func (in *Input) encode() ([]byte, error) {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || !short(in.Name, 128) || len(in.Blocks) == 0 || len(in.Blocks) > maxBlocks {
		return nil, domain.Invalid
	}
	for _, b := range in.Blocks {
		if !b.valid() {
			return nil, domain.Invalid
		}
	}
	raw, e := json.Marshal(in.Blocks)
	if e == nil && len(raw) > 200<<10 {
		e = domain.Invalid
	}
	return raw, e
}

func scan(r pgx.Row) (Template, error) {
	var t Template
	e := r.Scan(&t.ID, &t.Name, &t.Blocks, &t.FormName, &t.FormMarks, &t.Revision, &t.UpdatedAt)
	var pg *pgconn.PgError
	if errors.As(e, &pg) && pg.Code == "23505" {
		e = domain.Conflict
	}
	return t, e
}

func (Store) List(ctx context.Context, tx pgx.Tx, tenant string) ([]Template, error) {
	rows, e := tx.Query(ctx, `SELECT template_id::text,name,blocks,form_name,form_marks,revision::text,updated_at FROM reports.templates WHERE tenant_id=$1 ORDER BY lower(name)`, tenant)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []Template{}
	for rows.Next() {
		t, e := scan(rows)
		if e != nil {
			return nil, e
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (Store) Create(ctx context.Context, tx pgx.Tx, tenant, actor string, in Input) (Template, error) {
	blocks, e := in.encode()
	if e != nil {
		return Template{}, e
	}
	var n int
	if e = tx.QueryRow(ctx, `SELECT count(*) FROM reports.templates WHERE tenant_id=$1`, tenant).Scan(&n); e != nil {
		return Template{}, e
	}
	if n >= maxTemplates {
		return Template{}, domain.Conflict
	}
	return scan(tx.QueryRow(ctx, `INSERT INTO reports.templates(tenant_id,template_id,name,blocks,updated_by) VALUES($1,$2,$3,$4,$5) RETURNING template_id::text,name,blocks,form_name,form_marks,revision::text,updated_at`,
		tenant, identifier.New(), in.Name, blocks, actor))
}

// missing — почему строка не изменилась: шаблона нет или его уже изменили.
func missing(ctx context.Context, tx pgx.Tx, tenant, id string) error {
	var found bool
	if e := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM reports.templates WHERE tenant_id=$1 AND template_id=$2)`, tenant, id).Scan(&found); e != nil {
		return e
	}
	if found {
		return domain.Revision
	}
	return domain.NotFound
}

func (Store) Update(ctx context.Context, tx pgx.Tx, tenant, actor, id string, in Input) (Template, error) {
	blocks, e := in.encode()
	if e != nil {
		return Template{}, e
	}
	if !identifier.Valid(id) {
		return Template{}, domain.NotFound
	}
	t, e := scan(tx.QueryRow(ctx, `UPDATE reports.templates SET name=$4,blocks=$5,updated_by=$6,updated_at=now(),revision=revision+1
WHERE tenant_id=$1 AND template_id=$2 AND revision::text=$3 RETURNING template_id::text,name,blocks,form_name,form_marks,revision::text,updated_at`, tenant, id, in.Revision, in.Name, blocks, actor))
	if errors.Is(e, pgx.ErrNoRows) {
		e = missing(ctx, tx, tenant, id)
	}
	return t, e
}

// SetForm сохраняет форму Word и её метки; пустая form убирает форму.
func (Store) SetForm(ctx context.Context, tx pgx.Tx, tenant, actor, id, revision, name string, form []byte, marks []string) (Template, error) {
	if !identifier.Valid(id) {
		return Template{}, domain.NotFound
	}
	var fileName *string
	if len(form) > 0 {
		if name = strings.TrimSpace(name); name == "" || !short(name, 128) || len(form) > MaxForm {
			return Template{}, domain.Invalid
		}
		fileName = &name
	} else {
		form, marks = nil, []string{}
	}
	raw, e := json.Marshal(marks)
	if e != nil {
		return Template{}, e
	}
	t, e := scan(tx.QueryRow(ctx, `UPDATE reports.templates SET form_name=$4,form=$5,form_marks=$6,updated_by=$7,updated_at=now(),revision=revision+1
WHERE tenant_id=$1 AND template_id=$2 AND revision::text=$3 RETURNING template_id::text,name,blocks,form_name,form_marks,revision::text,updated_at`, tenant, id, revision, fileName, form, raw, actor))
	if errors.Is(e, pgx.ErrNoRows) {
		e = missing(ctx, tx, tenant, id)
	}
	return t, e
}

// Form — файл формы; NotFound, если формы нет.
func (Store) Form(ctx context.Context, tx pgx.Tx, tenant, id string) ([]byte, error) {
	if !identifier.Valid(id) {
		return nil, domain.NotFound
	}
	var form []byte
	e := tx.QueryRow(ctx, `SELECT form FROM reports.templates WHERE tenant_id=$1 AND template_id=$2 AND form IS NOT NULL`, tenant, id).Scan(&form)
	if errors.Is(e, pgx.ErrNoRows) {
		e = domain.NotFound
	}
	return form, e
}

func (Store) Delete(ctx context.Context, tx pgx.Tx, tenant, id, revision string) error {
	if !identifier.Valid(id) {
		return domain.NotFound
	}
	tag, e := tx.Exec(ctx, `DELETE FROM reports.templates WHERE tenant_id=$1 AND template_id=$2 AND revision::text=$3`, tenant, id, revision)
	if e == nil && tag.RowsAffected() == 0 {
		e = missing(ctx, tx, tenant, id)
	}
	return e
}
