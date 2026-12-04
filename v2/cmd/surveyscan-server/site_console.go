package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/QgMixtate/surveyscan/v2/internal/modules/audit"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/scope"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
)

// siteConsole — резервные команды площадок на хосте центра (C58.01, ISSUES №156); основной путь — Web
// «Администрирование → Площадки». Изменения пишутся в журнал аудита от имени "console".
//
//	site-list   --tenant T
//	site-create --tenant T --name N --fallback SUBJECT_ID
//	site-rename --tenant T --site S --name N
func siteConsole(ctx context.Context, pool *pgxpool.Pool, command string, args []string) error {
	f := flag.NewFlagSet(command, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	tenant := f.String("tenant", "", "")
	site := f.String("site", "", "")
	name := f.String("name", "", "")
	fallback := f.String("fallback", "", "")
	if e := f.Parse(args); e != nil || f.NArg() != 0 || *tenant == "" {
		return errors.New("invalid console arguments")
	}
	tx, e := pool.Begin(ctx)
	if e != nil {
		return e
	}
	defer tx.Rollback(ctx)
	if _, e = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,0))", "registry:"+*tenant); e != nil {
		return e
	}
	st := scope.Store{}
	var out any
	switch command {
	case "site-list":
		out, e = st.Sites(ctx, tx, *tenant)
	case "site-create":
		var s scope.Site
		if s, e = st.Create(ctx, tx, *tenant, scope.SiteInput{Name: *name, FallbackID: *fallback}); e == nil {
			e, out = audit.Store{}.Record(ctx, tx, *tenant, "console", "scope.site_created", "site", s.ID), s
		}
	case "site-rename":
		var s scope.Site
		if s, e = st.Site(ctx, tx, *tenant, *site); e == nil {
			s, e = st.Update(ctx, tx, *tenant, *site, scope.SitePatch{Revision: s.Revision, Name: name})
		}
		if e == nil {
			e, out = audit.Store{}.Record(ctx, tx, *tenant, "console", "scope.site_updated", "site", s.ID), s
		}
	}
	if errors.Is(e, domain.Conflict) {
		e = errors.New("site name already exists")
	}
	if e != nil {
		fmt.Fprintln(os.Stderr, command+":", e)
		return e
	}
	if e = tx.Commit(ctx); e != nil {
		return e
	}
	return json.NewEncoder(os.Stdout).Encode(out)
}
