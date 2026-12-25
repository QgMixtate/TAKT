package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/QgMixtate/surveyscan/v2/internal/modules/access"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/audit"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/buildinfo"
)

// licenseConsole — установка файла лицензии с хоста центра (C56.03 шаг 4; takt-install install --license).
// Основной путь — Web «Администрирование → Лицензия»; проверки те же (подпись, установка, версия), запись — в аудит.
//
//	license-install --tenant T --file F
func licenseConsole(ctx context.Context, pool *pgxpool.Pool, args []string) error {
	f := flag.NewFlagSet("license-install", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	tenant := f.String("tenant", "", "")
	file := f.String("file", "", "")
	if e := f.Parse(args); e != nil || f.NArg() != 0 || *tenant == "" || *file == "" {
		return errors.New("invalid console arguments")
	}
	raw, e := os.ReadFile(*file)
	if e != nil {
		return e
	}
	tx, e := pool.Begin(ctx)
	if e != nil {
		return e
	}
	defer tx.Rollback(ctx)
	l, e := access.New(pool).PutLicense(ctx, tx, *tenant, buildinfo.Version, "console", raw)
	if e == nil {
		e = audit.Store{}.Record(ctx, tx, *tenant, "console", "license.uploaded", "license", l.ID)
	}
	if e == nil {
		e = tx.Commit(ctx)
	}
	if e != nil {
		return e
	}
	fmt.Printf("license %s installed: %s, until %s\n", l.ID, l.Customer, l.ExpiresAt.Format("2006-01-02"))
	return nil
}
