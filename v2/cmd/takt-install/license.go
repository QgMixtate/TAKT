package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/QgMixtate/surveyscan/v2/internal/platform/buildinfo"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/license"
)

// checkLicense — файл лицензии проверяется до установки тем же ключом производителя, что вшит в центр (C56.03 шаг 4).
// tenant пуст — первая установка: ID установки берётся из лицензии (поставщик выдал её на новый ID).
func checkLicense(path, tenant string) (license.License, error) {
	raw, e := os.ReadFile(path)
	if e != nil {
		return license.License{}, fmt.Errorf("файл лицензии: %v", e)
	}
	l, e := license.Parse(raw)
	if e == nil && tenant == "" {
		tenant = l.TenantID
	}
	if e == nil {
		e = l.Check(tenant, buildinfo.Version)
	}
	switch {
	case errors.Is(e, license.ErrSignature):
		return l, errors.New("подпись лицензии не подтверждена: файл изменён или выдан не поставщиком этой сборки")
	case errors.Is(e, license.ErrTenant):
		return l, fmt.Errorf("лицензия выдана для другой установки (здесь ID %s)", tenant)
	case errors.Is(e, license.ErrVersion):
		return l, errors.New("лицензия не распространяется на эту версию центра")
	case e != nil:
		return l, errors.New("это не файл лицензии ТАКТ")
	}
	return l, nil
}

// putLicense — файл в центр через консоль takt-server (те же проверки, что у Web, и запись в аудит).
func putLicense(st installState, path string) error {
	abs, e := filepath.Abs(path)
	if e != nil {
		return e
	}
	env := append(readEnvFile(etcServer+"/server.env"), "SURVEYSCAN_V2_DATABASE_PASSWORD_FILE="+pgPasswordFile)
	if _, e = run("", env, "/opt/takt/bin/takt-server", "license-install", "--tenant", st.TenantID, "--file", abs); e != nil {
		return fmt.Errorf("лицензия не установлена: %v", e)
	}
	return nil
}

// installLicense — takt-install license --file ФАЙЛ: новая лицензия на установленный центр без браузера.
func installLicense(args []string) error {
	fs := flag.NewFlagSet("license", flag.ContinueOnError)
	file := fs.String("file", "", "файл лицензии от поставщика")
	parse(fs, args)
	if *file == "" {
		return errors.New("укажите --file")
	}
	st, e := loadState()
	if e != nil {
		return e
	}
	l, e := checkLicense(*file, st.TenantID)
	if e != nil {
		return e
	}
	if e = putLicense(st, *file); e != nil {
		return e
	}
	fmt.Printf("Лицензия установлена: %s, до %s\n", l.Customer, l.ExpiresAt.Format("02.01.2006"))
	return nil
}
