// takt-install — установка центра TAKT из комплекта закрытого контура (C56.02).
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/QgMixtate/surveyscan/v2/internal/platform/buildinfo"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
)

// releaseFingerprint — отпечаток ключа выпуска (не секрет), вшивается при сборке комплекта: -X main.releaseFingerprint=…
var releaseFingerprint string

const usage = `takt-install — центр ТАКТ из комплекта закрытого контура (запуск от root из каталога комплекта)
  verify  [--bundle КАТАЛОГ] [--fingerprint ОТПЕЧАТОК]   подпись и состав комплекта
  install [--address АДРЕС] [--database-url URL --database-password-file ФАЙЛ] [--tls-cert ФАЙЛ --tls-key ФАЙЛ]
          [--admin ИМЯ] [--license ФАЙЛ]                 установка с нуля; повторный запуск ничего не ломает
  license --file ФАЙЛ                                    новая лицензия от поставщика (то же — в Web)
  unseal                                                 распечатать OpenBao после перезагрузки (ключи — с терминала)
  upgrade [--bundle КАТАЛОГ]                             обновление пакетов из нового комплекта
  maintain                                               продление токена OpenBao и сертификата (по таймеру)
До распаковки архив проверяется так: gpg --verify takt-<версия>.tar.gz.asc takt-<версия>.tar.gz`

func main() {
	if len(os.Args) == 2 && (os.Args[1] == "version" || os.Args[1] == "--version") {
		if e := buildinfo.Print(os.Stdout, "takt-install"); e != nil {
			os.Exit(1)
		}
		return
	}
	commands := map[string]func([]string) error{"verify": verify, "install": install, "unseal": unseal, "upgrade": upgrade, "license": installLicense,
		"maintain": func([]string) error { return maintain() }}
	if len(os.Args) < 2 || commands[os.Args[1]] == nil {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	if e := commands[os.Args[1]](os.Args[2:]); e != nil {
		fmt.Fprintln(os.Stderr, "takt-install:", e)
		os.Exit(1)
	}
}

func bundleFlag(fs *flag.FlagSet) *string {
	exe, _ := os.Executable()
	return fs.String("bundle", filepath.Dir(exe), "каталог распакованного комплекта")
}

func parse(fs *flag.FlagSet, args []string) error {
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	return nil
}

func verify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	bundle := bundleFlag(fs)
	trusted := fs.String("fingerprint", releaseFingerprint, "отпечаток ключа выпуска")
	parse(fs, args)
	n, e := verifyBundle(*bundle, *trusted)
	if e != nil {
		return fmt.Errorf("комплект не прошёл проверку: %w", e)
	}
	fmt.Printf("takt-install: комплект проверен — %d файлов, подпись ключа %s\n", n, strings.ToUpper(*trusted))
	return nil
}

func step(text string) { fmt.Println("==> " + text) }

func install(args []string) error {
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	bundle := bundleFlag(fs)
	address := fs.String("address", "", "IP или DNS-имя центра для Web и коллекторов (по умолчанию — первый IPv4 узла)")
	dbURL := fs.String("database-url", "", "внешний PostgreSQL ≥ 14: postgres://пользователь@узел:5432/база?sslmode=verify-full")
	dbPassword := fs.String("database-password-file", "", "файл с паролем внешней базы")
	tlsCert := fs.String("tls-cert", "", "свой сертификат Web (PEM, с цепочкой)")
	tlsKey := fs.String("tls-key", "", "ключ своего сертификата Web")
	admin := fs.String("admin", "admin", "имя первого администратора")
	licenseFile := fs.String("license", "", "файл лицензии от поставщика (без него — встроенная пробная на 30 дней)")
	parse(fs, args)
	if (*tlsCert == "") != (*tlsKey == "") || (*dbURL == "") != (*dbPassword == "") {
		return errors.New("--tls-cert и --tls-key, --database-url и --database-password-file задаются парой")
	}
	st, e := loadState()
	fresh := e != nil
	if fresh { // первый запуск
		st = installState{Address: *address, WebTLS: "internal", TenantID: identifier.New()}
		if st.Address == "" {
			st.Address = defaultAddress()
		}
	} else if *address != "" && *address != st.Address {
		return fmt.Errorf("центр уже установлен с адресом %s (смена адреса — не в этой версии)", st.Address)
	}
	if *tlsCert != "" {
		st.WebTLS = "custom"
	}
	if *licenseFile != "" {
		tenant := st.TenantID
		if fresh {
			tenant = ""
		}
		l, e := checkLicense(*licenseFile, tenant)
		if e != nil {
			return e
		}
		st.TenantID = l.TenantID
	}
	if !hostName.MatchString(st.Address) {
		return errors.New("укажите --address: IP или DNS-имя, по которому центр видят браузеры и коллекторы")
	}
	step("Проверка узла")
	o, e := preflight()
	if e != nil {
		return e
	}
	fmt.Printf("    %s, адрес центра %s\n", o.Name, st.Address)
	step("Проверка комплекта")
	if e = verify([]string{"--bundle", *bundle}); e != nil {
		return e
	}
	step("Пакеты из подписанного репозитория комплекта")
	if e = setupRepo(o, *bundle); e != nil {
		return e
	}
	var extra []string
	if _, e := os.Stat("/usr/sbin/nginx"); e != nil {
		extra = append(extra, "nginx")
	}
	if e = installPackages(o, false, extra...); e != nil {
		return e
	}
	step("PostgreSQL")
	databaseURL, e := setupDatabase(o, *dbURL, *dbPassword)
	if e != nil {
		return e
	}
	if e = saveState(st); e != nil {
		return e
	}
	step("OpenBao")
	if e = setupBao(printKeys); e != nil {
		return e
	}
	step("Центр: миграции и запуск")
	if e = configureServer(st, databaseURL); e != nil {
		return e
	}
	if e = sh("systemctl", "enable", "--now", "takt-server.service"); e != nil {
		return e
	}
	if e = waitReady(300); e != nil {
		return e
	}
	step("Web (nginx, TLS)")
	if e = setupWeb(st, *tlsCert, *tlsKey); e != nil {
		return e
	}
	step("Первый администратор")
	password, e := bootstrapAdmin(&st, *admin)
	if e != nil {
		return e
	}
	if *licenseFile != "" {
		step("Лицензия")
		if e = putLicense(st, *licenseFile); e != nil {
			return e
		}
	}
	if e = installSelf(); e != nil {
		return e
	}
	fp, e := caFingerprint()
	if e != nil {
		return e
	}
	fmt.Printf("\nТАКТ установлен.\n  Web:         https://%s/\n", st.Address)
	if password != "" {
		fmt.Printf("  Вход:        %s\n  Пароль:      %s\n  (показан один раз — смените после входа)\n", st.Admin, password)
	} else {
		fmt.Printf("  Вход:        %s (пароль выдан при первой установке)\n", st.Admin)
	}
	fmt.Printf("  ID установки: %s (для лицензии; без файла — встроенная пробная на 30 дней)\n", st.TenantID)
	if st.WebTLS == "internal" {
		fmt.Printf("  Сертификат Web выдан УЦ центра: добавьте %s в доверенные браузеров или замените своим (--tls-cert)\n", serverCA)
	}
	fmt.Printf("  Коллекторы:  takt-collector-setup --center https://%s:%s --fingerprint %s (код — в Web)\n", st.Address, machinePort, fp)
	fmt.Println("  После перезагрузки и обновления: sudo takt-install unseal")
	return nil
}

func printKeys(keys []string) {
	fmt.Printf("\n!!! Ключи распечатывания OpenBao: %d, для распечатывания нужны любые %d.\n", len(keys), baoQuorum)
	fmt.Println("!!! Показаны один раз и нигде не сохранены. Раздайте разным хранителям; без них данные центра недоступны.")
	for i, k := range keys {
		fmt.Printf("    Ключ %d: %s\n", i+1, k)
	}
	fmt.Println()
}

func unseal(args []string) error {
	parse(flag.NewFlagSet("unseal", flag.ContinueOnError), args)
	b, e := newBao()
	if e != nil {
		return e
	}
	if e = b.unsealInteractive(); e != nil {
		return e
	}
	return waitReady(180)
}

// upgrade — пакеты из нового комплекта; пакет перезапускает takt-bao (снова запечатан) и takt-server (миграции).
func upgrade(args []string) error {
	fs := flag.NewFlagSet("upgrade", flag.ContinueOnError)
	bundle := bundleFlag(fs)
	parse(fs, args)
	if _, e := loadState(); e != nil {
		return e
	}
	o, e := preflight()
	if e != nil {
		return e
	}
	step("Проверка комплекта")
	if e = verify([]string{"--bundle", *bundle}); e != nil {
		return e
	}
	before, _ := run("", nil, "/opt/takt/bin/takt-server", "version")
	step("Пакеты")
	if e = setupRepo(o, *bundle); e != nil {
		return e
	}
	if e = installPackages(o, true); e != nil {
		return e
	}
	step("OpenBao")
	b, e := newBao()
	if e != nil {
		return e
	}
	if e = b.unsealInteractive(); e != nil {
		return e
	}
	if e = sh("systemctl", "start", "takt-server.service"); e != nil {
		return e
	}
	if e = waitReady(300); e != nil {
		return e
	}
	if e = installSelf(); e != nil {
		return e
	}
	after, _ := run("", nil, "/opt/takt/bin/takt-server", "version")
	fmt.Printf("ТАКТ обновлён: %s → %s\n", versionOf(before), versionOf(after))
	return nil
}

func versionOf(raw string) string {
	_, v, _ := strings.Cut(raw, `"version":"`)
	v, _, _ = strings.Cut(v, `"`)
	return v
}
