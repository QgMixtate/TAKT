package main

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	localDatabaseURL = "postgres://takt@127.0.0.1:5432/takt?sslmode=disable"
	pgPasswordFile   = etcServer + "/pg_password"
	minPGVersion     = 140000 // решение 24.12: PostgreSQL 14+
)

// psqlPath — psql локального сервера: каталоги версий PGDG/ОС (новейший) или PATH.
func psqlPath() string {
	var found []string
	for _, pattern := range []string{"/usr/lib/postgresql/*/bin/psql", "/usr/pgsql-*/bin/psql"} {
		m, _ := filepath.Glob(pattern)
		found = append(found, m...)
	}
	sort.Slice(found, func(i, j int) bool { return pgMajor(found[i]) < pgMajor(found[j]) })
	if len(found) > 0 {
		return found[len(found)-1]
	}
	if p, e := exec.LookPath("psql"); e == nil {
		return p
	}
	return ""
}

func pgMajor(path string) int {
	n, _ := strconv.Atoi(digits.FindString(filepath.Base(filepath.Dir(filepath.Dir(path)))))
	return n
}

func localPSQL(sql string) (string, error) {
	psql := psqlPath()
	if psql == "" {
		return "", errors.New("нет psql")
	}
	return run(sql, nil, "runuser", "-u", "postgres", "--", psql, "-X", "-q", "-At", "-v", "ON_ERROR_STOP=1", "-d", "postgres", "-f", "-")
}

// setupDatabase — внешний кластер (--database-url и файл пароля) или локальный PostgreSQL ОС: роль и база takt.
// Возвращает URL без пароля (пароль — в /etc/takt-server/pg_password, 0600).
func setupDatabase(o osInfo, external, passwordFile string) (string, error) {
	if external != "" {
		u, e := url.Parse(external)
		if e != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") || u.Host == "" {
			return "", errors.New("--database-url: нужен postgres://пользователь@узел:порт/база?sslmode=…")
		}
		if _, has := u.User.Password(); has {
			return "", errors.New("--database-url: пароль — только в --database-password-file")
		}
		raw, e := os.ReadFile(passwordFile)
		if e != nil {
			return "", errors.New("--database-password-file: файл пароля не читается")
		}
		if e = writePrivate(pgPasswordFile, strings.TrimRight(string(raw), "\r\n")+"\n"); e != nil {
			return "", e
		}
		return external, checkVersion(external)
	}
	if _, e := localPSQL("SELECT 1"); e != nil {
		if o.Family != "deb" { // shortcut: сервер PG ставится сам только на deb-системах; Rocky/Alt — заранее или --database-url
			return "", errors.New("нет работающего локального PostgreSQL ≥ 14: установите сервер PostgreSQL из репозитория ОС или укажите --database-url")
		}
		if e = sh("apt-get", "install", "-y", "-q", "--no-install-recommends", "postgresql"); e != nil {
			return "", e
		}
		if _, e = localPSQL("SELECT 1"); e != nil {
			return "", fmt.Errorf("PostgreSQL установлен, но не отвечает: %w", e)
		}
	}
	out, e := localPSQL("SHOW server_version_num")
	if v, _ := strconv.Atoi(strings.TrimSpace(out)); e != nil || v < minPGVersion {
		return "", fmt.Errorf("локальный PostgreSQL %s, нужен ≥ 14 (Astra 1.7: внешний кластер — --database-url)", strings.TrimSpace(out))
	}
	password := ""
	if raw, e := os.ReadFile(pgPasswordFile); e == nil {
		password = strings.TrimSpace(string(raw))
	}
	if password == "" {
		password = randomSecret(24)
		if e = writePrivate(pgPasswordFile, password+"\n"); e != nil {
			return "", e
		}
	}
	// SQL — через stdin: пароль не попадает в аргументы процессов; повтор не меняет ничего, кроме пароля роли
	sql := "SELECT 'CREATE ROLE takt LOGIN' WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname='takt')\\gexec\n" +
		"ALTER ROLE takt LOGIN PASSWORD '" + password + "';\n" +
		"SELECT 'CREATE DATABASE takt OWNER takt' WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname='takt')\\gexec\n"
	if _, e = localPSQL(sql); e != nil {
		return "", errors.New("роль и база takt в локальном PostgreSQL не созданы")
	}
	return localDatabaseURL, checkVersion(localDatabaseURL)
}

// checkVersion — подключение так же, как центр (URL + пароль из файла): доступ и версия ≥ 14.
func checkVersion(databaseURL string) error {
	cfg, e := pgx.ParseConfig(databaseURL)
	if e != nil {
		return errors.New("неверный адрес базы")
	}
	raw, e := os.ReadFile(pgPasswordFile)
	if e != nil {
		return e
	}
	cfg.Password = strings.TrimSpace(string(raw))
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	c, e := pgx.ConnectConfig(ctx, cfg)
	if e != nil {
		return fmt.Errorf("база %s:%d не принимает подключение takt: %v", cfg.Host, cfg.Port, e)
	}
	defer c.Close(ctx)
	var v int
	if e = c.QueryRow(ctx, "SELECT current_setting('server_version_num')::int").Scan(&v); e != nil {
		return e
	}
	if v < minPGVersion {
		return fmt.Errorf("PostgreSQL %d, нужен ≥ 14", v)
	}
	return nil
}
