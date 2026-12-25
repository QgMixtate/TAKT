package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/QgMixtate/surveyscan/v2/internal/installers"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/QgMixtate/surveyscan/v2/internal/app"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/access"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/buildinfo"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/config"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/health"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/messaging"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/migrate"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func run(args []string) error {
	command := "serve"
	if len(args) > 0 {
		command = args[0]
	}
	if command == "bootstrap-issuer" {
		return bootstrapIssuer(args[1:])
	}
	isConsole := command == "bootstrap-admin" || command == "create-user" || command == "set-user-state" || command == "reset-password" || command == "portable-register" || command == "portable-import" || command == "site-list" || command == "site-create" || command == "site-rename" || command == "collector-reissue" || command == "agent-reissue" || command == "license-install"
	if len(args) > 1 && !isConsole {
		return fmt.Errorf("unexpected arguments")
	}
	if command == "version" || command == "--version" {
		return buildinfo.Print(os.Stdout, "server")
	}
	if command == "schema-catalog" {
		ms, err := app.Migrations()
		if err != nil {
			return err
		}
		catalog, err := migrate.Catalog(ms)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"format": "surveyscan-schema-v1", "migrations": catalog})
	}
	if command == "healthcheck" {
		addr, e := config.ListenAddress()
		if e != nil {
			return e
		}
		host, port, _ := net.SplitHostPort(addr)
		if host == "" || host == "0.0.0.0" || host == "::" {
			host = "127.0.0.1"
		}
		c := http.Client{Timeout: 3 * time.Second}
		resp, err := c.Get("http://" + net.JoinHostPort(host, port) + "/health/ready")
		if err != nil {
			return fmt.Errorf("not ready")
		}
		resp.Body.Close()
		if resp.StatusCode != 200 {
			return fmt.Errorf("not ready")
		}
		return nil
	}
	if command != "serve" && command != "migrate" && command != "schema-check" && !isConsole {
		return fmt.Errorf("supported commands: serve, migrate, schema-catalog, schema-check, version, bootstrap-admin, create-user, set-user-state, reset-password, portable-register, portable-import, site-list, site-create, site-rename, collector-reissue, agent-reissue, license-install")
	}
	db, err := config.Database()
	if err != nil {
		return err
	}
	catalog, err := app.Migrations()
	if err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if command == "schema-check" {
		conn, err := pgx.ConnectConfig(ctx, db)
		if err != nil {
			return fmt.Errorf("database connection failed")
		}
		defer conn.Close(context.Background())
		if err = migrate.Check(ctx, conn, catalog); err != nil {
			return fmt.Errorf("schema incompatible with this binary")
		}
		fmt.Println("schema_compatible")
		return nil
	}
	if command == "migrate" {
		conn, err := pgx.ConnectConfig(ctx, db)
		if err != nil {
			return fmt.Errorf("database connection failed")
		}
		defer conn.Close(context.Background())
		n, err := migrate.Apply(ctx, conn, catalog)
		if err != nil {
			return fmt.Errorf("migration failed: %w", err)
		}
		fmt.Printf("applied_migrations=%d\n", n)
		return nil
	}

	poolConfig, err := pgxpool.ParseConfig("")
	if err != nil {
		return fmt.Errorf("database pool configuration failed")
	}
	poolConfig.ConnConfig = db.Copy()
	poolConfig.ConnConfig.ConnectTimeout = 3 * time.Second
	// C30.03: 8 соединений не держали профиль 100 пользователей (ожидание соединения > 5 с → 503). По умолчанию 32,
	// переопределяется SURVEYSCAN_DB_MAX_CONNS (1..200); у PostgreSQL по умолчанию max_connections=100.
	poolConfig.MaxConns = 32
	if v := os.Getenv("SURVEYSCAN_DB_MAX_CONNS"); v != "" {
		if n, e := strconv.Atoi(v); e == nil && n >= 1 && n <= 200 {
			poolConfig.MaxConns = int32(n)
		}
	}
	poolConfig.MinConns = 0
	pool, err := pgxpool.NewWithConfig(ctx, poolConfig)
	if err != nil {
		return fmt.Errorf("database pool failed")
	}
	defer pool.Close()
	if isConsole {
		conn, e := pgx.ConnectConfig(ctx, db)
		if e != nil {
			return fmt.Errorf("database connection failed")
		}
		e = migrate.Check(ctx, conn, catalog)
		conn.Close(ctx)
		if e != nil {
			return fmt.Errorf("apply migrations before console administration")
		}
		if command == "license-install" {
			return licenseConsole(ctx, pool, args[1:])
		}
		if command == "collector-reissue" || command == "agent-reissue" {
			return collectorReissue(ctx, pool, command, args[1:])
		}
		if err = console(ctx, pool, command, args[1:]); err != nil {
			return fmt.Errorf("console operation failed")
		}
		fmt.Println("console operation completed; no credentials printed")
		return nil
	}
	authService := access.New(pool)
	auth, err := access.NewHTTP(authService, os.Getenv("SURVEYSCAN_V2_PUBLIC_ORIGIN"), os.Getenv("SURVEYSCAN_V2_INSECURE_LOCAL_HTTP") == "1")
	if err != nil {
		return err
	}
	addr, err := config.ListenAddress()
	if err != nil {
		return err
	}
	bao, err := config.BaoURL()
	if err != nil {
		return err
	}
	dbCheck := func(ctx context.Context) error {
		conn, err := pgx.ConnectConfig(ctx, db)
		if err != nil {
			return err
		}
		defer conn.Close(context.Background())
		if err = conn.Ping(ctx); err != nil {
			return err
		}
		return migrate.Check(ctx, conn, catalog)
	}
	registry, err := app.NewRegistry(pool, authService)
	if err != nil {
		return err
	}
	// C52.04: файлы установки из выпуска, который сейчас работает (каталог выпуска — родитель bin/ этого бинарника
	// или SURVEYSCAN_V2_RELEASE_DIR); подпись manifest — ключом SURVEYSCAN_V2_RELEASE_PUBLIC_KEY_FILE, если задан
	if e := loadInstallers(registry); e != nil {
		return e
	}
	machineListen := ""
	var machineTLS *tls.Config
	if path := os.Getenv("SURVEYSCAN_V2_MACHINE_CONFIG"); path != "" {
		machineListen, machineTLS, err = app.ConfigureMachine(path, registry, authService)
		if err != nil {
			return err
		}
	}
	// C35.01: роль процесса. combined — HTTP и фоновые работы (как раньше); api — только HTTP (UI/API и транспорт
	// машин); worker — только фоновые работы (очередь событий, поиск, уведомления, каталог) и проверка живости.
	// Несколько api и worker работают одновременно: состояние в PostgreSQL, взаимоисключение — блокировками БД (C35.02).
	role := os.Getenv("SURVEYSCAN_V2_ROLE")
	if role == "" {
		role = "combined"
	}
	if role != "combined" && role != "api" && role != "worker" {
		return fmt.Errorf("SURVEYSCAN_V2_ROLE must be combined, api or worker")
	}
	background := role != "api"
	if registry.Machine != nil && registry.Machine.Maintain != nil {
		go registry.Machine.Maintain(ctx) // токен OpenBao нужен любой роли
	}
	// ISSUES №108: центр, поднятый из копии старше срока токена, не готов (503) — причина должна быть видна в журнале
	if registry.Machine != nil && registry.Machine.Ready != nil {
		check, done := context.WithTimeout(ctx, 5*time.Second)
		if e := registry.Machine.Ready(check); e != nil {
			fmt.Println("OpenBao: токен центра не действует (" + e.Error() + "): /health/ready = 503, подпись и секреты недоступны; после восстановления из копии выпустите новый токен центра (C39, ISSUES №108)")
		}
		done()
	}
	if e := registry.LoadIntegrations(ctx); e != nil {
		fmt.Println("integration secrets unavailable: " + e.Error())
	}
	if background {
		registry.OnWebhooksEnabled(func() { go registry.WebhookMaintain(ctx, func(m string) { fmt.Println(m) }) })
		go registry.WatchIntegrations(ctx) // уведомления, включённые в Web через api-процесс, подхватываются здесь
		go registry.DirectoryMaintain(ctx, func(m string) { fmt.Println(m) })
		go registry.CloudMaintain(ctx, func(m string) { fmt.Println(m) })        // C58.14: облака РФ собирает центр
		go registry.DiscoveryMaintain(ctx, func(m string) { fmt.Println(m) })    // C51: расписание обследований
		go registry.MailMaintain(ctx, func(m string) { fmt.Println(m) })         // S3: письма
		go registry.HostViewsMaintain(ctx, func(m string) { fmt.Println(m) })    // макеты 29–30: правила и подписки представлений
		go registry.SLAMaintain(ctx, func(m string) { fmt.Println(m) })          // W3 C50.01: предупреждения и нарушения SLA
		go registry.RSMStateMaintain(ctx, func(m string) { fmt.Println(m) })     // C54.03: светофор РСМ раз в 5 мин
		go registry.MonitoringMaintain(ctx, func(m string) { fmt.Println(m) })   // C55.02: тревога → инцидент раз в минуту
		go registry.HostRegistryMaintain(ctx, func(m string) { fmt.Println(m) }) // C53.04: проекция реестра хостов
		go registry.RetentionMaintain(ctx, func(m string) { fmt.Println(m) })    // C36.03 // C31.05: тенанты с настройками из Web или конфигурации
		if registry.Search != nil {
			go registry.SearchMaintain(ctx, func(m string) { fmt.Println(m) })
		}
	}
	checks := []health.Check{dbCheck, health.Bao(bao)}
	if registry.Machine != nil && registry.Machine.Ready != nil {
		checks[1] = registry.Machine.Ready
	}
	handler, err := app.NewHTTP(auth, health.Handler(checks...), registry)
	if err != nil {
		return err
	}
	server := &http.Server{Addr: addr, Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16384}
	go func() {
		if !background {
			return
		}
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				task, done := context.WithTimeout(ctx, 5*time.Second)
				tenants, e := messaging.PendingTenants(task, pool)
				if e == nil {
					for _, tenant := range tenants {
						for range 100 {
							worked, e := registry.ConsumeOne(task, tenant)
							if e != nil || !worked {
								break
							}
						}
					}
				}
				done()
			}
		}
	}()
	finished := make(chan error, 2)
	if role == "worker" {
		server.Handler = health.Handler(checks...) // worker: только проверка живости, без UI/API
		machineTLS = nil
	}
	var machineServer *http.Server
	if machineTLS != nil {
		machineServer = &http.Server{Addr: machineListen, Handler: handler, TLSConfig: machineTLS, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16384}
		defer machineServer.Close()
		go func() { finished <- machineServer.ListenAndServeTLS("", "") }()
	}
	defer server.Close()
	go func() { finished <- server.ListenAndServe() }()
	fmt.Println("surveyscan v2 server started, role=" + role)
	select {
	case err = <-finished:
		if err != http.ErrServerClosed {
			return fmt.Errorf("HTTP server failed")
		}
		return nil
	case <-ctx.Done():
		shutdown, done := context.WithTimeout(context.Background(), 5*time.Second)
		defer done()
		if machineServer != nil {
			_ = machineServer.Shutdown(shutdown)
		}
		return server.Shutdown(shutdown)
	}
}
func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func loadInstallers(registry *app.Registry) error {
	dir := os.Getenv("SURVEYSCAN_V2_RELEASE_DIR")
	if dir == "" {
		exe, e := os.Executable()
		if e != nil {
			return nil
		}
		dir = filepath.Dir(filepath.Dir(exe))
	}
	var key []byte
	if path := os.Getenv("SURVEYSCAN_V2_RELEASE_PUBLIC_KEY_FILE"); path != "" {
		b, e := os.ReadFile(path)
		if e != nil {
			return fmt.Errorf("release public key unreadable")
		}
		key = b
	}
	if _, e := os.Stat(filepath.Join(dir, "release-manifest.json")); e != nil {
		return nil // запуск не из выпуска (разработка): файлов установки нет
	}
	c, e := installers.Load(dir, key)
	if e != nil {
		registry.InstallersError = "RELEASE_VERIFICATION_FAILED"
		fmt.Println("файлы установки недоступны: " + e.Error())
		return nil
	}
	registry.Installers = c
	fmt.Printf("файлы установки: выпуск %s, %d файлов, подпись проверена центром: %v\n", c.Version, len(c.Files), c.SignatureVerified)
	return nil
}

// collectorReissue — перевыпуск сертификата коллектора или агента (№168) с истёкшим сертификатом без смены source_id (OPERATIONS §35):
// только локальная консоль хоста центра (доступ к БД и конфигурации машин), запрос подписан ключом коллектора.
func collectorReissue(ctx context.Context, pool *pgxpool.Pool, command string, args []string) error {
	flags := flag.NewFlagSet("reissue", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	request := flags.String("request", "", "")
	out := flags.String("out", "", "")
	if flags.Parse(args) != nil || flags.NArg() != 0 || *request == "" || *out == "" {
		return fmt.Errorf("collector-reissue|agent-reissue --request FILE --out FILE (запрос — surveyscan-collector или surveyscan-agent reissue-request)")
	}
	path := os.Getenv("SURVEYSCAN_V2_MACHINE_CONFIG")
	if path == "" {
		return fmt.Errorf("SURVEYSCAN_V2_MACHINE_CONFIG required: reissue uses the center machine issuer")
	}
	raw, e := os.ReadFile(*request)
	if e != nil || len(raw) > 65536 {
		return fmt.Errorf("reissue request unavailable")
	}
	authService := access.New(pool)
	registry, e := app.NewRegistry(pool, authService)
	if e != nil {
		return e
	}
	if _, _, e = app.ConfigureMachine(path, registry, authService); e != nil {
		return e
	}
	if registry.Machine == nil || registry.Machine.Sources == nil {
		return fmt.Errorf("machine transport not configured")
	}
	result, e := registry.Machine.Sources.ReissueMachine(ctx, raw, "console:"+command)
	switch {
	case errors.Is(e, domain.Conflict):
		return fmt.Errorf("reissue request expired or already used with other content: prepare a new one on the collector or agent host")
	case errors.Is(e, domain.Unauthorized), errors.Is(e, domain.NotFound):
		return fmt.Errorf("reissue refused: source not active, generation changed or signature does not match the registered key")
	case e != nil:
		return fmt.Errorf("reissue failed: %w", e)
	}
	body, _ := json.Marshal(result)
	if e = os.WriteFile(*out, body, 0o644); e != nil {
		return e
	}
	fmt.Printf("certificate_reissued source=%s until=%s\n", result.SourceID, result.Expires.Format(time.RFC3339))
	return nil
}
