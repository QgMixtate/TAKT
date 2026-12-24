package app

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/QgMixtate/surveyscan/v2/internal/agentinstall"
	"github.com/QgMixtate/surveyscan/v2/internal/enrollpin"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/access"
	accessport "github.com/QgMixtate/surveyscan/v2/internal/modules/access/port"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/sources"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
)

// Решение пользователя 16.12: «Источники → Установка → Установить удалённо» — агент или collector на узел по адресу.
// Ставит центр (так работает и для новой площадки без collector): SSH (Linux deb/rpm) или WinRM HTTPS 5986 (MSI),
// учётка sudo/admin — из запроса, только в памяти процесса до конца установки; в БД и журнале — имя пользователя,
// шаг и код проблемы. Код регистрации — одноразовый (1 установка, 1 ч), агент регистрируется через collector площадки,
// collector — в центре. Пакет — из подписанного выпуска центра (C52.04). Администратор (sources:admin), аудит.

type remoteInstallBody struct {
	Component   string `json:"component"`
	Site        string `json:"site_id"`
	Collector   string `json:"collector_source_id"`
	Address     string `json:"address"`
	Method      string `json:"method"`
	Port        int    `json:"port"`
	Username    string `json:"username"`
	Password    string `json:"password"`
	PrivateKey  string `json:"private_key"`
	Passphrase  string `json:"passphrase"`
	RegisterURL string `json:"register_url"`
	// макет 49: «Адреса · N» — адреса и диапазоны (10.10.4.60-10.10.4.69 или 10.10.4.60-69) для пакета установок
	Addresses []string `json:"addresses"`
	// №276: сохранённая учётка «для установки» вместо логина и пароля; разрешение ставить на контроллер домена
	Credential string `json:"credential_id"`
	AllowDC    bool   `json:"allow_domain_controller"`
}

// remoteBatchMax — адресов в одном пакете установок / проверке доступа; remoteBatchWorkers — установок одновременно.
const (
	remoteBatchMax     = 64
	remoteBatchWorkers = 4
)

// expandRemoteAddresses — список IPv4 из адресов и диапазонов (без повторов, в порядке ввода); false — ошибка или больше remoteBatchMax.
func expandRemoteAddresses(in []string) ([]string, bool) {
	out, seen := []string{}, map[string]bool{}
	add := func(a netip.Addr) bool {
		if !seen[a.String()] {
			seen[a.String()] = true
			out = append(out, a.String())
		}
		return len(out) <= remoteBatchMax
	}
	for _, raw := range in {
		for _, f := range strings.FieldsFunc(raw, func(c rune) bool { return c == ',' || c == ';' || c == ' ' || c == '\n' || c == '\r' || c == '\t' }) {
			from, to, rng := strings.Cut(f, "-")
			a, e := netip.ParseAddr(from)
			if e != nil || !a.Is4() {
				return nil, false
			}
			if !rng {
				if !add(a) {
					return nil, false
				}
				continue
			}
			if !strings.Contains(to, ".") { // 10.10.4.60-69
				p := strings.LastIndex(from, ".")
				to = from[:p+1] + to
			}
			b, e := netip.ParseAddr(to)
			if e != nil || !b.Is4() || b.Less(a) {
				return nil, false
			}
			for x := a; ; x = x.Next() {
				if !add(x) {
					return nil, false
				}
				if x == b {
					break
				}
			}
		}
	}
	return out, len(out) > 0
}

// remotePackages — пакеты компонента выпуска для установки (Linux deb/rpm, Windows msi).
func (r *Registry) remotePackages(component string) []agentinstall.Package {
	out := []agentinstall.Package{}
	if r.Installers == nil {
		return out
	}
	for _, f := range r.Installers.Files {
		if f.Component == component && (f.OS == "linux" && (f.Format == "deb" || f.Format == "rpm") || f.OS == "windows" && f.Format == "msi") {
			out = append(out, agentinstall.Package{Name: f.Name, OS: f.OS, Format: f.Format, Bytes: f.Bytes, SHA256: f.SHA256})
		}
	}
	return out
}

// winrmLikeTarget — №189: если на адрес есть WinRM-цель сбора с именем ПК (CA администратора/домена или Kerberos),
// установка подключается так же (порт цели, имя ПК, CA, Kerberos), а не NTLM по IP с отпечатком.
func winrmLikeTarget(ctx context.Context, tx pgx.Tx, tenant string, j *agentinstall.Job) error {
	if j.Kind != "winrm" {
		return nil
	}
	t, ok, e := sources.RemoteWinRMTrust(ctx, tx, tenant, j.IP)
	if e != nil || !ok {
		return e
	}
	j.Port, j.TLSServerName, j.CAPEM, j.Kerberos = t.Port, t.ServerName, t.CAPEM, t.Kerberos
	return nil
}

func (r *Registry) remoteInstaller() *agentinstall.Manager {
	m := agentinstall.Manager{DialSSH: agentinstall.SSHDial, FetchKey: agentinstall.SSHFetchKey, DialWinRM: agentinstall.WinRMDial, FetchCert: agentinstall.WinRMFetchCert, DialSMB: agentinstall.SMBDial,
		ProbeCenter: agentinstall.ProbeCenterFrom(func(ctx context.Context, base, fp string) error {
			_, _, e := enrollpin.FetchPinnedCA(ctx, base, fp)
			return e
		}, func(e error) bool { return errors.Is(e, enrollpin.ErrUnreachable) })}
	if r.RemoteInstaller != nil {
		m = *r.RemoteInstaller
	}
	m.Get = func(_ context.Context, path string, _ int64) (int, []byte, string, error) {
		if r.Installers == nil {
			return 404, nil, "", nil
		}
		body, f, e := r.Installers.Read(strings.TrimPrefix(path, "/api/v1/machine/installers/"))
		if e != nil {
			return 404, nil, "", nil
		}
		return 200, body, f.SHA256, nil
	}
	return &m
}

func (r *Registry) remoteInstallHandlers() map[string]route51 {
	return map[string]route51{
		"POST /api/v1/sources/remote-installs":       {"sources:admin", http.HandlerFunc(r.startRemoteInstall)},
		"POST /api/v1/sources/remote-installs/batch": {"sources:admin", http.HandlerFunc(r.startRemoteInstall)},
		"POST /api/v1/sources/remote-installs/check": {"sources:admin", http.HandlerFunc(r.checkRemoteInstall)},
		"POST /api/v1/sources/remote-installs/batches/{batch_id}/stop": {"sources:admin", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			var b struct{}
			if !readOperationBody(w, req, &b) {
				return
			}
			r.discoveryDo(w, req, http.StatusOK, "sources:admin", func(ctx context.Context, tx pgx.Tx, id accessport.Identity) (any, error) {
				n, e := src51.StopRemoteBatch(ctx, tx, id.TenantID, req.PathValue("batch_id"))
				if e == nil {
					e = r.Audit.Record(ctx, tx, id.TenantID, id.UserID, "source.remote_install_stopped", "remote_install_batch", req.PathValue("batch_id"))
				}
				return map[string]any{"batch_id": req.PathValue("batch_id"), "stopped": n}, e
			})
		})},
		"GET /api/v1/sources/remote-installs": {"sources:read", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if _, ok := queryOnly(w, req); !ok {
				return
			}
			r.discoveryDo(w, req, http.StatusOK, "sources:read", func(ctx context.Context, tx pgx.Tx, id accessport.Identity) (any, error) {
				items, e := src51.RemoteInstalls(ctx, tx, id.TenantID)
				return map[string]any{"items": items}, e
			})
		})},
	}
}

// remoteSecret — учётка из запроса (тело очищается); false — ответ 422 уже отправлен.
func remoteSecret(w http.ResponseWriter, b *remoteInstallBody) (agentinstall.Secret, bool) {
	secret := agentinstall.Secret{Password: b.Password, PrivateKey: b.PrivateKey, Passphrase: b.Passphrase}
	b.Password, b.PrivateKey, b.Passphrase = "", "", ""
	if b.Credential != "" { // секрет — из хранилища, savedCredential
		if b.Username != "" || secret != (agentinstall.Secret{}) {
			access.APIError(w, 422, "INVALID_INPUT")
			return secret, false
		}
		return secret, true
	}
	if secret.Password == "" && secret.PrivateKey == "" || len(secret.Password) > 256 || len(secret.PrivateKey) > 16<<10 || len(secret.Passphrase) > 256 ||
		b.Method != "ssh" && secret.Password == "" {
		access.APIError(w, 422, "INVALID_INPUT")
		return secret, false
	}
	return secret, true
}

// savedCredential — №276: логин и секрет сохранённой учётки (b.Credential); без неё ничего не меняет.
// false — ответ уже отправлен.
func (r *Registry) savedCredential(ctx context.Context, tx pgx.Tx, w http.ResponseWriter, req *http.Request, id accessport.Identity, b *remoteInstallBody, addrs []string, secret *agentinstall.Secret) bool {
	if b.Credential == "" {
		return true
	}
	kind := b.Method
	if kind == "smb" { // та же учётка администратора Windows
		kind = "winrm"
	}
	user, e := src51.RemoteInstallUser(ctx, tx, id.TenantID, b.Credential, kind, addrs)
	if errors.Is(e, sources.ErrCredentialNotAllowed) {
		access.APIError(w, 409, "CREDENTIAL_NOT_ALLOWED")
		return false
	}
	if e == nil {
		e = r.Audit.Record(ctx, tx, id.TenantID, id.UserID, "discovery.credential_issued", "collect_credential", b.Credential)
	}
	if e != nil {
		cmdbError(w, req, e)
		return false
	}
	s, e := r.cloudSecret(ctx, id.TenantID, b.Credential)
	if e != nil {
		access.APIError(w, 503, "TEMPORARILY_UNAVAILABLE")
		return false
	}
	b.Username, *secret = user, agentinstall.Secret{Password: s.Password, PrivateKey: s.PrivateKey, Passphrase: s.Passphrase}
	return true
}

// startRemoteInstall — одна установка (address) или пакет (addresses, макет 49): все установки пакета создаются в одной
// транзакции с общим batch_id и ставятся по очереди (remoteBatchWorkers одновременно), ход — шагами (макет 50).
func (r *Registry) startRemoteInstall(w http.ResponseWriter, req *http.Request) {
	var b remoteInstallBody
	if !readOperationBody(w, req, &b) {
		return
	}
	secret, ok := remoteSecret(w, &b)
	if !ok {
		return
	}
	batch := strings.HasSuffix(req.URL.Path, "/batch")
	var addrs []string
	if batch {
		if addrs, ok = expandRemoteAddresses(b.Addresses); !ok || b.Address != "" {
			access.APIError(w, 422, "INVALID_INPUT")
			return
		}
	} else if len(b.Addresses) > 0 {
		access.APIError(w, 422, "INVALID_INPUT")
		return
	} else {
		addrs = []string{strings.TrimSpace(b.Address)}
	}
	if r.Machine == nil || r.Machine.Fingerprint == "" || r.Pool == nil {
		access.APIError(w, 503, "TEMPORARILY_UNAVAILABLE")
		return
	}
	pkgs := r.remotePackages(b.Component)
	if len(pkgs) == 0 {
		access.APIError(w, 409, "INSTALLERS_UNAVAILABLE") // выпуск с пакетами этого компонента не установлен
		return
	}
	ctx, cancel, id := cmdbContext(req)
	defer cancel()
	tx, e := r.adminTx(ctx, id, "sources:admin")
	if e != nil {
		cmdbError(w, req, e)
		return
	}
	defer tx.Rollback(ctx)
	if !r.savedCredential(ctx, tx, w, req, id, &b, addrs, &secret) {
		return
	}
	batchID := ""
	if batch {
		batchID = identifier.New()
	}
	if b.Component == "collector" && strings.TrimSpace(b.RegisterURL) == "" {
		b.RegisterURL = r.Machine.CenterURL // №188: машинный адрес центра по умолчанию
	}
	jobs := []agentinstall.Direct{}
	for _, a := range addrs {
		job, e := src51.StartRemoteInstall(ctx, tx, id.TenantID, id.UserID, sources.RemoteInstallInput{Component: b.Component, Site: b.Site, CollectorSource: b.Collector,
			Address: a, Kind: b.Method, Port: b.Port, Username: b.Username, RegisterURL: strings.TrimRight(b.RegisterURL, "/"), Batch: batchID})
		if e == nil {
			e = r.Audit.Record(ctx, tx, id.TenantID, id.UserID, "source.remote_install_requested", "remote_install", job.ID)
		}
		if e != nil {
			cmdbError(w, req, e)
			return
		}
		if batchID == "" {
			batchID = job.ID
		}
		d := agentinstall.Direct{Job: agentinstall.Job{ID: job.ID, IP: job.Address, Kind: job.Kind, Port: job.Port, Username: job.Username, Code: job.Code, HostKey: job.HostKey, CertSHA256: job.CertSHA256},
			Component: job.Component, RegisterURL: job.RegisterURL, Fingerprint: r.Machine.Fingerprint, Secret: secret, Packages: pkgs, AllowDC: b.AllowDC}
		if e = winrmLikeTarget(ctx, tx, id.TenantID, &d.Job); e != nil {
			cmdbError(w, req, e)
			return
		}
		jobs = append(jobs, d)
	}
	if e = tx.Commit(ctx); e != nil {
		cmdbError(w, req, e)
		return
	}
	go r.runRemoteBatch(id.TenantID, id.UserID, jobs)
	if batch {
		registryJSONStatus(w, http.StatusAccepted, map[string]any{"batch_id": batchID, "count": len(jobs), "state": "running"})
		return
	}
	registryJSONStatus(w, http.StatusAccepted, map[string]string{"install_id": jobs[0].Job.ID, "batch_id": batchID, "state": "running"})
}

// runRemoteBatch — установки пакета, не больше remoteBatchWorkers одновременно; учётка живёт только в jobs.
func (r *Registry) runRemoteBatch(tenant, actor string, jobs []agentinstall.Direct) {
	sem, wg := make(chan struct{}, remoteBatchWorkers), sync.WaitGroup{}
	for i := range jobs {
		sem <- struct{}{}
		wg.Add(1)
		go func(d agentinstall.Direct) {
			defer func() { <-sem; wg.Done() }()
			r.runRemoteInstall(tenant, actor, d)
		}(jobs[i])
		jobs[i].Secret = agentinstall.Secret{}
	}
	wg.Wait()
}

// remoteTx — короткая транзакция фоновой установки.
func (r *Registry) remoteTx(fn func(context.Context, pgx.Tx) error) error {
	ctx, done := context.WithTimeout(context.Background(), 30*time.Second)
	defer done()
	tx, e := r.Pool.Begin(ctx)
	if e != nil {
		return e
	}
	defer tx.Rollback(ctx)
	if e = fn(ctx, tx); e != nil {
		return e
	}
	return tx.Commit(ctx)
}

// runRemoteInstall — установка в фоне центра: из очереди (если её не остановили), шаги — в журнал для хода (макет 50).
func (r *Registry) runRemoteInstall(tenant, actor string, d agentinstall.Direct) {
	claimed := false
	if e := r.remoteTx(func(ctx context.Context, tx pgx.Tx) (e error) {
		claimed, e = src51.ClaimRemoteInstall(ctx, tx, tenant, d.Job.ID)
		return e
	}); e != nil || !claimed {
		if e != nil {
			slog.Error("remote install not started", "install_id", d.Job.ID, "error", e)
		}
		return
	}
	m := r.remoteInstaller()
	m.Progress = func(step string) {
		if e := r.remoteTx(func(ctx context.Context, tx pgx.Tx) error {
			return src51.ProgressRemoteInstall(ctx, tx, tenant, d.Job.ID, step)
		}); e != nil {
			slog.Warn("remote install step not saved", "install_id", d.Job.ID, "error", e)
		}
	}
	work, cancel := context.WithTimeout(context.Background(), 25*time.Minute)
	rep := m.RunDirect(work, d)
	cancel()
	d.Secret = agentinstall.Secret{}
	e := r.remoteTx(func(ctx context.Context, tx pgx.Tx) error {
		e := src51.FinishRemoteInstall(ctx, tx, tenant, d.Job.ID, sources.InstallReport{OK: rep.OK, Step: rep.Step, Problem: rep.Problem, HostKey: rep.HostKey, CertSHA256: rep.CertSHA256})
		action := "source.remote_install_failed"
		if rep.OK {
			action = "source.remote_installed"
		}
		if e == nil {
			e = r.Audit.Record(ctx, tx, tenant, actor, action, "remote_install", d.Job.ID)
		}
		return e
	})
	if e != nil {
		slog.Error("remote install result not saved", "install_id", d.Job.ID, "error", e)
	}
}

// RemoteCheck — «Проверить доступ» по адресу: вход, платформа, права администратора (problem — код как у установки).
type RemoteCheck struct {
	Address string `json:"address"`
	OK      bool   `json:"ok"`
	Step    string `json:"step"`
	Problem string `json:"problem"`
	// №276: узел — контроллер домена (Windows)
	DomainController bool `json:"domain_controller"`
}

// remoteCheckBudget — предельное время «Проверить доступ» для всего пакета адресов (меньше 60 с прокси Web).
var remoteCheckBudget = 45 * time.Second

// checkRemoteInstall — «Проверить доступ» (макет 49): без установки и записей, кроме аудита; учётка — только в памяти.
func (r *Registry) checkRemoteInstall(w http.ResponseWriter, req *http.Request) {
	var b remoteInstallBody
	if !readOperationBody(w, req, &b) {
		return
	}
	secret, ok := remoteSecret(w, &b)
	if !ok {
		return
	}
	addrs, ok := expandRemoteAddresses(append(b.Addresses, b.Address))
	if !ok || b.Method != "ssh" && b.Method != "winrm" && b.Method != "smb" || b.Port < 1 || b.Port > 65535 || b.Method == "winrm" && b.Port != 5986 ||
		b.Username == "" && b.Credential == "" || len(b.Username) > 128 || b.Component != "agent" && b.Component != "collector" {
		access.APIError(w, 422, "INVALID_INPUT")
		return
	}
	if r.Machine == nil || r.Machine.Fingerprint == "" {
		access.APIError(w, 503, "TEMPORARILY_UNAVAILABLE")
		return
	}
	ctx, cancel, id := cmdbContext(req)
	defer cancel()
	tx, e := r.adminTx(ctx, id, "sources:admin")
	if e != nil {
		cmdbError(w, req, e)
		return
	}
	defer tx.Rollback(ctx)
	if !r.savedCredential(ctx, tx, w, req, id, &b, addrs, &secret) {
		return
	}
	checkURL := strings.TrimRight(strings.TrimSpace(b.RegisterURL), "/") // №188: адрес центра для collector — тоже проверяется
	if checkURL == "" && b.Component == "collector" {
		checkURL = r.Machine.CenterURL
	}
	jobs := make([]agentinstall.Direct, len(addrs))
	for i, a := range addrs {
		hk, cert, e := sources.PinnedRemoteKeys(ctx, tx, id.TenantID, a)
		if e != nil {
			cmdbError(w, req, e)
			return
		}
		jobs[i] = agentinstall.Direct{Job: agentinstall.Job{ID: a, IP: a, Kind: b.Method, Port: b.Port, Username: b.Username, Code: "check", HostKey: hk, CertSHA256: cert},
			Component: b.Component, RegisterURL: checkURL, Fingerprint: r.Machine.Fingerprint, Secret: secret, CheckOnly: true}
		if e = winrmLikeTarget(ctx, tx, id.TenantID, &jobs[i].Job); e != nil {
			cmdbError(w, req, e)
			return
		}
	}
	if e = r.Audit.Record(ctx, tx, id.TenantID, id.UserID, "source.remote_install_checked", "remote_install_check", identifier.New()); e == nil {
		e = tx.Commit(ctx)
	}
	if e != nil {
		cmdbError(w, req, e)
		return
	}
	// №205: весь пакет проверок — не дольше remoteCheckBudget; ответ уходит раньше тайм-аутов HTTP центра и прокси Web
	// (запись ответа продлевается на время проверки), незавершённые адреса — timeout.
	deadline := time.Now().Add(remoteCheckBudget)
	_ = http.NewResponseController(w).SetWriteDeadline(deadline.Add(15 * time.Second))
	batchCtx, stop := context.WithDeadline(context.Background(), deadline)
	defer stop()
	out := make([]RemoteCheck, len(jobs))
	for i := range jobs {
		out[i] = RemoteCheck{Address: jobs[i].Job.IP, Step: "check", Problem: "timeout"}
	}
	var mu sync.Mutex
	sem, wg := make(chan struct{}, 32), sync.WaitGroup{}
start:
	for i, d := range jobs {
		select {
		case sem <- struct{}{}:
		case <-batchCtx.Done():
			break start
		}
		wg.Add(1)
		go func(i int, d agentinstall.Direct) {
			defer func() { <-sem; wg.Done() }()
			rep := r.remoteInstaller().RunDirect(batchCtx, d)
			if batchCtx.Err() != nil {
				return // ответ по сроку — timeout
			}
			mu.Lock()
			out[i] = RemoteCheck{Address: d.Job.IP, OK: rep.OK, Step: rep.Step, Problem: rep.Problem, DomainController: rep.DomainController}
			mu.Unlock()
		}(i, d)
	}
	finished := make(chan struct{})
	go func() { wg.Wait(); close(finished) }()
	select {
	case <-finished:
	case <-batchCtx.Done():
	}
	mu.Lock()
	res := append([]RemoteCheck(nil), out...) // опоздавшие проверки пишут в out, ответ — копия
	mu.Unlock()
	for i := range jobs {
		jobs[i].Secret = agentinstall.Secret{}
	}
	registryJSON(w, map[string]any{"items": res})
}
