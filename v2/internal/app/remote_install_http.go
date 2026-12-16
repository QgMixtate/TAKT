package app

import (
	"context"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/QgMixtate/surveyscan/v2/internal/agentinstall"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/access"
	accessport "github.com/QgMixtate/surveyscan/v2/internal/modules/access/port"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/sources"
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

func (r *Registry) remoteInstaller() *agentinstall.Manager {
	m := agentinstall.Manager{DialSSH: agentinstall.SSHDial, FetchKey: agentinstall.SSHFetchKey, DialWinRM: agentinstall.WinRMDial, FetchCert: agentinstall.WinRMFetchCert}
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
		"POST /api/v1/sources/remote-installs": {"sources:admin", http.HandlerFunc(r.startRemoteInstall)},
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

func (r *Registry) startRemoteInstall(w http.ResponseWriter, req *http.Request) {
	var b remoteInstallBody
	if !readOperationBody(w, req, &b) {
		return
	}
	secret := agentinstall.Secret{Password: b.Password, PrivateKey: b.PrivateKey, Passphrase: b.Passphrase}
	b.Password, b.PrivateKey, b.Passphrase = "", "", ""
	if secret.Password == "" && secret.PrivateKey == "" || len(secret.Password) > 256 || len(secret.PrivateKey) > 16<<10 || len(secret.Passphrase) > 256 ||
		b.Method == "winrm" && secret.Password == "" {
		access.APIError(w, 422, "INVALID_INPUT")
		return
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
	job, e := src51.StartRemoteInstall(ctx, tx, id.TenantID, id.UserID, sources.RemoteInstallInput{Component: b.Component, Site: b.Site, CollectorSource: b.Collector,
		Address: strings.TrimSpace(b.Address), Kind: b.Method, Port: b.Port, Username: b.Username, RegisterURL: strings.TrimRight(b.RegisterURL, "/")})
	if e == nil {
		e = r.Audit.Record(ctx, tx, id.TenantID, id.UserID, "source.remote_install_requested", "remote_install", job.ID)
	}
	if e == nil {
		e = tx.Commit(ctx)
	}
	if e != nil {
		cmdbError(w, req, e)
		return
	}
	d := agentinstall.Direct{Job: agentinstall.Job{ID: job.ID, IP: job.Address, Kind: job.Kind, Port: job.Port, Username: job.Username, Code: job.Code, HostKey: job.HostKey, CertSHA256: job.CertSHA256},
		Component: job.Component, RegisterURL: job.RegisterURL, Fingerprint: r.Machine.Fingerprint, Secret: secret, Packages: pkgs}
	go r.runRemoteInstall(id.TenantID, id.UserID, d)
	registryJSONStatus(w, http.StatusAccepted, map[string]string{"install_id": job.ID, "state": "running"})
}

// runRemoteInstall — установка в фоне центра; учётка живёт только в d до конца функции.
func (r *Registry) runRemoteInstall(tenant, actor string, d agentinstall.Direct) {
	work, cancel := context.WithTimeout(context.Background(), 25*time.Minute)
	rep := r.remoteInstaller().RunDirect(work, d)
	cancel()
	d.Secret = agentinstall.Secret{}
	ctx, done := context.WithTimeout(context.Background(), 30*time.Second)
	defer done()
	tx, e := r.Pool.Begin(ctx)
	if e == nil {
		defer tx.Rollback(ctx)
		e = src51.FinishRemoteInstall(ctx, tx, tenant, d.Job.ID, sources.InstallReport{OK: rep.OK, Step: rep.Step, Problem: rep.Problem, HostKey: rep.HostKey, CertSHA256: rep.CertSHA256})
		action := "source.remote_install_failed"
		if rep.OK {
			action = "source.remote_installed"
		}
		if e == nil {
			e = r.Audit.Record(ctx, tx, tenant, actor, action, "remote_install", d.Job.ID)
		}
		if e == nil {
			e = tx.Commit(ctx)
		}
	}
	if e != nil {
		slog.Error("remote install result not saved", "install_id", d.Job.ID, "error", e)
	}
}
