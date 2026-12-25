package app

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"golang.org/x/crypto/ssh"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/QgMixtate/surveyscan/v2/internal/modules/access"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/pki"
	"github.com/QgMixtate/surveyscan/v2/internal/remote/cloud/yandex"

	accessport "github.com/QgMixtate/surveyscan/v2/internal/modules/access/port"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/sources"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
	"github.com/jackc/pgx/v5"
)

// C51.03: учётки сбора (D-13, «через центр»). Вводит администратор в Web; секрет — в хранилище секретов центра
// (OpenBao KV интеграций или приватные файлы), обратно не отдаётся ни в Web, ни в API, ни в журнал.

// CollectSecret — секретная часть учётки по типу.
type CollectSecret struct {
	Password     string `json:"password,omitempty"`      // ssh, winrm, vsphere, ovirt
	PrivateKey   string `json:"private_key,omitempty"`   // ssh (PEM/OpenSSH)
	Passphrase   string `json:"passphrase,omitempty"`    // ssh, к ключу
	AuthProtocol string `json:"auth_protocol,omitempty"` // snmp: SHA|SHA256|SHA512
	AuthKey      string `json:"auth_key,omitempty"`
	PrivProtocol string `json:"priv_protocol,omitempty"` // snmp: AES|AES256|AES256C (Cisco)
	PrivKey      string `json:"priv_key,omitempty"`
	Community    string `json:"community,omitempty"` // snmp: SNMPv2c вместо ключей; идёт по сети открыто
	// Generate — ssh: центр сам создаёт пару ed25519; закрытый ключ не покидает центр, открытый показывается в Web
	Generate bool `json:"generate,omitempty"`
}

func (s CollectSecret) valid(kind string) bool {
	short := func(v string, max int) bool { return len(v) <= max }
	if !short(s.Password, 1024) || !short(s.PrivateKey, 16384) || !short(s.Passphrase, 1024) || !short(s.AuthKey, 256) || !short(s.PrivKey, 256) {
		return false
	}
	if s.Community != "" { // SNMPv2c: только community, без остальных полей
		only := CollectSecret{Community: s.Community}
		return kind == "snmp" && s == only && len(s.Community) <= 256
	}
	switch kind {
	case "ssh":
		if s.Generate {
			return s.Password == "" && s.PrivateKey == "" && s.Passphrase == "" && s.AuthKey == "" && s.PrivKey == ""
		}
		return (s.Password != "") != (s.PrivateKey != "") && s.AuthKey == "" && s.PrivKey == "" && (s.PrivateKey == "" || strings.Contains(s.PrivateKey, "PRIVATE KEY"))
	case "winrm", "vsphere", "ovirt", "proxmox", "redfish", "kubernetes": // платформы (C57.03–04): учётка/токен только на чтение
		return s.Password != "" && s.PrivateKey == "" && s.AuthKey == "" && s.PrivKey == ""
	case "yandex_cloud": // C58.14: авторизованный ключ сервисного аккаунта (JSON с private_key)
		_, _, e := yandex.ParseKey([]byte(s.PrivateKey))
		return e == nil && s.Password == "" && s.Passphrase == "" && s.AuthKey == "" && s.PrivKey == ""
	case "vk_cloud", "sber_cloud": // C58.14: пароль пользователя с правами только на чтение
		return s.Password != "" && s.PrivateKey == "" && s.AuthKey == "" && s.PrivKey == ""
	case "snmp":
		auth := s.AuthProtocol == "SHA" || s.AuthProtocol == "SHA256" || s.AuthProtocol == "SHA512"
		priv := s.PrivProtocol == "AES" || s.PrivProtocol == "AES256" || s.PrivProtocol == "AES256C"
		return auth && priv && len(s.AuthKey) >= 8 && len(s.PrivKey) >= 8 && s.Password == "" && s.PrivateKey == ""
	}
	return false
}

type credentialCreate struct {
	Name     string        `json:"name"`
	Kind     string        `json:"kind"`
	Username string        `json:"username"`
	Secret   CollectSecret `json:"secret"`
	// C58.04: назначение (collect — по умолчанию, install — установка агента, область обязательна) и область
	Purpose string                   `json:"purpose,omitempty"`
	Scope   *sources.CredentialScope `json:"scope,omitempty"`
}

type credentialPatch struct {
	Revision string         `json:"revision"`
	Name     *string        `json:"name,omitempty"`
	Username *string        `json:"username,omitempty"`
	Active   *bool          `json:"active,omitempty"`
	Secret   *CollectSecret `json:"secret,omitempty"`
}

// putCollectSecret кладёт секрет в хранилище; для generate — создаёт пару ed25519 и возвращает открытый ключ
// (строку authorized_keys), иначе nil.
func (r *Registry) putCollectSecret(ctx context.Context, tenant, id, kind, label string, s CollectSecret) (*string, error) {
	if r.Secrets == nil {
		return nil, domain.Conflict // хранилище секретов не настроено: учётку не сохраняем
	}
	if !s.valid(kind) {
		return nil, domain.Invalid
	}
	var public *string
	if s.Generate {
		pub, priv, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			return nil, e
		}
		block, e := ssh.MarshalPrivateKey(priv, "surveyscan "+label)
		if e != nil {
			return nil, e
		}
		sshPub, e := ssh.NewPublicKey(pub)
		if e != nil {
			return nil, e
		}
		line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))) + " surveyscan-collect"
		public = &line
		s = CollectSecret{PrivateKey: string(pem.EncodeToMemory(block))}
	}
	raw, _ := json.Marshal(s)
	if e := r.Secrets.Put(ctx, tenant, sources.CredentialSecretKey(id), raw); e != nil {
		if errors.Is(e, ErrSecretsUnavailable) {
			return nil, domain.Conflict
		}
		return nil, e
	}
	return public, nil
}

func (r *Registry) collectHandlers() map[string]route51 {
	return map[string]route51{
		// 16.12 (макет 48): удаление учётных данных. Пока ими пользуется цель сбора, облачная учётная запись или
		// установка агента — 409: сначала перенесите или удалите их. Секрет в хранилище затирается.
		"DELETE /api/v1/discovery/credentials/{credential_id}": {"sources:admin", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			revision := req.URL.Query().Get("revision")
			if revision == "" {
				access.APIError(w, 400, "INVALID_REQUEST")
				return
			}
			r.discoveryDo(w, req, http.StatusOK, "sources:admin", func(ctx context.Context, tx pgx.Tx, id accessport.Identity) (any, error) {
				cur, e := src51.Credential(ctx, tx, id.TenantID, req.PathValue("credential_id"))
				if e != nil {
					return nil, e
				}
				if cur.Revision != revision {
					return nil, domain.Revision
				}
				var used int
				if e = tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM sources.remote_targets WHERE tenant_id=$1 AND credential_id=$2)
 +(SELECT count(*) FROM sources.agent_installs WHERE tenant_id=$1 AND credential_id=$2)
 +(SELECT count(*) FROM sources.cloud_accounts WHERE tenant_id=$1 AND credential_id=$2)`, id.TenantID, cur.ID).Scan(&used); e != nil {
					return nil, e
				}
				if used > 0 {
					return nil, domain.Conflict
				}
				for _, q := range []string{
					`UPDATE sources.discovery_runs SET collect_credential=NULL WHERE tenant_id=$1 AND collect_credential=$2`,
					`UPDATE sources.remote_targets SET tried_credentials=array_remove(tried_credentials,$2::uuid) WHERE tenant_id=$1 AND $2::uuid=ANY(tried_credentials)`,
					`DELETE FROM sources.collect_credentials WHERE tenant_id=$1 AND credential_id=$2`,
				} {
					if _, e = tx.Exec(ctx, q, id.TenantID, cur.ID); e != nil {
						return nil, e
					}
				}
				if e = r.Audit.Record(ctx, tx, id.TenantID, id.UserID, "discovery.credential_deleted", "collect_credential", cur.ID); e != nil {
					return nil, e
				}
				if r.Secrets != nil {
					if e = r.Secrets.Put(ctx, id.TenantID, sources.CredentialSecretKey(cur.ID), []byte("{}")); e != nil && !errors.Is(e, ErrSecretsUnavailable) {
						return nil, e
					}
				}
				return map[string]any{"credential_id": cur.ID, "name": cur.Name}, nil
			})
		})},
		"GET /api/v1/discovery/credentials": {"sources:admin", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if _, ok := queryOnly(w, req); !ok {
				return
			}
			r.discoveryDo(w, req, http.StatusOK, "sources:admin", func(ctx context.Context, tx pgx.Tx, id accessport.Identity) (any, error) {
				items, e := src51.Credentials(ctx, tx, id.TenantID)
				return map[string]any{"items": items, "secrets_available": r.Secrets != nil}, e
			})
		})},
		"POST /api/v1/discovery/credentials": {"sources:admin", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			var body credentialCreate
			if !readOperationBody(w, req, &body) {
				return
			}
			r.discoveryDo(w, req, http.StatusCreated, "sources:admin", func(ctx context.Context, tx pgx.Tx, id accessport.Identity) (any, error) {
				cid := identifier.New()
				// секрет пишется первым: при сбое вставки остаётся недостижимый секрет без описания — безопасно
				public, e := r.putCollectSecret(ctx, id.TenantID, cid, body.Kind, body.Name, body.Secret)
				if e != nil {
					return nil, e
				}
				c, e := src51.CreateCredentialScoped(ctx, tx, id.TenantID, cid, body.Name, body.Kind, body.Username, public, body.Purpose, body.Scope)
				if e == nil {
					e = r.Audit.Record(ctx, tx, id.TenantID, id.UserID, "discovery.credential_created", "collect_credential", c.ID)
				}
				if e == nil {
					// новая учётка сразу подхватывается узлами, которые её ждут (автосбор), — без нового обследования
					_, e = src51.RetryAutoCollect(ctx, tx, id.TenantID, nil)
				}
				return c, e
			})
		})},
		"PATCH /api/v1/discovery/credentials/{credential_id}": {"sources:admin", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			var body credentialPatch
			if !readOperationBody(w, req, &body) {
				return
			}
			r.discoveryDo(w, req, http.StatusOK, "sources:admin", func(ctx context.Context, tx pgx.Tx, id accessport.Identity) (any, error) {
				cur, e := src51.Credential(ctx, tx, id.TenantID, req.PathValue("credential_id"))
				if e != nil {
					return nil, e
				}
				if cur.Revision != body.Revision {
					return nil, domain.Revision
				}
				var public *string
				if body.Secret != nil {
					if public, e = r.putCollectSecret(ctx, id.TenantID, cur.ID, cur.Kind, cur.Name, *body.Secret); e != nil {
						return nil, e
					}
				}
				c, e := src51.PatchCredential(ctx, tx, id.TenantID, cur.ID, body.Revision, body.Name, body.Username, body.Active, body.Secret != nil, public)
				if e == nil {
					action := "discovery.credential_changed"
					if body.Secret != nil {
						action = "discovery.credential_secret_changed"
					}
					e = r.Audit.Record(ctx, tx, id.TenantID, id.UserID, action, "collect_credential", c.ID)
				}
				if e == nil && c.Active {
					_, e = src51.RetryAutoCollect(ctx, tx, id.TenantID, nil)
				}
				return c, e
			})
		})},
	}
}

func (r *Registry) targetHandlers() map[string]route51 {
	return map[string]route51{
		"GET /api/v1/discovery/targets": {"sources:read", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if _, ok := queryOnly(w, req); !ok {
				return
			}
			r.discoveryDo(w, req, http.StatusOK, "sources:read", func(ctx context.Context, tx pgx.Tx, id accessport.Identity) (any, error) {
				items, e := src51.Targets(ctx, tx, id.TenantID)
				return map[string]any{"items": items}, e
			})
		})},
		"POST /api/v1/discovery/targets": {"sources:admin", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			var body sources.RemoteTargetInput
			if !readOperationBody(w, req, &body) {
				return
			}
			r.discoveryDo(w, req, http.StatusCreated, "sources:admin", func(ctx context.Context, tx pgx.Tx, id accessport.Identity) (any, error) {
				t, e := src51.CreateTarget(ctx, tx, id.TenantID, body)
				action := "discovery.target_created"
				for _, old := range body.Replace {
					if e != nil {
						break
					}
					if old == t.ID {
						action = "discovery.target_changed"
						continue
					}
					e = r.Audit.Record(ctx, tx, id.TenantID, id.UserID, "discovery.target_changed", "remote_target", old)
				}
				if e == nil {
					e = r.Audit.Record(ctx, tx, id.TenantID, id.UserID, action, "remote_target", t.ID)
				}
				return t, e
			})
		})},
		// C51.03 шаг 2: сертификат CA домена для WinRM-целей с проверкой «CA домена» (один на организацию)
		"GET /api/v1/discovery/winrm-ca": {"sources:admin", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if req.URL.RawQuery != "" {
				access.APIError(w, 400, "INVALID_QUERY")
				return
			}
			r.discoveryDo(w, req, http.StatusOK, "sources:admin", func(ctx context.Context, tx pgx.Tx, id accessport.Identity) (any, error) {
				return src51.WinRMTrust(ctx, tx, id.TenantID)
			})
		})},
		"PUT /api/v1/discovery/winrm-ca": {"sources:admin", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			var body struct {
				Revision string  `json:"revision"`
				CAPEM    *string `json:"ca_pem"`
			}
			if !readOperationBody(w, req, &body) {
				return
			}
			r.discoveryDo(w, req, http.StatusOK, "sources:admin", func(ctx context.Context, tx pgx.Tx, id accessport.Identity) (any, error) {
				t, e := src51.SetWinRMTrust(ctx, tx, id.TenantID, id.UserID, body.Revision, body.CAPEM)
				if e == nil {
					action := "discovery.winrm_ca_changed"
					if body.CAPEM == nil {
						action = "discovery.winrm_ca_removed"
					}
					e = r.Audit.Record(ctx, tx, id.TenantID, id.UserID, action, "winrm_trust", id.TenantID)
				}
				return t, e
			})
		})},
		// стенд №12, дефект 5: внеочередной сбор цели (администратор и оператор, как запуск обследования)
		"POST /api/v1/discovery/targets/{target_id}/collect": {"jobs:write", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			var body struct{}
			if !readOperationBody(w, req, &body) {
				return
			}
			r.discoveryDo(w, req, http.StatusAccepted, "jobs:write", func(ctx context.Context, tx pgx.Tx, id accessport.Identity) (any, error) {
				t, e := src51.RequestCollect(ctx, tx, id.TenantID, req.PathValue("target_id"))
				if e == nil {
					e = r.Audit.Record(ctx, tx, id.TenantID, id.UserID, "discovery.target_collect_requested", "remote_target", t.ID)
				}
				return t, e
			})
		})},
		// 16.12: удаление цели сбора из центра (ревизия — в запросе, как у PATCH); журнал — discovery.target_deleted
		"DELETE /api/v1/discovery/targets/{target_id}": {"sources:admin", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			revision := req.URL.Query().Get("revision")
			if revision == "" {
				access.APIError(w, 400, "INVALID_REQUEST")
				return
			}
			r.discoveryDo(w, req, http.StatusOK, "sources:admin", func(ctx context.Context, tx pgx.Tx, id accessport.Identity) (any, error) {
				t, excluded, e := src51.DeleteTarget(ctx, tx, id.TenantID, req.PathValue("target_id"), revision, id.UserID)
				if e != nil {
					return nil, e
				}
				if e = r.Audit.Record(ctx, tx, id.TenantID, id.UserID, "discovery.target_deleted", "remote_target", t.ID); e != nil {
					return nil, e
				}
				return map[string]any{"target_id": t.ID, "address": t.Address, "auto_excluded": excluded}, nil
			})
		})},
		// 16.12: удаление источника (агент, коллектор, автономный) из центра; журнал — source.removed
		"DELETE /api/v1/sources/{source_id}": {"sources:admin", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if req.URL.RawQuery != "" {
				access.APIError(w, 400, "INVALID_QUERY")
				return
			}
			r.discoveryDo(w, req, http.StatusOK, "sources:admin", func(ctx context.Context, tx pgx.Tx, id accessport.Identity) (any, error) {
				src := req.PathValue("source_id")
				kind, targets, e := src51.RemoveSource(ctx, tx, id.TenantID, src, id.UserID)
				if e != nil {
					return nil, e
				}
				if e = r.Audit.Record(ctx, tx, id.TenantID, id.UserID, "source.removed", "source", src); e != nil {
					return nil, e
				}
				return map[string]any{"source_id": src, "source_kind": kind, "targets_deleted": targets}, nil
			})
		})},
		"PATCH /api/v1/discovery/targets/{target_id}": {"sources:admin", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			var body struct {
				Revision     string  `json:"revision"`
				Disabled     *bool   `json:"disabled"`
				CredentialID *string `json:"credential_id,omitempty"`
				ResetHostKey bool    `json:"reset_host_key,omitempty"`
				ResetTLSCert bool    `json:"reset_tls_cert,omitempty"` // WinRM: забыть сертификат, запомненный при первом подключении
			}
			if !readOperationBody(w, req, &body) {
				return
			}
			r.discoveryDo(w, req, http.StatusOK, "sources:admin", func(ctx context.Context, tx pgx.Tx, id accessport.Identity) (any, error) {
				if body.CredentialID != nil {
					if body.Disabled != nil || body.ResetHostKey || body.ResetTLSCert {
						return nil, domain.Invalid
					}
					t, e := src51.SetTargetCredential(ctx, tx, id.TenantID, req.PathValue("target_id"), body.Revision, *body.CredentialID)
					if e == nil {
						e = r.Audit.Record(ctx, tx, id.TenantID, id.UserID, "discovery.target_credential_changed", "remote_target", t.ID)
					}
					return t, e
				}
				if body.Disabled == nil {
					return nil, domain.Invalid
				}
				t, e := src51.SetTargetState(ctx, tx, id.TenantID, req.PathValue("target_id"), body.Revision, *body.Disabled, body.ResetHostKey || body.ResetTLSCert)
				if e == nil {
					action := "discovery.target_changed"
					if body.ResetHostKey {
						action = "discovery.target_host_key_reset"
					}
					if body.ResetTLSCert {
						action = "discovery.target_tls_cert_reset"
					}
					e = r.Audit.Record(ctx, tx, id.TenantID, id.UserID, action, "remote_target", t.ID)
				}
				return t, e
			})
		})},
	}
}

// collectMachine — машинный канал целей сбора (collector по mTLS, контракт c51-discovery).
func (r *Registry) collectMachine(w http.ResponseWriter, req *http.Request) {
	m := r.Machine
	ctx, cancel := context.WithTimeout(req.Context(), 20*time.Second)
	defer cancel()
	if req.TLS == nil || len(req.TLS.VerifiedChains) == 0 || len(req.TLS.PeerCertificates) == 0 {
		access.APIError(w, 401, "AUTHENTICATION_REQUIRED")
		return
	}
	if kind, _, e := mime.ParseMediaType(req.Header.Get("Content-Type")); e != nil || kind != "application/json" || req.URL.RawQuery != "" {
		access.APIError(w, 400, "INVALID_JSON")
		return
	}
	raw, e := io.ReadAll(http.MaxBytesReader(w, req.Body, 64<<10))
	if e != nil {
		access.APIError(w, 413, "PAYLOAD_TOO_LARGE")
		return
	}
	if m == nil || m.Sources == nil || m.Sources.Pool == nil {
		access.APIError(w, 503, "TEMPORARILY_UNAVAILABLE")
		return
	}
	fp := pki.Fingerprint(req.TLS.PeerCertificates[0])
	target := req.PathValue("target_id")
	switch {
	case req.URL.Path == "/api/v1/machine/collect-targets":
		items, e := m.Sources.CollectTargets(ctx, fp)
		if e != nil {
			m.fail(w, e)
			return
		}
		registryJSON(w, map[string]any{"items": items})
	case strings.HasSuffix(req.URL.Path, "/grant"):
		var body sources.TargetGrantRequest
		if sources.Strict(raw, &body) != nil {
			access.APIError(w, 400, "INVALID_JSON")
			return
		}
		grant, e := m.Sources.TargetGrant(ctx, fp, target, body)
		if e != nil {
			m.fail(w, e)
			return
		}
		registryJSON(w, grant)
	case strings.HasSuffix(req.URL.Path, "/secret"):
		if string(raw) != "{}" {
			access.APIError(w, 400, "INVALID_JSON")
			return
		}
		tenant, source, kind, username, credential, e := m.Sources.TargetForSecret(ctx, fp, target)
		if e != nil {
			m.fail(w, e)
			return
		}
		if r.Secrets == nil {
			access.APIError(w, 503, "TEMPORARILY_UNAVAILABLE")
			return
		}
		stored, ok, e := r.Secrets.Get(ctx, tenant, sources.CredentialSecretKey(credential))
		if e != nil || !ok {
			access.APIError(w, 503, "TEMPORARILY_UNAVAILABLE")
			return
		}
		var secret CollectSecret
		if json.Unmarshal(stored, &secret) != nil {
			access.APIError(w, 503, "TEMPORARILY_UNAVAILABLE")
			return
		}
		tx, e := r.Pool.Begin(ctx)
		if e == nil {
			e = r.Audit.Record(ctx, tx, tenant, "collector:"+source, "discovery.credential_issued", "remote_target", target)
			if e == nil {
				e = tx.Commit(ctx)
			}
			tx.Rollback(ctx)
		}
		if e != nil {
			m.fail(w, e)
			return
		}
		registryJSON(w, map[string]any{"kind": kind, "username": username, "secret": secret})
	case strings.HasSuffix(req.URL.Path, "/hostkey"), strings.HasSuffix(req.URL.Path, "/tlscert"):
		var body struct {
			HostKey string `json:"host_key_sha256,omitempty"`
			Cert    string `json:"tls_cert_sha256,omitempty"`
		}
		if sources.Strict(raw, &body) != nil {
			access.APIError(w, 400, "INVALID_JSON")
			return
		}
		pin, action := m.Sources.PinHostKey, "discovery.target_host_key_pinned"
		value := body.HostKey
		if strings.HasSuffix(req.URL.Path, "/tlscert") {
			pin, action, value = m.Sources.PinCert, "discovery.target_tls_cert_pinned", body.Cert
		}
		pinned, tenant, source, e := pin(ctx, fp, target, value)
		if e != nil {
			m.fail(w, e)
			return
		}
		if pinned {
			tx, e := r.Pool.Begin(ctx)
			if e == nil {
				if e = r.Audit.Record(ctx, tx, tenant, "collector:"+source, action, "remote_target", target); e == nil {
					e = tx.Commit(ctx)
				}
				tx.Rollback(ctx)
			}
			if e != nil {
				m.fail(w, e)
				return
			}
		}
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent)
	case strings.HasSuffix(req.URL.Path, "/report"):
		var body struct {
			OK      bool   `json:"ok"`
			Problem string `json:"problem"`
		}
		if sources.Strict(raw, &body) != nil {
			access.APIError(w, 400, "INVALID_JSON")
			return
		}
		if e = m.Sources.TargetReport(ctx, fp, target, body.OK, body.Problem); e != nil {
			m.fail(w, e)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent)
	default:
		access.APIError(w, 404, "NOT_FOUND")
	}
}
