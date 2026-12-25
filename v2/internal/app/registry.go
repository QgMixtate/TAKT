package app

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"github.com/QgMixtate/surveyscan/v2/contracts"
	"github.com/QgMixtate/surveyscan/v2/internal/agentinstall"
	"github.com/QgMixtate/surveyscan/v2/internal/installers"
	accessmod "github.com/QgMixtate/surveyscan/v2/internal/modules/access"
	access "github.com/QgMixtate/surveyscan/v2/internal/modules/access/port"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/assets"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/audit"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/cmdb"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/infra"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/inventory"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/monitoring"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/reports"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/responsibility"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/scope"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/sources"
	sourceport "github.com/QgMixtate/surveyscan/v2/internal/modules/sources/port"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/messaging"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/tsdb"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/wire"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"sync"
	"time"
)

type EventSink interface {
	Emit(context.Context, pgx.Tx, messaging.Event) error
}
type Registry struct {
	inventoryProtocol *wire.InventoryDecoder
	Machine           *MachineAPI
	Installers        *installers.Catalog   // C52.04: файлы установки выпуска (nil — выпуск не установлен или не прочитан)
	RemoteInstaller   *agentinstall.Manager // 16.12: подключения удалённой установки (nil — SSH/WinRM; в тестах — подмена)
	InstallersError   string                // причина, по которой файлы установки недоступны (код для Web)
	Pool              *pgxpool.Pool
	Auth              access.Authorizer
	Accounts          *accessmod.Service // №159: учётки входа сотрудников (администратор в «Оргструктуре»); nil — недоступно
	Sources           sourceport.Reader
	Assets            assets.Store
	Inventory         inventory.Store
	Owners            responsibility.Store
	CMDB              cmdb.Store
	Monitoring        monitoring.Store // C55.02: пороги и тревоги
	Infra             infra.Store      // C55.03: помещения, стойки, размещение
	Reports           reports.Store    // свои отчёты: шаблоны и формы Word
	Scope             scope.Store      // C58.01: площадки (№156)
	topology          topologyCache
	Metrics           *tsdb.Client   // C55.01: VictoriaMetrics (metrics_url); nil — мониторинг не настроен
	Search            *SearchClient  // C29: nil — сервис поиска не настроен (только точный запасной режим)
	Webhooks          *WebhookSender // C31.03: nil — уведомления не настроены (нет webhook_secret_file)
	Hooks             messaging.Webhooks
	Secrets           SecretStore // C31.05: секреты интеграций (OpenBao KV или приватные файлы); nil — включение из Web недоступно
	hooksMu           sync.RWMutex
	startWebhooks     func()
	dirMu             sync.Mutex
	dirCache          map[string]cachedDirectory // C31.05: синхронизации из настроек Web по ревизии
	Directory         *DirectorySync             // C31.02: nil — синхронизация оргструктуры из каталога выключена
	Audit             audit.Store
	licenses          *licenseCache // C56.03
	Events            EventSink
	Wire              *wire.Validator
}

func NewRegistry(pool *pgxpool.Pool, auth access.Authorizer) (*Registry, error) {
	v, e := wire.New()
	if e != nil {
		return nil, e
	}
	r := &Registry{Pool: pool, Auth: auth, Sources: sources.Store{}, Events: messaging.Writer{}, Wire: v, licenses: &licenseCache{m: map[string]licenseCached{}}}
	if s, ok := auth.(*accessmod.Service); ok {
		r.Accounts = s
	}
	return r, nil
}
func lockRegistry(ctx context.Context, tx pgx.Tx, tenant string) error {
	_, e := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,0))", "registry:"+tenant)
	return e
}
func (r *Registry) assetEvent(ctx context.Context, tx pgx.Tx, tenant, uid, version, kind, producer, reason, actor, correlation string, subject ...string) error {
	return r.assetEventWith(ctx, tx, tenant, uid, version, kind, producer, reason, actor, correlation, nil, subject...)
}

// assetEventWith — то же, с подробностями в истории актива (provenance); событие C03 не меняется.
func (r *Registry) assetEventWith(ctx context.Context, tx pgx.Tx, tenant, uid, version, kind, producer, reason, actor, correlation string, details map[string]any, subject ...string) error {
	if e := r.Assets.History(ctx, tx, tenant, uid, version, reason, actor, details); e != nil {
		return e
	}
	if e := r.Audit.Record(ctx, tx, tenant, actor, kind, "asset", uid); e != nil {
		return e
	}
	data := map[string]string{"asset_uid": uid, "reason_code": reason}
	if len(subject) > 0 {
		data["subject_id"] = subject[0]
	}
	return r.Events.Emit(ctx, tx, messaging.Event{Tenant: tenant, Producer: producer, Aggregate: "asset", AssetID: uid, Version: version, Type: kind, Correlation: correlation, Data: data})
}

// Ingest вызывается доверенным transport adapter после проверки его tenant/source principal.
// Origin key, generation, namespace и scope повторно проверяются внутри transaction.
func (r *Registry) Ingest(ctx context.Context, tenant, source string, raw []byte) (inventory.Result, error) {
	return r.IngestAuthorized(ctx, tenant, source, raw, nil)
}
func (r *Registry) IngestAuthorized(ctx context.Context, tenant, source string, raw []byte, authorize func(context.Context, pgx.Tx, contracts.Observation) error) (inventory.Result, error) {
	signed, o, canonical, e := r.observation(raw)
	if e != nil {
		return inventory.Result{}, e
	}
	if tenant != o.TenantID || source != o.Origin.SourceID {
		return inventory.Result{}, domain.Unauthorized
	}
	tx, e := r.Pool.Begin(ctx)
	if e != nil {
		return inventory.Result{}, e
	}
	defer tx.Rollback(ctx)
	if e = lockRegistry(ctx, tx, tenant); e != nil {
		return inventory.Result{}, e
	}
	if authorize != nil {
		if e = authorize(ctx, tx, o); e != nil {
			return inventory.Result{}, e
		}
	}
	trust, e := r.Sources.Trust(ctx, tx, o, signed.KeyID)
	if e != nil {
		return inventory.Result{}, e
	}
	digest := sha256.Sum256(canonical)
	signature, e := base64.RawURLEncoding.DecodeString(signed.Signature)
	if e != nil || hex.EncodeToString(digest[:]) != signed.Digest || !ed25519.Verify(trust.PublicKey, append([]byte("SURVEYSCAN-OBSERVATION-V1\n"), canonical...), signature) {
		return inventory.Result{}, domain.Invalid
	}
	if result, exists, e := r.Inventory.Duplicate(ctx, tx, o, signed.Digest); e != nil || exists {
		return result, e
	}
	resolved, e := r.Assets.Resolve(ctx, tx, o, func() error { return r.assetLimit(ctx, tx, tenant) })
	if e != nil {
		return inventory.Result{}, e
	}
	if e = r.Inventory.Record(ctx, tx, o, signed, canonical, signature, resolved.RecordKey, trust.Priority); e != nil {
		return inventory.Result{}, e
	}
	result := inventory.Result{ObservationID: o.ID, Disposition: "recorded_pending_resolution", Reason: resolved.Reason}
	if !resolved.Pending {
		result.AssetID = &resolved.AssetID
		result.Disposition = "applied"
		result.Reason = "SOURCE_MAPPING"
		if resolved.Created {
			subject, e := r.Owners.Assign(ctx, tx, tenant, resolved.AssetID, o.Scope.SiteID)
			if e != nil {
				return result, e
			}
			if e = r.assetEvent(ctx, tx, tenant, resolved.AssetID, "1", "asset.created.v1", "Assets", "SOURCE_MAPPING", source, o.ID); e != nil {
				return result, e
			}
			version, e := r.Assets.Bump(ctx, tx, tenant, resolved.AssetID)
			if e != nil {
				return result, e
			}
			if e = r.assetEvent(ctx, tx, tenant, resolved.AssetID, version, "responsibility.assigned.v1", "Responsibility", "SITE_FALLBACK", source, o.ID, subject); e != nil {
				return result, e
			}
		}
		if resolved.AutoMatched {
			// C25.01 вариант Б: аудит и история актива — авто-привязка обратима разделением (C25.03)
			result.Reason = resolved.Reason
			version, e := r.Assets.Bump(ctx, tx, tenant, resolved.AssetID)
			if e != nil {
				return result, e
			}
			if e = r.assetEvent(ctx, tx, tenant, resolved.AssetID, version, "asset.facts_changed.v1", "Assets", resolved.Reason, source, o.ID); e != nil {
				return result, e
			}
		}
		if resolved.Renamed {
			version, e := r.Assets.Bump(ctx, tx, tenant, resolved.AssetID)
			if e != nil {
				return result, e
			}
			if e = r.assetEventWith(ctx, tx, tenant, resolved.AssetID, version, "asset.facts_changed.v1", "Assets", "HOSTNAME_CHANGED", source, o.ID, map[string]any{"from": resolved.RenamedFrom, "to": resolved.RenamedTo, "source_id": source}); e != nil {
				return result, e
			}
		}
		link, e := r.Assets.Link(ctx, tx, o, resolved.AssetID)
		if e != nil {
			return result, e
		}
		var changed bool
		if o.Version.Minor == 2 {
			changed, e = r.Inventory.ProjectPartial12(ctx, tx, o, resolved.AssetID, link, resolved.RecordKey, trust.Priority)
		} else {
			changed, e = r.Inventory.Project(ctx, tx, o, resolved.AssetID, link, resolved.RecordKey, trust.Priority)
		}
		if e != nil {
			return result, e
		}
		if changed {
			version, e := r.Assets.Bump(ctx, tx, tenant, resolved.AssetID)
			if e != nil {
				return result, e
			}
			if e = r.assetEvent(ctx, tx, tenant, resolved.AssetID, version, "asset.facts_changed.v1", "Assets", "INVENTORY_PROJECTED", source, o.ID); e != nil {
				return result, e
			}
		}
	}
	if e = r.Sources.RecordSuccess(ctx, tx, o); e != nil {
		return result, e
	}
	if e = r.Inventory.Result(ctx, tx, tenant, result); e != nil {
		return result, e
	}
	if e = r.Audit.Record(ctx, tx, tenant, source, "observation.recorded.v1", "observation", o.ID); e != nil {
		return result, e
	}
	data := map[string]string{"observation_id": o.ID, "source_id": source, "reason_code": result.Reason}
	if result.AssetID != nil {
		data["asset_uid"] = *result.AssetID
	}
	if e = r.Events.Emit(ctx, tx, messaging.Event{Tenant: tenant, Producer: "Inventory", Aggregate: "observation", AssetID: o.ID, Version: "1", Type: "observation.recorded.v1", Correlation: o.ID, Data: data}); e != nil {
		return result, e
	}
	if e = tx.Commit(ctx); e != nil {
		return result, e
	}
	if result.AssetID != nil {
		// №289: приём уже зафиксирован — уход клиента по тайм-ауту не должен отменять правила и строку реестра
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		r.applyRSMRulesAfterIngest(ctx, tenant, *result.AssetID) // C54.02: правила автопривязки к хосту
		r.refreshHostAfterIngest(ctx, tenant, *result.AssetID)   // C53.04: строка плотного реестра хостов
	}
	return result, nil
}
func (r *Registry) readAsset(ctx context.Context, tx pgx.Tx, tenant, uid string) (contracts.Asset, error) {
	a, e := r.Assets.Get(ctx, tx, tenant, uid)
	if e != nil {
		return a, e
	}
	if e = r.Inventory.Enrich(ctx, tx, &a); e != nil {
		return a, e
	}
	a.Accountable, e = r.Owners.Accountable(ctx, tx, tenant, uid)
	return a, e
}

// readAssets — страница активов одним набором запросов (C30, стенд: p95 списка 402 мс при ~7 запросах на актив).
// Возвращает активы в порядке uids и версии агрегатов; у каждого актива должен быть ответственный (как в readAsset).
func (r *Registry) readAssets(ctx context.Context, tx pgx.Tx, tenant string, uids []string) ([]contracts.Asset, map[string]string, error) {
	list, versions, e := r.Assets.GetMany(ctx, tx, tenant, uids)
	if e != nil || len(list) == 0 {
		return list, versions, e
	}
	ptrs := make([]*contracts.Asset, len(list))
	for i := range list {
		ptrs[i] = &list[i]
	}
	if e = r.Inventory.EnrichMany(ctx, tx, ptrs); e != nil {
		return nil, nil, e
	}
	owners, e := r.Owners.AccountableMany(ctx, tx, tenant, uids)
	if e != nil {
		return nil, nil, e
	}
	for i := range list {
		owner, ok := owners[list[i].UID]
		if !ok {
			return nil, nil, pgx.ErrNoRows // как readAsset: актив без ответственного — нарушение инварианта
		}
		list[i].Accountable = owner
	}
	return list, versions, nil
}
func (r *Registry) Get(ctx context.Context, id access.Identity, uid string) (contracts.Asset, error) {
	tx, e := r.Pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	if e != nil {
		return contracts.Asset{}, e
	}
	defer tx.Rollback(ctx)
	if _, e = r.Auth.Authorize(ctx, tx, id.CredentialID, id.TenantID, "assets:read"); e != nil {
		return contracts.Asset{}, e
	}
	a, e := r.readAsset(ctx, tx, id.TenantID, uid)
	if e != nil {
		return a, e
	}
	return a, tx.Commit(ctx)
}
func (r *Registry) List(ctx context.Context, id access.Identity, after string, limit int) (contracts.AssetPage, error) {
	page := contracts.AssetPage{Items: []contracts.Asset{}}
	if limit < 1 || limit > 200 {
		return page, domain.Invalid
	}
	tx, e := r.Pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	if e != nil {
		return page, e
	}
	defer tx.Rollback(ctx)
	if _, e = r.Auth.Authorize(ctx, tx, id.CredentialID, id.TenantID, "assets:read"); e != nil {
		return page, e
	}
	ids, e := r.Assets.IDs(ctx, tx, id.TenantID, after, limit+1)
	if e != nil {
		return page, e
	}
	if len(ids) > limit {
		ids = ids[:limit]
		last := ids[len(ids)-1]
		cursor, _ := json.Marshal([]string{id.TenantID, last})
		token := base64.RawURLEncoding.EncodeToString(cursor)
		page.NextCursor = &token
	}
	if page.Items, _, e = r.readAssets(ctx, tx, id.TenantID, ids); e != nil {
		return page, e
	}
	return page, tx.Commit(ctx)
}
func (r *Registry) Patch(ctx context.Context, id access.Identity, uid, revision string, p contracts.BusinessPatch) (contracts.Asset, error) {
	raw, validationErr := json.Marshal(p)
	if validationErr != nil {
		return contracts.Asset{}, domain.Invalid
	}
	if validationErr = r.Wire.Validate("BusinessPatch", raw); validationErr != nil {
		return contracts.Asset{}, validationErr
	}
	tx, e := r.Pool.Begin(ctx)
	if e != nil {
		return contracts.Asset{}, e
	}
	defer tx.Rollback(ctx)
	if _, e = r.Auth.Authorize(ctx, tx, id.CredentialID, id.TenantID, "assets:write"); e != nil {
		return contracts.Asset{}, e
	}
	if e = lockRegistry(ctx, tx, id.TenantID); e != nil {
		return contracts.Asset{}, e
	}
	if _, e = r.Assets.Get(ctx, tx, id.TenantID, uid); e != nil {
		return contracts.Asset{}, e
	}
	if e = r.Assets.Patch(ctx, tx, id.TenantID, uid, revision, p); e != nil {
		return contracts.Asset{}, e
	}
	v, e := r.Assets.Bump(ctx, tx, id.TenantID, uid)
	if e != nil {
		return contracts.Asset{}, e
	}
	if e = r.assetEvent(ctx, tx, id.TenantID, uid, v, "asset.facts_changed.v1", "Assets", "BUSINESS_FIELDS_CHANGED", id.UserID, ""); e != nil {
		return contracts.Asset{}, e
	}
	a, e := r.readAsset(ctx, tx, id.TenantID, uid)
	if e != nil {
		return a, e
	}
	return a, tx.Commit(ctx)
}
func (r *Registry) ConsumeOne(ctx context.Context, tenant string) (bool, error) {
	return messaging.ConsumeOne(ctx, r.Pool, tenant, "registry-version", func(ctx context.Context, tx pgx.Tx, event messaging.Event) error {
		if event.Aggregate != "asset" {
			return nil
		}
		return r.Assets.ApplyEvent(ctx, tx, tenant, event.AssetID, event.Version)
	})
}
