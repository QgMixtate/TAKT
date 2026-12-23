package agent

import (
	"context"
	"errors"
	"net"
	"os"
	"strings"
	"time"

	"github.com/QgMixtate/surveyscan/v2/contracts"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/machineid"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/retry"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/wire"
)

// client12 — всё, что нужно циклу от клиента. Узкий интерфейс позволяет проверить логику
// цикла без сети; боевая реализация — windowsClient12 над *Client.
type client12 interface {
	Heartbeat(ctx context.Context) error
	PollProfile(ctx context.Context) (bool, error)
	renewalDue(now time.Time) bool
	Renew(ctx context.Context) error
	inventoryPreflight(ctx context.Context) error
	negotiate(ctx context.Context, own wire.InventoryOffer12) (InventoryNegotiation12, error)
	sync(ctx context.Context, n InventoryNegotiation12) (InventoryProfileSelection12, error)
	cached(own wire.InventoryOffer12) (InventoryProfileSelection12, error)
	queue(ctx context.Context, t *wire.InventoryTransport12, s Snapshot, at time.Time) error
	flush(ctx context.Context) (bool, error)
	intervals() (inventory, heartbeat, jitter int)
}

type windowsClient12 struct {
	*Client
	decoder *wire.InventoryDecoder
}

func newWindowsClient12(c *Client) (*windowsClient12, error) {
	d, e := wire.NewInventoryDecoder(c.wire, true)
	if e != nil {
		return nil, e
	}
	return &windowsClient12{Client: c, decoder: d}, nil
}
func (w *windowsClient12) negotiate(ctx context.Context, own wire.InventoryOffer12) (InventoryNegotiation12, error) {
	return w.NegotiateInventory12(ctx, own)
}
func (w *windowsClient12) sync(ctx context.Context, n InventoryNegotiation12) (InventoryProfileSelection12, error) {
	return w.SyncInventoryProfile12(ctx, n)
}
func (w *windowsClient12) cached(own wire.InventoryOffer12) (InventoryProfileSelection12, error) {
	return w.CachedInventoryProfile12(own)
}
func (w *windowsClient12) queue(ctx context.Context, t *wire.InventoryTransport12, s Snapshot, at time.Time) error {
	return w.queueSections12(ctx, t, s.Candidates, s.Sections, at)
}
func (w *windowsClient12) flush(ctx context.Context) (bool, error) {
	return w.flushProgress12(ctx, w.decoder)
}
func (w *windowsClient12) intervals() (int, int, int) {
	return w.cfg.InventorySeconds, w.cfg.HeartbeatSeconds, w.cfg.Jitter
}

// isNetworkFailure отличает недоступность сети от отказа по протоколу. Только первая
// допускает работу по последнему принятому профилю; явный отказ (нет 1.2, подпись, область)
// останавливает новые сборы, пока свежее согласование не пройдёт.
func isNetworkFailure(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrCenterUnavailable)
}

// ErrCenterUnavailable — collector ответил 503 (сам не достучался до центра): это недоступность, а не отказ протокола;
// сбор продолжается по последнему принятому профилю (как в Rust-агенте).
var ErrCenterUnavailable = errors.New("centre unavailable behind collector")

// candidatesFromSections строит кандидаты идентичности из секции identity и MachineGuid.
// Это только подсказки сопоставления: актив определяет центр, а не агент.
func candidatesFromSections(sections []contracts.Section) []contracts.Candidate {
	out := []contracts.Candidate{}
	for _, s := range sections {
		if s.Name != "identity" || len(s.Records) == 0 {
			continue
		}
		if host, ok := s.Records[0]["hostname"].(string); ok && host != "" && len(host) <= 512 {
			out = append(out, contracts.Candidate{Kind: "hostname", Namespace: "hostname.raw", Value: host})
		}
	}
	if id, e := machineid.Local(); e == nil {
		out = append(out, contracts.Candidate{Kind: "machine_uuid", Namespace: machineNamespace12(), Value: canonicalMachineUUID(id)})
	}
	return out
}

// reportDetail сообщает текст ошибки ТОЛЬКО при явном включении SURVEYSCAN_AGENT_DEBUG=1 (диагностика на стенде).
// По умолчанию наружу идут лишь фиксированные коды событий; текст ошибки может содержать адреса/пути.
func reportDetail(report func(string), where string, err error) {
	if err == nil {
		return
	}
	// ISSUES №60: этап отказа пишется всегда (без текста ошибки — в нём могут быть адреса и учётные имена),
	// чтобы разовый «inventory_failed» в журнале был объясним; полный текст — только в отладке.
	report("failed_at:" + where)
	if os.Getenv("SURVEYSCAN_AGENT_DEBUG") != "1" {
		return
	}
	text := strings.NewReplacer("\n", " ", "\r", " ").Replace(err.Error())
	if len(text) > 300 {
		text = text[:300]
	}
	report("detail:" + where + ": " + text)
}

// canonicalMachineUUID приводит 32-символьный machine id (machineid.Local возвращает его без дефисов) к
// канонической форме UUID 8-4-4-4-12: центр отвергает кандидата machine_uuid в другой форме, и всё
// наблюдение получает отказ (находка стенда V2 на Windows Server 2019).
func canonicalMachineUUID(id string) string {
	if len(id) != 32 {
		return id
	}
	return id[:8] + "-" + id[8:12] + "-" + id[12:16] + "-" + id[16:20] + "-" + id[20:]
}

// loop12Timing — периоды цикла; в бою defaultLoop12Timing, в тестах короткие.
type loop12Timing struct {
	Tick, ProfileOK, ProfileRetry, WaitingProfile time.Duration
}

// failedRetry12 — повтор сбора после неудачи (№148).
const failedRetry12 = 15 * 60 // секунд, как интервалы цикла

var defaultLoop12Timing = loop12Timing{Tick: time.Second, ProfileOK: time.Minute, ProfileRetry: 20 * time.Second, WaitingProfile: 20 * time.Second}

// runLoop12 — цикл Windows-агента: те же heartbeat/продление/профиль, что у Linux, но сбор
// разрешён только при проверенном профиле 1.2, а наблюдения идут как подписанные batch 1.2.
// Один сбор за раз вне актора; актор один присваивает последовательность и пишет очередь.
func runLoop12(ctx context.Context, cl client12, report func(string), collect func(context.Context) (Snapshot, error), own wire.InventoryOffer12, timing loop12Timing) error {
	var collection *collectionTask
	defer func() {
		if collection != nil {
			collection.cancel()
		}
	}()
	var transport *wire.InventoryTransport12
	collectionLimit := 30 * time.Second
	adopt := func(s InventoryProfileSelection12, how string) bool {
		t, e := wire.NewInventoryTransport12(s.Limits)
		if e != nil {
			transport = nil
			report("inventory_profile_unusable")
			return false
		}
		transport = t
		if secs := s.Profile.Config.CollectionSeconds; secs > 0 {
			collectionLimit = time.Duration(secs) * time.Second
		}
		report(how)
		return true
	}
	ensure := func() bool {
		task, cancel := context.WithTimeout(ctx, 8*time.Second)
		negotiated, e := cl.negotiate(task, own)
		var selected InventoryProfileSelection12
		if e == nil {
			selected, e = cl.sync(task, negotiated)
		}
		cancel()
		if e == nil {
			return adopt(selected, "inventory_profile_synced")
		}
		if !isNetworkFailure(e) {
			transport = nil
			report("inventory_profile_rejected")
			reportDetail(report, "profile", e)
			return false
		}
		if transport != nil {
			report("inventory_profile_offline_using_last")
			return true
		}
		if s, ce := cl.cached(own); ce == nil {
			return adopt(s, "inventory_profile_cached")
		}
		report("inventory_profile_unavailable")
		return false
	}
	if timing.Tick <= 0 {
		timing = defaultLoop12Timing
	}
	ticker := time.NewTicker(timing.Tick)
	defer ticker.Stop()
	inventoryAt, heartbeatAt, renewalAt, profileAt, inventoryProfileAt := time.Time{}, time.Time{}, time.Time{}, time.Time{}, time.Time{}
	var delivery retry.Backoff
	undelivered := false
	for {
		if ctx.Err() != nil {
			return nil
		}
		inv, hb, jit := cl.intervals()
		if collection != nil {
			select {
			case result := <-collection.done:
				collection.cancel()
				collection = nil
				if result.err != nil {
					report("inventory_failed")
					reportDetail(report, "collect", result.err)
				} else if transport == nil {
					report("inventory_failed")
					report("failed_at:no_transport")
				} else if err := cl.queue(ctx, transport, result.snapshot, result.at); err != nil {
					report("inventory_failed")
					reportDetail(report, "queue", err)
				} else {
					report("inventory_queued")
				}
				next := inv
				if result.err != nil && inv > failedRetry12 {
					// №148: неудачный сбор (отказ входа, сеть) — повтор не через весь период (у цели сбора — час), а через
					// 15 мин: исправление на узле подхватывается быстро, а частых неудачных входов (fail2ban) нет
					next = failedRetry12
				}
				inventoryAt = time.Now().Add(jitter(next, jit))
			default:
				if collection.ctx.Err() != nil && !collection.reported {
					report("inventory_collection_deadline")
					collection.reported = true
				}
			}
		}
		now := time.Now()
		if !now.Before(profileAt) {
			task, cancel := context.WithTimeout(ctx, 3*time.Second)
			changed, err := cl.PollProfile(task)
			cancel()
			if err != nil {
				report("profile_unavailable_cached_or_local")
				reportDetail(report, "poll_profile_1_0", err)
			} else if changed {
				report("profile_applied")
			}
			profileAt = time.Now().Add(20 * time.Second)
		}
		if !now.Before(inventoryProfileAt) {
			if ensure() {
				inventoryProfileAt = time.Now().Add(timing.ProfileOK)
			} else {
				inventoryProfileAt = time.Now().Add(timing.ProfileRetry)
			}
		}
		if !now.Before(renewalAt) && cl.renewalDue(now) {
			if err := cl.Renew(ctx); err != nil {
				report("renewal_pending")
			} else {
				report("renewal_checked")
			}
			renewalAt = time.Now().Add(time.Minute)
		}
		if !now.Before(heartbeatAt) {
			if err := cl.Heartbeat(ctx); err != nil {
				report("heartbeat_failed")
				reportDetail(report, "heartbeat", err)
			} else {
				report("heartbeat_accepted")
			}
			heartbeatAt = time.Now().Add(jitter(hb, jit))
		}
		if collection == nil && !now.Before(inventoryAt) {
			if transport == nil {
				report("inventory_waiting_profile")
				inventoryAt = time.Now().Add(timing.WaitingProfile)
			} else if err := cl.inventoryPreflight(ctx); err != nil {
				report("inventory_failed")
				reportDetail(report, "preflight", err)
				inventoryAt = time.Now().Add(jitter(inv, jit))
			} else {
				collection = startCollection(ctx, collect, collectionLimit)
			}
		}
		if delivery.Ready(time.Now()) {
			if progress, err := cl.flush(ctx); err != nil {
				if progress {
					delivery.Reset()
				} else {
					delivery.Failed(time.Now())
				}
				undelivered = true
				report("delivery_pending")
				reportDetail(report, "flush", err)
			} else {
				delivery.Reset()
				if undelivered {
					undelivered = false
					report("delivery_done")
				}
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}
