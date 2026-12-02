package messaging

import (
	"context"
	"encoding/json"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"regexp"
	"strconv"
)

type Event struct {
	ID, Tenant, Producer, Aggregate, AssetID, Version, Type, Correlation string
	Data                                                                 map[string]string
}
type Writer struct{}

var ticketNumber = regexp.MustCompile(`^(INC|REQ|CHG|PRB)-[0-9]{4}-[0-9]{6}$`)
var ticketState = regexp.MustCompile(`^[a-z_]{1,32}$`)

func (Writer) Emit(ctx context.Context, tx pgx.Tx, event Event) error {
	if _, e := strconv.ParseUint(event.Version, 10, 64); e != nil {
		return domain.Invalid
	}

	kinds := map[string][3]string{"asset.created.v1": {"Assets", "asset", "asset_uid"}, "asset.facts_changed.v1": {"Assets", "asset", "asset_uid"}, "responsibility.assigned.v1": {"Responsibility", "asset", "asset_uid"}, "observation.recorded.v1": {"Inventory", "observation", "observation_id"}, "source.contact_updated.v1": {"Sources", "source", "source_id"}, "source.profile_updated.v1": {"Sources", "source", "source_id"},
		// W3 (C50.02): события обращений — новый контракт W3 вне C03 (decisions/C46), только для webhook
		"ticket.created.v1": {"ITSM", "ticket", "ticket_id"}, "ticket.state_changed.v1": {"ITSM", "ticket", "ticket_id"}, "ticket.assigned.v1": {"ITSM", "ticket", "ticket_id"},
		"ticket.sla_warning.v1": {"ITSM", "ticket", "ticket_id"}, "ticket.sla_breached.v1": {"ITSM", "ticket", "ticket_id"},
		// C55.02: тревоги мониторинга — вне C03, только для webhook
		"alarm.opened.v1": {"Monitoring", "alarm", "alarm_id"}, "alarm.escalated.v1": {"Monitoring", "alarm", "alarm_id"}, "alarm.closed.v1": {"Monitoring", "alarm", "alarm_id"}}
	binding, ok := kinds[event.Type]
	if !ok || binding[0] != event.Producer || binding[1] != event.Aggregate || event.Data[binding[2]] != event.AssetID || !identifier.Valid(event.Tenant) || !identifier.Valid(event.AssetID) || event.Version == "0" {
		return domain.Invalid
	}
	for key, value := range event.Data {
		switch key {
		case "asset_uid", "observation_id", "source_id", "subject_id", "ticket_id", "alarm_id":
			if !identifier.Valid(value) {
				return domain.Invalid
			}
		case "number":
			if !ticketNumber.MatchString(value) {
				return domain.Invalid
			}
		case "kind":
			if value != "incident" && value != "request" && value != "change" && value != "problem" {
				return domain.Invalid
			}
		case "state", "from":
			if !ticketState.MatchString(value) {
				return domain.Invalid
			}
		case "priority":
			if len(value) != 1 || value < "1" || value > "4" {
				return domain.Invalid
			}
		case "metric":
			if value != "response" && value != "resolution" {
				return domain.Invalid
			}
		case "severity":
			if value != "warn" && value != "crit" {
				return domain.Invalid
			}
		case "alarm_metric":
			if value != "cpu_pct" && value != "memory_pct" && value != "disk_used_pct" && value != "service_down" && value != "unreachable" {
				return domain.Invalid
			}
		case "reason_code":
			if !regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`).MatchString(value) {
				return domain.Invalid
			}
		default:
			return domain.Invalid
		}
	}
	payload, e := json.Marshal(event.Data)
	if e != nil {
		return e
	}
	if event.ID == "" {
		event.ID = identifier.New()
	}
	if event.Correlation == "" {
		event.Correlation = identifier.New()
	}
	_, e = tx.Exec(ctx, `INSERT INTO messaging.outbox_events(tenant_id,event_id,producer_module,aggregate_type,aggregate_id,aggregate_version,event_type,correlation_id,payload) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`, event.Tenant, event.ID, event.Producer, event.Aggregate, event.AssetID, event.Version, event.Type, event.Correlation, payload)
	return e
}

type Effect func(context.Context, pgx.Tx, Event) error

func ConsumeOne(ctx context.Context, pool *pgxpool.Pool, tenant, consumer string, effect Effect) (bool, error) {
	tx, e := pool.Begin(ctx)
	if e != nil {
		return false, e
	}
	defer tx.Rollback(ctx)
	if _, e = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,0))", "consumer:"+tenant+":"+consumer); e != nil {
		return false, e
	}
	var event Event
	var payload []byte
	e = tx.QueryRow(ctx, `SELECT e.event_id::text,e.tenant_id::text,e.producer_module,e.aggregate_type,e.aggregate_id::text,e.aggregate_version::text,e.event_type,e.correlation_id::text,e.payload FROM messaging.outbox_events e LEFT JOIN messaging.consumer_checkpoints c ON c.tenant_id=e.tenant_id AND c.event_id=e.event_id AND c.consumer_name=$2 WHERE e.tenant_id=$1 AND (c.state IS NULL OR (c.state='retry' AND c.lease_until<=clock_timestamp())) AND NOT EXISTS(SELECT 1 FROM messaging.outbox_events prev WHERE prev.tenant_id=e.tenant_id AND prev.aggregate_type=e.aggregate_type AND prev.aggregate_id=e.aggregate_id AND prev.aggregate_version<e.aggregate_version AND NOT EXISTS(SELECT 1 FROM messaging.consumer_checkpoints pc WHERE pc.tenant_id=prev.tenant_id AND pc.event_id=prev.event_id AND pc.consumer_name=$2 AND pc.state='applied')) ORDER BY e.aggregate_type,e.aggregate_id,e.aggregate_version LIMIT 1`, tenant, consumer).Scan(&event.ID, &event.Tenant, &event.Producer, &event.Aggregate, &event.AssetID, &event.Version, &event.Type, &event.Correlation, &payload)
	if e == pgx.ErrNoRows {
		return false, nil
	}
	if e != nil {
		return false, e
	}
	if e = json.Unmarshal(payload, &event.Data); e != nil {
		return false, e
	}
	var attempts int
	e = tx.QueryRow(ctx, `INSERT INTO messaging.consumer_checkpoints(tenant_id,consumer_name,event_id,state,attempts,lease_until) VALUES($1,$2,$3,'claimed',1,clock_timestamp()+interval '30 seconds') ON CONFLICT(tenant_id,consumer_name,event_id) DO UPDATE SET state='claimed',attempts=messaging.consumer_checkpoints.attempts+1 RETURNING attempts`, tenant, consumer, event.ID).Scan(&attempts)
	if e != nil {
		return false, e
	}
	save, e := tx.Begin(ctx)
	if e != nil {
		return false, e
	}
	failure := effect(ctx, save, event)
	if failure != nil {
		_ = save.Rollback(ctx)
		state := "retry"
		if attempts >= 5 {
			state = "dead_letter"
		}
		_, e = tx.Exec(ctx, "UPDATE messaging.consumer_checkpoints SET state=$4,lease_until=clock_timestamp()+$5*interval '1 second' WHERE tenant_id=$1 AND consumer_name=$2 AND event_id=$3", tenant, consumer, event.ID, state, attempts*2)
	} else {
		if e = save.Commit(ctx); e != nil {
			return false, e
		}
		_, e = tx.Exec(ctx, "UPDATE messaging.consumer_checkpoints SET state='applied',applied_at=clock_timestamp(),lease_until=NULL WHERE tenant_id=$1 AND consumer_name=$2 AND event_id=$3", tenant, consumer, event.ID)
	}
	if e != nil {
		return false, e
	}
	return true, tx.Commit(ctx)
}
func PendingTenants(ctx context.Context, pool *pgxpool.Pool) ([]string, error) {
	return PendingTenantsFor(ctx, pool, "registry-version")
}

// PendingTenantsFor — тенанты с событиями, ещё не применёнными потребителем consumer (C29: потребитель поиска).
func PendingTenantsFor(ctx context.Context, pool *pgxpool.Pool, consumer string) ([]string, error) {
	rows, e := pool.Query(ctx, "SELECT tenant_id::text FROM messaging.outbox_events e WHERE NOT EXISTS(SELECT 1 FROM messaging.consumer_checkpoints c WHERE c.tenant_id=e.tenant_id AND c.event_id=e.event_id AND c.consumer_name=$1 AND c.state IN ('applied','dead_letter')) GROUP BY tenant_id ORDER BY tenant_id LIMIT 100", consumer)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var id string
		if e = rows.Scan(&id); e != nil {
			return nil, e
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// ConsumeBatch — пакетный потребитель для эффектов, не зависящих от порядка версий внутри агрегата (C30.03: индекс
// поиска строит документ по текущему состоянию PostgreSQL с текущей версией). До max непримененных событий тенанта
// передаются эффекту одной пачкой; при успехе все отмечаются applied в той же транзакции, при ошибке ничего не
// отмечается (попытки не расходуются, dead letter не возникает — эффект идемпотентен и повторяется следующим проходом).
func ConsumeBatch(ctx context.Context, pool *pgxpool.Pool, tenant, consumer string, max int, effect func(context.Context, pgx.Tx, []Event) error) (int, error) {
	tx, e := pool.Begin(ctx)
	if e != nil {
		return 0, e
	}
	defer tx.Rollback(ctx)
	if _, e = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,0))", "consumer:"+tenant+":"+consumer); e != nil {
		return 0, e
	}
	rows, e := tx.Query(ctx, `SELECT e.event_id::text,e.tenant_id::text,e.producer_module,e.aggregate_type,e.aggregate_id::text,e.aggregate_version::text,e.event_type,e.correlation_id::text,e.payload
FROM messaging.outbox_events e WHERE e.tenant_id=$1 AND NOT EXISTS(SELECT 1 FROM messaging.consumer_checkpoints c WHERE c.tenant_id=e.tenant_id AND c.event_id=e.event_id AND c.consumer_name=$2 AND c.state='applied')
ORDER BY e.occurred_at,e.event_id LIMIT $3`, tenant, consumer, max)
	if e != nil {
		return 0, e
	}
	var events []Event
	for rows.Next() {
		var ev Event
		var payload []byte
		if e = rows.Scan(&ev.ID, &ev.Tenant, &ev.Producer, &ev.Aggregate, &ev.AssetID, &ev.Version, &ev.Type, &ev.Correlation, &payload); e != nil {
			rows.Close()
			return 0, e
		}
		if e = json.Unmarshal(payload, &ev.Data); e != nil {
			rows.Close()
			return 0, e
		}
		events = append(events, ev)
	}
	rows.Close()
	if e = rows.Err(); e != nil || len(events) == 0 {
		return 0, e
	}
	if e = effect(ctx, tx, events); e != nil {
		return 0, e
	}
	ids := make([]string, len(events))
	for i, ev := range events {
		ids[i] = ev.ID
	}
	if _, e = tx.Exec(ctx, `INSERT INTO messaging.consumer_checkpoints(tenant_id,consumer_name,event_id,state,attempts,applied_at) SELECT $1,$2,id,'applied',1,clock_timestamp() FROM unnest($3::uuid[]) AS id
ON CONFLICT(tenant_id,consumer_name,event_id) DO UPDATE SET state='applied',applied_at=clock_timestamp(),lease_until=NULL`, tenant, consumer, ids); e != nil {
		return 0, e
	}
	return len(events), tx.Commit(ctx)
}
