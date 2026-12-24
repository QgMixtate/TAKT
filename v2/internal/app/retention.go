package app

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/QgMixtate/surveyscan/v2/internal/modules/imports"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/responsibility"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/messaging"
)

// C36.03 (ADR decisions/C36-postgres-operations.md): очистка служебных журналов и (№87) сырых наблюдений. Аудит не удаляется.

type RetentionPolicy struct {
	EventAge, DeliveryAge time.Duration
	ObservationAge        time.Duration
	KeepSyncRuns, Batch   int
}

// Наблюдения — 30 дней и день запаса: «Сравнение» за 30 дней берёт сбор до начала суток.
var DefaultRetention = RetentionPolicy{ObservationAge: 31 * 24 * time.Hour, EventAge: 30 * 24 * time.Hour, DeliveryAge: 30 * 24 * time.Hour, KeepSyncRuns: 500, Batch: 1000}

type RetentionReport struct {
	messaging.RetentionResult
	SyncRuns, Observations int64
}

// RunRetention — один проход очистки под арендой (один процесс контура).
func (r *Registry) RunRetention(ctx context.Context, p RetentionPolicy) (RetentionReport, error) {
	var out RetentionReport
	e := r.exclusive(ctx, "retention", func(ctx context.Context) error {
		for {
			n, e := messaging.PruneOutbox(ctx, r.Pool, p.EventAge, r.Search != nil, p.Batch)
			if e != nil {
				return e
			}
			out.Events += n.Events
			out.Checkpoints += n.Checkpoints
			out.Deliveries += n.Deliveries
			if n.Events < int64(p.Batch) {
				break
			}
		}
		for {
			n, e := messaging.PruneDeliveries(ctx, r.Pool, p.DeliveryAge, p.Batch)
			if e != nil {
				return e
			}
			out.Deliveries += n
			if n < int64(p.Batch) {
				break
			}
		}
		if e := messaging.PruneLetters(ctx, r.Pool, p.DeliveryAge); e != nil {
			return e
		}
		n, e := messaging.PruneLeases(ctx, r.Pool)
		if e != nil {
			return e
		}
		out.Leases = n
		tx, e := r.Pool.Begin(ctx)
		if e != nil {
			return e
		}
		defer tx.Rollback(ctx)
		if out.SyncRuns, e = responsibility.PruneSyncRuns(ctx, tx, p.KeepSyncRuns); e != nil {
			return e
		}
		if e = tx.Commit(ctx); e != nil {
			return e
		}
		for {
			n, e := r.pruneObservations(ctx, p.ObservationAge, p.Batch)
			if e != nil {
				return e
			}
			out.Observations += n
			if n < int64(p.Batch) {
				return nil
			}
		}
	})
	return out, e
}

// pruneObservations — №87: одна пачка в своей транзакции; меньше batch — удалять больше нечего.
func (r *Registry) pruneObservations(ctx context.Context, age time.Duration, batch int) (int64, error) {
	tx, e := r.Pool.Begin(ctx)
	if e != nil {
		return 0, e
	}
	defer tx.Rollback(ctx)
	tenants, ids, e := r.Inventory.ExpiredObservations(ctx, tx, time.Now().Add(-age), batch)
	if e != nil || len(ids) == 0 {
		return 0, e
	}
	if e = r.Assets.DropLinks(ctx, tx, tenants, ids); e != nil {
		return 0, e
	}
	if e = imports.ReleaseObservations(ctx, tx, tenants, ids); e != nil {
		return 0, e
	}
	if e = r.Inventory.DropObservations(ctx, tx, tenants, ids); e != nil {
		return 0, e
	}
	return int64(len(ids)), tx.Commit(ctx)
}

// RetentionMaintain — фоновая роль worker/combined: очистка раз в час.
func (r *Registry) RetentionMaintain(ctx context.Context, log func(string)) {
	timer := time.NewTimer(5 * time.Minute)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		task, done := context.WithTimeout(ctx, 30*time.Minute)
		rep, e := r.RunRetention(task, DefaultRetention)
		done()
		switch {
		case errors.Is(e, ErrBusy):
		case e != nil:
			log("retention failed: " + e.Error())
		case rep.Events+rep.Deliveries+rep.SyncRuns+rep.Observations > 0:
			log(fmt.Sprintf("retention: events=%d checkpoints=%d deliveries=%d sync_runs=%d observations=%d", rep.Events, rep.Checkpoints, rep.Deliveries, rep.SyncRuns, rep.Observations))
		}
		timer.Reset(time.Hour)
	}
}
