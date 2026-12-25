package assets

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/QgMixtate/surveyscan/v2/contracts"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
	"github.com/jackc/pgx/v5"
	"net"
	"net/netip"
	"sort"
	"strings"
)

type Store struct{}
type Resolution struct {
	RecordKey        string
	AssetID          string
	Created, Pending bool
	Reason           string
	// AutoMatched — запись привязана к существующему активу по единственному надёжному сильному
	// идентификатору (C25.01, вариант Б); вызывающий фиксирует аудит и историю актива.
	AutoMatched bool
	// Renamed — запись прислала другое имя хоста: прежний идентификатор hostname закрыт (valid_to), вызывающий
	// фиксирует HOSTNAME_CHANGED в истории актива (стенд №18: «старое имя не закрыто, истории смены нет»).
	Renamed bool
	// RenamedFrom/RenamedTo — прежние и новые имена (№57: «было → стало» в истории актива)
	RenamedFrom, RenamedTo []string
}

// strongKind — сильные идентификаторы (C25.01 §1). IP/MAC/hostname — слабые и никогда не склеивают.
func strongKind(kind string) bool {
	return kind == "machine_uuid" || kind == "bios_uuid" || kind == "serial"
}

// placeholder — известные заглушки сильных идентификаторов (C25.01 §2): для авто-сведения не используются.
func placeholder(c contracts.Candidate) bool {
	v := strings.ToLower(strings.TrimSpace(c.Value))
	switch c.Kind {
	case "serial":
		switch v {
		case "", "0", "00000000", "none", "n/a", "na", "null", "default string", "to be filled by o.e.m.", "to be filled by oem", "system serial number", "not specified", "not applicable", "123456789", "0123456789", "chassis serial number", "invalid":
			return true
		}
		return len(strings.Trim(v, "0")) == 0
	case "bios_uuid", "machine_uuid":
		switch v {
		case "00000000-0000-0000-0000-000000000000", "ffffffff-ffff-ffff-ffff-ffffffffffff", "03000200-0400-0500-0006-000700080009":
			return true
		}
	}
	return false
}

// virtualNIC — интерфейсы, MAC которых не отличает машину: мосты контейнеров и ВМ, туннели, пары veth.
func virtualNIC(name string) bool {
	for _, p := range []string{"docker", "veth", "br-", "virbr", "vnet", "cni", "flannel", "cali", "vxlan", "tun", "tap", "kube-", "lxc", "podman", "wg", "zt"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return name == "lo"
}

// nicMACs — MAC сетевых карт записи (№234): кандидаты «mac» и раздел network; без нулевых, групповых, MAC мостов
// контейнеров (02:42:…) и виртуальных интерфейсов. Отсортированы, без повторов.
func nicMACs(o contracts.Observation) []string {
	set := map[string]bool{}
	add := func(v string) {
		a, e := net.ParseMAC(strings.TrimSpace(v))
		if e != nil || len(a) != 6 || a[0]&1 == 1 || a[0] == 2 && a[1] == 0x42 || a.String() == "00:00:00:00:00:00" {
			return
		}
		set[a.String()] = true
	}
	for _, c := range o.Candidates {
		if c.Kind == "mac" {
			add(c.Value)
		}
	}
	for _, s := range o.Sections {
		if s.Name != "network" {
			continue
		}
		for _, r := range s.Records {
			name, _ := r["name"].(string)
			if m, ok := r["mac"].(string); ok && !virtualNIC(strings.ToLower(name)) {
				add(m)
			}
		}
	}
	out := make([]string, 0, len(set))
	for m := range set {
		out = append(out, m)
	}
	sort.Strings(out)
	return out
}

// discoveredPrefix — записи узлов, взятых в учёт обнаружением (sources.TakeLocalPrefix; модули не импортируют друг друга).
const discoveredPrefix = "discovered:"

// nicIPv4 — адреса IPv4 сетевых карт записи без петли, link-local и виртуальных интерфейсов.
func nicIPv4(o contracts.Observation) []string {
	out := []string{}
	for _, s := range o.Sections {
		if s.Name != "network" {
			continue
		}
		for _, r := range s.Records {
			name, _ := r["name"].(string)
			list, _ := r["addresses"].([]any)
			if virtualNIC(strings.ToLower(name)) {
				continue
			}
			for _, x := range list {
				m, _ := x.(map[string]any)
				v, _ := m["ip"].(string)
				if a, e := netip.ParseAddr(v); e == nil && a.Is4() && !a.IsLoopback() && !a.IsLinkLocalUnicast() {
					out = append(out, a.String())
				}
			}
		}
	}
	return out
}

// networkComplete — в наблюдении полный раздел network: по нему можно закрывать пропавшие MAC.
func networkComplete(o contracts.Observation) bool {
	for _, s := range o.Sections {
		if s.Name == "network" && s.Complete && s.Status != "failed" {
			return true
		}
	}
	return false
}

func Normalize(c contracts.Candidate) (contracts.Candidate, error) {
	c.Value = strings.TrimSpace(c.Value)
	if c.Value == "" {
		return c, domain.Invalid
	}
	switch c.Kind {
	case "hostname":
		c.Value = strings.ToLower(strings.TrimSuffix(c.Value, "."))
	case "machine_uuid", "bios_uuid":
		if !identifier.Valid(c.Value) {
			return c, domain.Invalid
		}
		c.Value = strings.ToLower(c.Value)
	case "ipv4", "ipv6":
		a, e := netip.ParseAddr(c.Value)
		if e != nil || c.Kind == "ipv4" && !a.Is4() || c.Kind == "ipv6" && !a.Is6() {
			return c, domain.Invalid
		}
		c.Value = a.String()
	case "mac":
		a, e := net.ParseMAC(c.Value)
		if e != nil || len(a) != 6 {
			return c, domain.Invalid
		}
		c.Value = a.String()
	case "serial":
	default:
		return c, domain.Invalid
	}
	return c, nil
}

// allowNew — лицензия (C56.03): nil — можно создать новый актив; domain.LicenseLimit — запись ждёт места в лимите.
func (Store) Resolve(ctx context.Context, tx pgx.Tx, o contracts.Observation, allowNew func() error) (Resolution, error) {
	var result Resolution
	var uid *string
	var state string
	e := tx.QueryRow(ctx, "SELECT source_record_key::text,asset_uid::text,resolution_state FROM assets.source_records WHERE tenant_id=$1 AND source_id=$2 AND namespace=$3 AND source_local_id=$4 FOR UPDATE", o.TenantID, o.Origin.SourceID, o.Record.Namespace, o.Record.LocalID).Scan(&result.RecordKey, &uid, &state)
	fresh := errors.Is(e, pgx.ErrNoRows)
	if e != nil && !fresh {
		return result, e
	}
	if fresh {
		result.RecordKey = identifier.New()
		_, e = tx.Exec(ctx, "INSERT INTO assets.source_records(tenant_id,source_record_key,source_id,namespace,source_local_id,resolution_state) VALUES($1,$2,$3,$4,$5,'unresolved')", o.TenantID, result.RecordKey, o.Origin.SourceID, o.Record.Namespace, o.Record.LocalID)
		if e != nil {
			return result, e
		}
	}
	scopeConflict := false
	if o.Asserted != nil {
		// C25.03: утверждённый источником UID мог быть слит — сравниваем канонический
		canonical, e := Store{}.Canonical(ctx, tx, o.TenantID, *o.Asserted)
		if e != nil && !errors.Is(e, domain.NotFound) {
			return result, e
		}
		if e == nil {
			o.Asserted = &canonical
		}
	}
	if o.Asserted != nil && (uid == nil || *uid != *o.Asserted) {
		return result, domain.Unauthorized
	}
	if uid != nil {
		result.AssetID = *uid
		var scope string
		if e = tx.QueryRow(ctx, "SELECT scope_id::text FROM assets.assets WHERE tenant_id=$1 AND asset_uid=$2", o.TenantID, *uid).Scan(&scope); e != nil {
			return result, e
		}
		if scope != o.Scope.ScopeID {
			scopeConflict = true
		}
	}
	hits := map[string]bool{}
	strongHits := map[string]bool{} // активы, совпавшие по надёжному сильному идентификатору
	weakHits := map[string]bool{}   // активы, совпавшие по имени, адресу или MAC
	// C56.03: запись, ждавшая места в лимите лицензии, сопоставляется заново, как новая (а не в очередь разбора)
	waiting := false
	if !fresh && uid == nil {
		if e = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM assets.license_waiting WHERE tenant_id=$1 AND source_record_key=$2)", o.TenantID, result.RecordKey).Scan(&waiting); e != nil {
			return result, e
		}
	}
	conflict := (!fresh && uid == nil && !waiting) || scopeConflict
	normalized := []contracts.Candidate{}
	for _, candidate := range o.Candidates {
		c, e := Normalize(candidate)
		if e != nil {
			return result, e
		}
		normalized = append(normalized, c)
		rows, e := tx.Query(ctx, `SELECT DISTINCT i.asset_uid::text FROM assets.asset_identifiers i JOIN assets.assets a USING(tenant_id,asset_uid) WHERE i.tenant_id=$1 AND a.scope_id=$2 AND i.kind=$3 AND i.namespace=$4 AND i.normalized_value=$5 AND i.valid_to IS NULL ORDER BY i.asset_uid::text LIMIT 17`, o.TenantID, o.Scope.ScopeID, c.Kind, c.Namespace, c.Value)
		if e != nil {
			return result, e
		}
		for rows.Next() {
			var match string
			if e = rows.Scan(&match); e != nil {
				rows.Close()
				return result, e
			}
			hits[match] = true
			if strongKind(c.Kind) && !placeholder(c) {
				strongHits[match] = true
			} else if !strongKind(c.Kind) {
				weakHits[match] = true
			}
		}
		e = rows.Err()
		rows.Close()
		if e != nil {
			return result, e
		}
		if uid != nil && (c.Kind == "machine_uuid" || c.Kind == "bios_uuid" || c.Kind == "serial") {
			var contradiction bool
			// C25.03: записи, перенесённые на актив оператором (слияние/перепривязка), друг другу не противоречат —
			// сравнение с ними только внутри самой записи (клон или переустановка той же записи ловится по-прежнему)
			e = tx.QueryRow(ctx, `WITH moved AS (SELECT DISTINCT unnest(source_record_keys) AS k FROM assets.asset_operations WHERE tenant_id=$1 AND to_asset_uid=$2)
SELECT EXISTS(SELECT 1 FROM assets.asset_identifiers i WHERE i.tenant_id=$1 AND i.asset_uid=$2 AND i.kind=$3 AND i.namespace=$4 AND i.normalized_value<>$5 AND i.valid_to IS NULL
AND (i.source_record_key=$6 OR NOT EXISTS(SELECT 1 FROM moved WHERE k=$6 OR k=i.source_record_key)))`, o.TenantID, *uid, c.Kind, c.Namespace, c.Value, result.RecordKey).Scan(&contradiction)
			if e != nil {
				return result, e
			}
			conflict = conflict || contradiction
		}
	}
	// №234 (решение пользователя — по MAC): клон ВМ несёт тот же machine-id, но свои сетевые карты. Актив, совпавший
	// только по сильному идентификатору, у которого известны MAC и ни один не совпал с MAC записи, — другая машина:
	// совпадение не считается ни сведением, ни конфликтом.
	nics := nicMACs(o)
	if len(nics) > 0 {
		for hit := range strongHits {
			if uid != nil && hit == *uid || weakHits[hit] {
				continue
			}
			var known int
			var shared bool
			e = tx.QueryRow(ctx, "SELECT count(*),COALESCE(bool_or(normalized_value=ANY($4::text[])),false) FROM assets.asset_identifiers WHERE tenant_id=$1 AND asset_uid=$2 AND kind='mac' AND valid_to IS NULL AND source_record_key<>$3", o.TenantID, hit, result.RecordKey, nics).Scan(&known, &shared)
			if e != nil {
				return result, e
			}
			if known > 0 && !shared {
				delete(hits, hit)
				delete(strongHits, hit)
			}
		}
	}
	attach := func(asset, reason string) error {
		uid, conflict = &asset, scopeConflict
		result.AssetID, result.AutoMatched, result.Reason = asset, true, reason
		if _, e := tx.Exec(ctx, "UPDATE assets.source_records SET asset_uid=$3,resolution_state='resolved',revision=revision+1 WHERE tenant_id=$1 AND source_record_key=$2", o.TenantID, result.RecordKey, asset); e != nil {
			return e
		}
		// прежние открытые конфликты этой записи закрываются (история остаётся)
		_, e := tx.Exec(ctx, "UPDATE assets.reconciliation_conflicts SET state='resolved',revision=revision+1 WHERE tenant_id=$1 AND source_record_key=$2 AND state='open'", o.TenantID, result.RecordKey)
		return e
	}
	// №266: карточка, заведённая обнаружением («discovered:<сегмент>:<адрес>»), — это узел по адресу, без своей
	// личности. Первый настоящий сбор с этим адресом (агент, SSH, WinRM) дополняет её, а не создаёт дубль. MAC, если
	// известен обоим, должен совпасть: иначе адрес перешёл к другой машине.
	if uid == nil && o.Asserted == nil && !scopeConflict && len(strongHits) == 0 && !strings.HasPrefix(o.Record.LocalID, discoveredPrefix) {
		if ips := nicIPv4(o); len(ips) > 0 {
			var found string
			e = tx.QueryRow(ctx, `SELECT a.asset_uid::text FROM assets.assets a WHERE a.tenant_id=$1 AND a.scope_id=$2 AND a.merged_into IS NULL AND a.retired_at IS NULL
AND a.asset_uid IN (SELECT i.asset_uid FROM assets.asset_identifiers i WHERE i.tenant_id=$1 AND i.kind='ipv4' AND i.namespace='site:'||$3 AND i.normalized_value=ANY($4::text[]) AND i.valid_to IS NULL)
AND NOT EXISTS(SELECT 1 FROM assets.source_records r WHERE r.tenant_id=$1 AND r.asset_uid=a.asset_uid AND NOT starts_with(r.source_local_id,$5))
AND NOT EXISTS(SELECT 1 FROM assets.asset_identifiers m WHERE m.tenant_id=$1 AND m.asset_uid=a.asset_uid AND m.kind='mac' AND m.valid_to IS NULL
 HAVING count(*)>0 AND NOT bool_or(m.normalized_value=ANY($6::text[])))
ORDER BY a.created_at,a.asset_uid LIMIT 1`, o.TenantID, o.Scope.ScopeID, o.Scope.SiteID, ips, discoveredPrefix, nics).Scan(&found)
			if e != nil && !errors.Is(e, pgx.ErrNoRows) {
				return result, e
			}
			only := e == nil
			for hit := range hits {
				only = only && hit == found
			}
			if only {
				if e = attach(found, "AUTO_DISCOVERED_MATCH"); e != nil {
					return result, e
				}
			}
		}
	}
	// C25.01 вариант Б: запись без актива (новая или прежде ушедшая в конфликт) привязывается к существующему активу,
	// если ровно один актив совпал по надёжному сильному идентификатору, все прочие совпадения указывают на него же,
	// нет утверждения asserted_asset_uid, конфликта scope и противоречащего сильного идентификатора того же вида.
	if uid == nil && o.Asserted == nil && !scopeConflict && len(strongHits) == 1 {
		var candidate string
		for id := range strongHits {
			candidate = id
		}
		auto := true
		for hit := range hits {
			auto = auto && hit == candidate
		}
		if auto {
			// две разные записи ОДНОГО источника с одним сильным ID — признак клона, не авто-сведение (C06)
			var sameSource bool
			e = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM assets.source_records WHERE tenant_id=$1 AND source_id=$2 AND asset_uid=$3 AND source_record_key<>$4)", o.TenantID, o.Origin.SourceID, candidate, result.RecordKey).Scan(&sameSource)
			if e != nil {
				return result, e
			}
			auto = !sameSource
		}
		for _, c := range normalized {
			if !auto || !strongKind(c.Kind) {
				continue
			}
			var contradiction bool
			e = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM assets.asset_identifiers WHERE tenant_id=$1 AND asset_uid=$2 AND kind=$3 AND namespace=$4 AND normalized_value<>$5 AND valid_to IS NULL)", o.TenantID, candidate, c.Kind, c.Namespace, c.Value).Scan(&contradiction)
			if e != nil {
				return result, e
			}
			auto = !contradiction
		}
		// Замечание пилота №7 (C34): ВМ, развёрнутые из одного образа, несут одинаковый machine-id — сильный ID совпал, а
		// имя хоста у актива другое. Это признак клона, а не того же устройства: не сводим молча, запись — в очередь
		// разбора (оператор разделяет или подтверждает). Сравнение — в пределах одного пространства имён.
		for _, c := range normalized {
			if !auto || c.Kind != "hostname" {
				continue
			}
			var renamed bool
			e = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM assets.asset_identifiers WHERE tenant_id=$1 AND asset_uid=$2 AND kind='hostname' AND namespace=$3 AND normalized_value<>$4 AND valid_to IS NULL)", o.TenantID, candidate, c.Namespace, c.Value).Scan(&renamed)
			if e != nil {
				return result, e
			}
			auto = !renamed
		}
		if auto {
			if e = attach(candidate, "AUTO_STRONG_MATCH"); e != nil {
				return result, e
			}
		}
	}
	// C25.03 (стенд R-027): активы, разделённые оператором, — его решение «это разные активы». Совпадение записи,
	// уже сопоставленной с одним из них, с идентификатором другого (общий machine_uuid после разделения записей
	// одной машины) — не конфликт: иначе каждое наблюдение обеих записей уходило бы в очередь и не применялось.
	separated := map[string]bool{}
	if uid != nil && len(hits) > 0 {
		rows, e := tx.Query(ctx, `SELECT CASE WHEN from_asset_uid=$2 THEN to_asset_uid ELSE from_asset_uid END::text FROM assets.asset_operations
WHERE tenant_id=$1 AND kind='split' AND (from_asset_uid=$2 OR to_asset_uid=$2)`, o.TenantID, *uid)
		if e != nil {
			return result, e
		}
		for rows.Next() {
			var other string
			if e = rows.Scan(&other); e != nil {
				rows.Close()
				return result, e
			}
			separated[other] = true
		}
		rows.Close()
		if e = rows.Err(); e != nil {
			return result, e
		}
	}
	for hit := range hits {
		if uid == nil || hit != *uid && !separated[hit] {
			conflict = true
		}
	}
	if o.Asserted != nil && (uid == nil || *o.Asserted != *uid) {
		conflict = true
	}
	if conflict {
		result.Pending = true
		result.Reason = "IDENTITY_CONFLICT"
		candidates := []string{}
		for hit := range hits {
			candidates = append(candidates, hit)
		}
		sort.Strings(candidates)
		if len(candidates) > 16 {
			candidates = candidates[:16]
		}
		if len(candidates) == 0 && uid != nil {
			candidates = append(candidates, *uid)
		}
		// Одна открытая запись конфликта на запись источника: новые наблюдения обновляют кандидатов, а не плодят строки
		// (стенд R-027: 2188 открытых конфликтов на две записи за сутки).
		// Ревизия растёт только при изменении кандидатов/причины: иначе каждое наблюдение (раз в минуту) делало бы
		// устаревшей ревизию, открытую оператором в очереди, и разбор получал бы 409.
		tag, e := tx.Exec(ctx, "UPDATE assets.reconciliation_conflicts SET candidate_asset_uids=$3,reason_code=$4,revision=CASE WHEN candidate_asset_uids IS DISTINCT FROM $3::uuid[] OR reason_code<>$4 THEN revision+1 ELSE revision END WHERE tenant_id=$1 AND source_record_key=$2 AND state='open'", o.TenantID, result.RecordKey, candidates, result.Reason)
		if e != nil {
			return result, e
		}
		if tag.RowsAffected() == 0 {
			// R-027 (решение 4А): «Отложить» держится, пока не изменятся кандидаты или причина — повтор того же
			// конфликта от следующего наблюдения не возвращает его в очередь (наблюдение остаётся ожидающим).
			// Сравнение — с любым отложенным конфликтом записи с теми же кандидатами и причиной.
			_, e = tx.Exec(ctx, `INSERT INTO assets.reconciliation_conflicts(tenant_id,conflict_id,source_record_key,candidate_asset_uids,reason_code,state)
SELECT $1,$2,$3,$4,$5,'open' WHERE NOT EXISTS(SELECT 1 FROM assets.reconciliation_conflicts d
 WHERE d.tenant_id=$1 AND d.source_record_key=$3 AND d.state='dismissed' AND d.candidate_asset_uids=$4::uuid[] AND d.reason_code=$5)`, o.TenantID, identifier.New(), result.RecordKey, candidates, result.Reason)
			if e != nil {
				return result, e
			}
		}
		if uid == nil {
			_, e = tx.Exec(ctx, "UPDATE assets.source_records SET resolution_state='conflict',revision=revision+1 WHERE tenant_id=$1 AND source_record_key=$2", o.TenantID, result.RecordKey)
		}
		result.AssetID = ""
		return result, e
	}
	if uid == nil {
		if e = allowNew(); errors.Is(e, domain.LicenseLimit) {
			result.Pending = true
			result.Reason = "LICENSE_LIMIT"
			_, e = tx.Exec(ctx, "INSERT INTO assets.license_waiting(tenant_id,source_record_key) VALUES($1,$2) ON CONFLICT DO NOTHING", o.TenantID, result.RecordKey)
			return result, e
		}
		if e != nil {
			return result, e
		}
		if _, e = tx.Exec(ctx, "DELETE FROM assets.license_waiting WHERE tenant_id=$1 AND source_record_key=$2", o.TenantID, result.RecordKey); e != nil {
			return result, e
		}
		result.AssetID = identifier.New()
		result.Created = true
		_, e = tx.Exec(ctx, "INSERT INTO assets.assets(tenant_id,asset_uid,site_id,scope_id) VALUES($1,$2,$3,$4)", o.TenantID, result.AssetID, o.Scope.SiteID, o.Scope.ScopeID)
		if e != nil {
			return result, e
		}
		_, e = tx.Exec(ctx, "INSERT INTO assets.asset_business_fields(tenant_id,asset_uid) VALUES($1,$2)", o.TenantID, result.AssetID)
		if e != nil {
			return result, e
		}
		_, e = tx.Exec(ctx, "UPDATE assets.source_records SET asset_uid=$3,resolution_state='resolved',revision=revision+1 WHERE tenant_id=$1 AND source_record_key=$2", o.TenantID, result.RecordKey, result.AssetID)
		if e != nil {
			return result, e
		}
	}
	for _, c := range normalized {
		strength := "weak"
		if c.Kind == "machine_uuid" || c.Kind == "bios_uuid" || c.Kind == "serial" {
			strength = "strong"
		}
		_, e = tx.Exec(ctx, `INSERT INTO assets.asset_identifiers(tenant_id,identifier_id,asset_uid,kind,namespace,normalized_value,strength,source_record_key) SELECT $1,$2,$3,$4,$5,$6,$7,$8 WHERE NOT EXISTS(SELECT 1 FROM assets.asset_identifiers WHERE tenant_id=$1 AND asset_uid=$3 AND kind=$4 AND namespace=$5 AND normalized_value=$6 AND source_record_key=$8 AND valid_to IS NULL)`, o.TenantID, identifier.New(), result.AssetID, c.Kind, c.Namespace, c.Value, strength, result.RecordKey)
		if e != nil {
			return result, e
		}
	}
	// №234: MAC сетевых карт записи хранятся слабыми идентификаторами (пространство «nic»: в сведении по кандидатам
	// не участвуют) — по ним следующая запись-клон отличается от этого актива. Пропавшие карты закрываются.
	if len(nics) > 0 {
		for _, m := range nics {
			if _, e = tx.Exec(ctx, `INSERT INTO assets.asset_identifiers(tenant_id,identifier_id,asset_uid,kind,namespace,normalized_value,strength,source_record_key) SELECT $1,$2,$3,'mac','nic',$4,'weak',$5 WHERE NOT EXISTS(SELECT 1 FROM assets.asset_identifiers WHERE tenant_id=$1 AND asset_uid=$3 AND kind='mac' AND namespace='nic' AND normalized_value=$4 AND source_record_key=$5 AND valid_to IS NULL)`, o.TenantID, identifier.New(), result.AssetID, m, result.RecordKey); e != nil {
				return result, e
			}
		}
	}
	if networkComplete(o) {
		if _, e = tx.Exec(ctx, "UPDATE assets.asset_identifiers SET valid_to=now() WHERE tenant_id=$1 AND asset_uid=$2 AND kind='mac' AND namespace='nic' AND source_record_key=$3 AND valid_to IS NULL AND NOT normalized_value=ANY($4::text[])", o.TenantID, result.AssetID, result.RecordKey, nics); e != nil {
			return result, e
		}
	}
	// №234: запись сведена без конфликта — её прежний конфликт снят (иначе «resolved», а строка в «Сверке» открыта)
	if !result.AutoMatched {
		if _, e = tx.Exec(ctx, "UPDATE assets.reconciliation_conflicts SET state='resolved',revision=revision+1 WHERE tenant_id=$1 AND source_record_key=$2 AND state='open' AND reason_code='IDENTITY_CONFLICT'", o.TenantID, result.RecordKey); e != nil {
			return result, e
		}
	}
	hostnames := map[string][]string{}
	for _, c := range normalized {
		if c.Kind == "hostname" {
			hostnames[c.Namespace] = append(hostnames[c.Namespace], c.Value)
		}
	}
	for namespace, values := range hostnames {
		rows, e := tx.Query(ctx, `UPDATE assets.asset_identifiers SET valid_to=now() WHERE tenant_id=$1 AND asset_uid=$2 AND kind='hostname' AND namespace=$3 AND source_record_key=$4 AND valid_to IS NULL AND NOT normalized_value=ANY($5::text[]) RETURNING normalized_value`, o.TenantID, result.AssetID, namespace, result.RecordKey, values)
		if e != nil {
			return result, e
		}
		var closed []string
		for rows.Next() {
			var v string
			if e = rows.Scan(&v); e != nil {
				rows.Close()
				return result, e
			}
			closed = append(closed, v)
		}
		rows.Close()
		if e = rows.Err(); e != nil {
			return result, e
		}
		if len(closed) > 0 && !result.Created {
			result.Renamed = true
			result.RenamedFrom = append(result.RenamedFrom, closed...)
			result.RenamedTo = append(result.RenamedTo, values...)
		}
	}
	return result, nil
}

// LinkReason — связь наблюдения с активом с явной причиной (например, MANUAL_RECONCILIATION при разборе конфликта).
func (Store) LinkReason(ctx context.Context, tx pgx.Tx, o contracts.Observation, asset, reason string) (string, error) {
	id := identifier.New()
	_, e := tx.Exec(ctx, "INSERT INTO assets.observation_links(tenant_id,link_id,observation_id,asset_uid,reason_code) VALUES($1,$2,$3,$4,$5)", o.TenantID, id, o.ID, asset, reason)
	return id, e
}
func (Store) Link(ctx context.Context, tx pgx.Tx, o contracts.Observation, asset string) (string, error) {
	id := identifier.New()
	_, e := tx.Exec(ctx, "INSERT INTO assets.observation_links(tenant_id,link_id,observation_id,asset_uid,reason_code) VALUES($1,$2,$3,$4,'SOURCE_MAPPING')", o.TenantID, id, o.ID, asset)
	return id, e
}
func (Store) Bump(ctx context.Context, tx pgx.Tx, tenant, asset string) (string, error) {
	var v string
	e := tx.QueryRow(ctx, "UPDATE assets.assets SET aggregate_version=aggregate_version+1 WHERE tenant_id=$1 AND asset_uid=$2 RETURNING aggregate_version::text", tenant, asset).Scan(&v)
	return v, e
}

// History — запись истории версии актива; details (необязательно) — подробности в provenance (№57: «было → стало»).
func (Store) History(ctx context.Context, tx pgx.Tx, tenant, asset, version, reason, actor string, details ...map[string]any) error {
	provenance := []byte("{}")
	if len(details) > 0 && details[0] != nil {
		raw, e := json.Marshal(details[0])
		if e != nil {
			return e
		}
		provenance = raw
	}
	_, e := tx.Exec(ctx, "INSERT INTO assets.asset_changes(tenant_id,change_id,asset_uid,aggregate_version,reason_code,actor_ref,provenance) VALUES($1,$2,$3,$4,$5,$6,$7::jsonb)", tenant, identifier.New(), asset, version, reason, actor, provenance)
	return e
}
func (Store) Get(ctx context.Context, tx pgx.Tx, tenant, uid string) (contracts.Asset, error) {
	var a contracts.Asset
	a.Sections = []contracts.SectionState{}
	var merged *string
	e := tx.QueryRow(ctx, "SELECT a.tenant_id::text,a.asset_uid::text,a.site_id::text,b.revision::text,b.display_name,b.purpose,b.criticality,b.tags,a.merged_into::text FROM assets.assets a JOIN assets.asset_business_fields b USING(tenant_id,asset_uid) WHERE a.tenant_id=$1 AND a.asset_uid=$2", tenant, uid).Scan(&a.TenantID, &a.UID, &a.SiteID, &a.Revision, &a.Business.DisplayName, &a.Business.Purpose, &a.Business.Criticality, &a.Business.Tags, &merged)
	if errors.Is(e, pgx.ErrNoRows) {
		e = domain.NotFound
	}
	if e == nil && merged != nil {
		// C25.03: поглощённый актив читается только через канонический UID
		into, ce := Store{}.Canonical(ctx, tx, tenant, *merged)
		if ce != nil {
			return a, ce
		}
		return a, ErrMerged{Into: into}
	}
	return a, e
}
func (Store) IDs(ctx context.Context, tx pgx.Tx, tenant, after string, limit int) ([]string, error) {
	rows, e := tx.Query(ctx, "SELECT asset_uid::text FROM assets.assets WHERE tenant_id=$1 AND merged_into IS NULL AND retired_at IS NULL AND ($2='' OR asset_uid>NULLIF($2,'')::uuid) ORDER BY asset_uid LIMIT $3", tenant, after, limit)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	ids := []string{}
	for rows.Next() {
		var id string
		if e = rows.Scan(&id); e != nil {
			return nil, e
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}
func (Store) Patch(ctx context.Context, tx pgx.Tx, tenant, uid, revision string, p contracts.BusinessPatch) error {
	var tags any
	if p.Tags != nil {
		tags = *p.Tags
	}
	tag, e := tx.Exec(ctx, "UPDATE assets.asset_business_fields SET display_name=COALESCE($4,display_name),purpose=COALESCE($5,purpose),criticality=COALESCE($6,criticality),tags=COALESCE($7,tags),revision=revision+1 WHERE tenant_id=$1 AND asset_uid=$2 AND revision::text=$3", tenant, uid, revision, p.DisplayName, p.Purpose, p.Criticality, tags)
	if e != nil {
		return e
	}
	if tag.RowsAffected() != 1 {
		return domain.Revision
	}
	return nil
}
func (Store) ApplyEvent(ctx context.Context, tx pgx.Tx, tenant, asset, version string) error {
	tag, e := tx.Exec(ctx, `INSERT INTO assets.consumer_versions(tenant_id,asset_uid,aggregate_version) SELECT $1,$2,$3::numeric WHERE $3::numeric=1 OR EXISTS(SELECT 1 FROM assets.consumer_versions WHERE tenant_id=$1 AND asset_uid=$2) ON CONFLICT(tenant_id,asset_uid) DO UPDATE SET aggregate_version=GREATEST(assets.consumer_versions.aggregate_version,excluded.aggregate_version) WHERE assets.consumer_versions.aggregate_version=excluded.aggregate_version-1 OR assets.consumer_versions.aggregate_version>=excluded.aggregate_version`, tenant, asset, version)
	if e != nil {
		return e
	}
	if tag.RowsAffected() != 1 {
		return domain.Conflict
	}
	return nil
}

// GetMany — активы страницы (не слитые) в порядке uids; отсутствующие и слитые пропускаются (C30, пакетное чтение).
func (Store) GetMany(ctx context.Context, tx pgx.Tx, tenant string, uids []string) ([]contracts.Asset, map[string]string, error) {
	rows, e := tx.Query(ctx, "SELECT a.tenant_id::text,a.asset_uid::text,a.site_id::text,b.revision::text,b.display_name,b.purpose,b.criticality,b.tags,a.aggregate_version::text FROM assets.assets a JOIN assets.asset_business_fields b USING(tenant_id,asset_uid) WHERE a.tenant_id=$1 AND a.asset_uid=ANY($2::uuid[]) AND a.merged_into IS NULL", tenant, uids)
	if e != nil {
		return nil, nil, e
	}
	defer rows.Close()
	found := map[string]contracts.Asset{}
	versions := map[string]string{}
	for rows.Next() {
		var a contracts.Asset
		var version string
		a.Sections = []contracts.SectionState{}
		if e = rows.Scan(&a.TenantID, &a.UID, &a.SiteID, &a.Revision, &a.Business.DisplayName, &a.Business.Purpose, &a.Business.Criticality, &a.Business.Tags, &version); e != nil {
			return nil, nil, e
		}
		found[a.UID], versions[a.UID] = a, version
	}
	if e = rows.Err(); e != nil {
		return nil, nil, e
	}
	out := make([]contracts.Asset, 0, len(uids))
	for _, uid := range uids {
		if a, ok := found[uid]; ok {
			out = append(out, a)
		}
	}
	return out, versions, nil
}
