package collector

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"strconv"
	"time"

	"github.com/QgMixtate/surveyscan/v2/contracts"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/diskspool"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/telemetry"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/wire"
)

// C58.04 «Взять в учёт»: collector оформляет найденный узел своего сегмента обычным подписанным наблюдением C03
// (origin — сам collector, запись host/«discovered:<сегмент>:<адрес>») и кладёт его в свой spool — доставка, повтор
// и квитанции центра — как у наблюдений агентов. К узлу ничего не отправляется: данные — из обнаружения (адрес,
// MAC, имя PTR), которые центр уже получил подписанными.

type takeItem struct {
	Network string  `json:"network_id"`
	IP      string  `json:"ip"`
	Prefix  int     `json:"prefix"`
	MAC     *string `json:"mac"`
	PTR     *string `json:"ptr_name"`
	Site    string  `json:"site_id"`
	Scope   string  `json:"network_scope_id"`
	LocalID string  `json:"source_local_id"`
}

// takeObservation — наблюдение узла: identity по PTR (нет имени — раздел недоступен), network — адрес и MAC.
func (c *Collector) takeObservation(t takeItem, now time.Time, sequence uint64) (contracts.Observation, error) {
	ip, e := netip.ParseAddr(t.IP)
	if e != nil || !ip.Is4() || t.Prefix < 8 || t.Prefix > 32 || !identifier.Valid(t.Site) || !identifier.Valid(t.Scope) || t.LocalID != "discovered:"+t.Network+":"+ip.String() {
		return contracts.Observation{}, errors.New("invalid take item")
	}
	now = now.UTC().Truncate(time.Microsecond)
	o := contracts.Observation{Version: contracts.Version{Major: 1}, ID: identifier.New(), TenantID: c.Claims.Tenant,
		Origin: contracts.Origin{SourceID: c.Claims.Source, SourceKind: "collector", GenerationID: c.Claims.Generation},
		Record: contracts.SourceRecord{Namespace: "host", LocalID: t.LocalID}, Scope: contracts.Scope{SiteID: t.Site, ScopeID: t.Scope},
		Sequence: strconv.FormatUint(sequence, 10), CollectedAt: now, Clock: "trusted", Candidates: []contracts.Candidate{}}
	identity := contracts.Section{Name: "identity", CollectedAt: now, Status: "unavailable", Complete: false, Reason: "NO_PTR_NAME", Count: 0, Records: []map[string]any{}}
	if t.PTR != nil && *t.PTR != "" && len(*t.PTR) <= 253 {
		identity = contracts.Section{Name: "identity", CollectedAt: now, Status: "ok", Complete: true, Reason: "DISCOVERED_PTR", Count: 1, Records: []map[string]any{{"hostname": *t.PTR}}}
		o.Candidates = append(o.Candidates, contracts.Candidate{Kind: "hostname", Namespace: "dns", Value: *t.PTR})
	}
	nic := map[string]any{"name": "discovered", "addresses": []any{map[string]any{"ip": ip.String(), "prefix": t.Prefix}}}
	if t.MAC != nil && len(*t.MAC) == 17 {
		nic["mac"] = *t.MAC
		o.Candidates = append(o.Candidates, contracts.Candidate{Kind: "mac", Namespace: "ethernet", Value: *t.MAC})
	}
	o.Candidates = append(o.Candidates, contracts.Candidate{Kind: "ipv4", Namespace: "site:" + t.Site, Value: ip.String()})
	o.Sections = []contracts.Section{identity,
		{Name: "os", CollectedAt: now, Status: "not_requested", Complete: false, Reason: "DISCOVERY_ONLY", Count: 0, Records: []map[string]any{}},
		{Name: "network", CollectedAt: now, Status: "ok", Complete: true, Reason: "DISCOVERED", Count: 1, Records: []map[string]any{nic}}}
	return o, nil
}

// takeTick — забрать у центра узлы «Взять в учёт» и положить их наблюдения одной поставкой в spool.
func (c *Collector) takeTick(ctx context.Context) (int, error) {
	if c.signing == nil {
		return 0, errors.New("collector signing key unavailable")
	}
	code, raw, e := c.post(ctx, "/api/v1/machine/discovery-take", []byte("{}"), "")
	if e != nil {
		return 0, e
	}
	if code == 404 || code == 501 {
		return 0, nil // центр без C58.04
	}
	var got struct {
		Items []takeItem `json:"items"`
	}
	if code != 200 || json.Unmarshal(raw, &got) != nil || len(got.Items) > 100 {
		return 0, errors.New("take items unavailable")
	}
	if len(got.Items) == 0 {
		return 0, nil
	}
	now := time.Now()
	records := []json.RawMessage{}
	for i, t := range got.Items {
		o, e := c.takeObservation(t, now, uint64(now.UnixNano())+uint64(i))
		if e != nil {
			continue
		}
		payload, e := json.Marshal(o)
		if e != nil {
			return 0, e
		}
		canonical, e := wire.Canonical(payload)
		if e != nil {
			return 0, e
		}
		sum := sha256.Sum256(canonical)
		signed, _ := json.Marshal(contracts.SignedObservation{Payload: payload, Digest: hex.EncodeToString(sum[:]), KeyID: c.Claims.KeyID,
			Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(c.signing, append([]byte("SURVEYSCAN-OBSERVATION-V1\n"), canonical...)))})
		if c.wire != nil {
			if _, _, _, e = c.wire.Observation(signed); e != nil {
				continue // не по контракту C03 — не отправляем
			}
		}
		records = append(records, signed)
	}
	if len(records) == 0 {
		return 0, nil
	}
	batch, _ := json.Marshal(contracts.Batch{Version: contracts.Version{Major: 1}, TenantID: c.Claims.Tenant, DeliveryID: identifier.New(), Records: records})
	if c.wire != nil {
		if e = c.wire.Validate("Batch", batch); e != nil {
			return 0, e
		}
	}
	canonical, e := wire.Canonical(batch)
	if e != nil {
		return 0, e
	}
	var head contracts.Batch
	_ = json.Unmarshal(batch, &head)
	sum := sha256.Sum256(canonical)
	p := packet{Tenant: c.Claims.Tenant, Source: c.Claims.Source, ID: head.DeliveryID, Digest: hex.EncodeToString(sum[:]), Batch: canonical}
	body, e := marshalPacket(p)
	if e != nil {
		return 0, e
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if e = diskspool.Data(c.Config.Spool, c.Config.Limit-diskspool.AckReserve, int64(len(body))); e != nil {
		return 0, e // spool полон — центр выдаст узлы снова через 10 мин
	}
	if e = atomicWrite(c.path(p.ID, ".pending"), body); e != nil {
		return 0, e
	}
	telemetry.Log(os.Stderr, "collector", "discovery_take_spooled")
	return len(records), nil
}
