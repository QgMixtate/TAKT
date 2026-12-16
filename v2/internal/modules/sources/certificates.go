package sources

import (
	"context"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
)

// C58.08 (итоговый макет 32 «Обнаружение → Сертификаты»): сертификаты TLS, прочитанные collector при обнаружении.
// Строка списка — один сертификат (отпечаток sha256) с основным адресом (последним увиденным); «Где ещё» — остальные
// адреса. Система — по активу адреса (как у обнаруженных устройств) и его привязкам к компонентам.

type CertAddress struct {
	IP       string    `json:"ip"`
	Port     int       `json:"port"`
	PTR      *string   `json:"ptr_name"`
	Asset    *string   `json:"asset_uid"`
	Systems  []string  `json:"systems"`
	Site     string    `json:"site_name"`
	LastSeen time.Time `json:"last_seen"`
}

type Certificate struct {
	SHA256     string    `json:"sha256"`
	Subject    string    `json:"subject"`
	Names      []string  `json:"names"`
	Issuer     string    `json:"issuer"`
	SelfSigned bool      `json:"self_signed"`
	NotBefore  time.Time `json:"not_before"`
	NotAfter   time.Time `json:"not_after"`
	Key        string    `json:"key"`
	SigHash    string    `json:"sig_hash"`
	FirstSeen  time.Time `json:"first_seen"`
	Collector  string    `json:"collector_name"` // кто нашёл первым
	Addresses  int       `json:"addresses"`
	CertAddress
}

type CertCounters struct {
	All        int `json:"all"`
	Expired    int `json:"expired"`
	Expiring   int `json:"expiring"` // истекают за 30 дн
	SelfSigned int `json:"self_signed"`
	NoSystem   int `json:"no_system"`
}

type CertQuery struct {
	View          string // all|expired|expiring|self_signed|no_system
	Q             string // часть имени, адреса или издателя
	Until         *time.Time
	Site, Issuer  string
	Port          int
	Sort          string // name|not_after|address|system|issuer
	Desc          bool
	Offset, Limit int
}

var certViews = map[string]bool{"": true, "all": true, "expired": true, "expiring": true, "self_signed": true, "no_system": true}
var certSorts = map[string]bool{"": true, "name": true, "not_after": true, "address": true, "system": true, "issuer": true}

func ValidCertQuery(q CertQuery) bool {
	return certViews[q.View] && certSorts[q.Sort] && len(q.Q) <= 128 && len(q.Issuer) <= 256 && (q.Site == "" || len(q.Site) == 36) && q.Port >= 0 && q.Port <= 65535 &&
		q.Offset >= 0 && q.Limit >= 1 && q.Limit <= 500
}

// Certificates — список сертификатов (по отпечатку) с фильтрами и счётчиками полосы (без учёта фильтров).
func (st Store) Certificates(ctx context.Context, tx pgx.Tx, tenant string, q CertQuery) ([]Certificate, int, CertCounters, error) {
	return st.certificates(ctx, tx, tenant, "", q)
}

func (Store) certificates(ctx context.Context, tx pgx.Tx, tenant, sha string, q CertQuery) ([]Certificate, int, CertCounters, error) {
	var cnt CertCounters
	needle := strings.ToLower(strings.TrimSpace(q.Q))
	rows, e := tx.Query(ctx, `WITH rs AS (SELECT * FROM sources.certificate_rows($1::uuid,$2)),
fc AS (SELECT DISTINCT ON (sha256) sha256,collector_id FROM rs ORDER BY sha256,first_seen,ip,port),
g AS (SELECT DISTINCT ON (rs.sha256) rs.sha256,subject,names,issuer,self_signed,not_before,not_after,key_alg,sig_hash,ip,port,ptr_name,asset,systems,site,site_name,last_seen,
  min(first_seen) OVER (PARTITION BY rs.sha256) AS first_seen,
  COALESCE((SELECT min(u.hostname) FROM sources.registration_uses u WHERE u.tenant_id=$1::uuid AND u.source_id=fc.collector_id),left(fc.collector_id::text,8)) AS collector,
  count(*) OVER (PARTITION BY rs.sha256) AS addrs,
  bool_or(cardinality(systems)>0) OVER (PARTITION BY rs.sha256) AS has_system,
  bool_or($8<>'' AND site=$8) OVER (PARTITION BY rs.sha256) AS on_site
 FROM rs JOIN fc ON fc.sha256=rs.sha256 ORDER BY rs.sha256,last_seen DESC,ip,port),
f AS (SELECT * FROM g WHERE
 ($3='' OR position($3 in lower(subject||' '||array_to_string(names,' ')||' '||issuer||' '||host(ip)||':'||port))>0)
 AND ($4::timestamptz IS NULL OR not_after <= $4::timestamptz) AND ($8='' OR on_site) AND ($9='' OR issuer=$9) AND ($10=0 OR port=$10)
 AND CASE $5 WHEN 'expired' THEN not_after < now() WHEN 'expiring' THEN not_after >= now() AND not_after < now()+interval '30 days'
  WHEN 'self_signed' THEN self_signed WHEN 'no_system' THEN NOT has_system ELSE true END)
SELECT sha256,subject,names,issuer,self_signed,not_before,not_after,key_alg,sig_hash,first_seen,collector,addrs::int,host(ip),port,ptr_name,asset,systems,site_name,last_seen,count(*) OVER(),
 (SELECT count(*) FROM g)::int,(SELECT count(*) FROM g WHERE not_after < now())::int,(SELECT count(*) FROM g WHERE not_after >= now() AND not_after < now()+interval '30 days')::int,
 (SELECT count(*) FROM g WHERE self_signed)::int,(SELECT count(*) FROM g WHERE NOT has_system)::int
FROM f ORDER BY
 CASE WHEN $6='name' AND NOT $7 THEN lower(subject) END, CASE WHEN $6='name' AND $7 THEN lower(subject) END DESC,
 CASE WHEN $6 IN ('','not_after') AND NOT $7 THEN not_after END, CASE WHEN $6 IN ('','not_after') AND $7 THEN not_after END DESC,
 CASE WHEN $6='address' AND NOT $7 THEN ip END, CASE WHEN $6='address' AND $7 THEN ip END DESC,
 CASE WHEN $6='system' AND NOT $7 THEN lower(array_to_string(systems,', ')) END, CASE WHEN $6='system' AND $7 THEN lower(array_to_string(systems,', ')) END DESC,
 CASE WHEN $6='issuer' AND NOT $7 THEN lower(issuer) END, CASE WHEN $6='issuer' AND $7 THEN lower(issuer) END DESC,
 sha256 OFFSET $11 LIMIT $12`, tenant, sha, needle, q.Until, q.View, q.Sort, q.Desc, q.Site, q.Issuer, q.Port, q.Offset, q.Limit)
	if e != nil {
		return nil, 0, cnt, e
	}
	defer rows.Close()
	out, total := []Certificate{}, 0
	for rows.Next() {
		var c Certificate
		if e = rows.Scan(&c.SHA256, &c.Subject, &c.Names, &c.Issuer, &c.SelfSigned, &c.NotBefore, &c.NotAfter, &c.Key, &c.SigHash, &c.FirstSeen, &c.Collector, &c.Addresses,
			&c.IP, &c.Port, &c.PTR, &c.Asset, &c.Systems, &c.Site, &c.LastSeen, &total, &cnt.All, &cnt.Expired, &cnt.Expiring, &cnt.SelfSigned, &cnt.NoSystem); e != nil {
			return nil, 0, cnt, e
		}
		out = append(out, c)
	}
	if e = rows.Err(); e != nil {
		return nil, 0, cnt, e
	}
	if len(out) == 0 { // счётчики полосы — и при пустой странице
		e = tx.QueryRow(ctx, `WITH rs AS (SELECT * FROM sources.certificate_rows($1::uuid,$2)),
g AS (SELECT sha256,min(not_after) AS not_after,bool_and(self_signed) AS self_signed,bool_or(cardinality(systems)>0) AS has_system FROM rs GROUP BY sha256)
SELECT count(*)::int,count(*) FILTER (WHERE not_after < now())::int,count(*) FILTER (WHERE not_after >= now() AND not_after < now()+interval '30 days')::int,
 count(*) FILTER (WHERE self_signed)::int,count(*) FILTER (WHERE NOT has_system)::int FROM g`, tenant, sha).Scan(&cnt.All, &cnt.Expired, &cnt.Expiring, &cnt.SelfSigned, &cnt.NoSystem)
	}
	return out, total, cnt, e
}

// CertificateDetail — сертификат и все его адреса (первый — основной, как в списке).
type CertificateDetail struct {
	Certificate
	Where []CertAddress `json:"where"`
}

func (st Store) Certificate(ctx context.Context, tx pgx.Tx, tenant, sha string) (CertificateDetail, error) {
	var out CertificateDetail
	if !sha256Hex.MatchString(sha) {
		return out, domain.NotFound
	}
	rows, e := tx.Query(ctx, `SELECT host(ip),port,ptr_name,asset,systems,site_name,last_seen FROM sources.certificate_rows($1::uuid,$2) ORDER BY last_seen DESC,ip,port`, tenant, sha)
	if e != nil {
		return out, e
	}
	where, e := pgx.CollectRows(rows, func(r pgx.CollectableRow) (CertAddress, error) {
		var a CertAddress
		e := r.Scan(&a.IP, &a.Port, &a.PTR, &a.Asset, &a.Systems, &a.Site, &a.LastSeen)
		return a, e
	})
	if e != nil {
		return out, e
	}
	list, _, _, e := st.certificates(ctx, tx, tenant, sha, CertQuery{Limit: 1, View: "all"})
	if e != nil {
		return out, e
	}
	if len(list) == 0 || len(where) == 0 {
		return out, domain.NotFound
	}
	out.Certificate = list[0]
	out.Where = where[1:]
	return out, e
}
