-- C58.08 (итоговый макет 32 «Обнаружение → Сертификаты»): сертификат сервера на открытом TLS-порту найденного узла,
-- прочитанный collector при обнаружении. Строка — адрес:порт; один сертификат (sha256) — на многих адресах («Где ещё»).
CREATE TABLE sources.discovery_certificates (
 tenant_id uuid NOT NULL,
 network_id uuid NOT NULL,
 ip inet NOT NULL,
 port int NOT NULL CHECK (port IN (443, 636, 5986, 8443)),
 sha256 text NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
 subject text NOT NULL CHECK (length(subject) <= 256),
 names text[] NOT NULL DEFAULT '{}' CHECK (cardinality(names) <= 32),
 issuer text NOT NULL CHECK (length(issuer) <= 256),
 not_before timestamptz NOT NULL,
 not_after timestamptz NOT NULL,
 key_alg text NOT NULL CHECK (length(key_alg) BETWEEN 1 AND 32),
 sig_hash text NOT NULL CHECK (length(sig_hash) BETWEEN 1 AND 32),
 self_signed boolean NOT NULL,
 first_seen timestamptz NOT NULL,
 last_seen timestamptz NOT NULL,
 last_run_id uuid NOT NULL,
 PRIMARY KEY (tenant_id, network_id, ip, port),
 FOREIGN KEY (tenant_id, network_id, ip) REFERENCES sources.discovery_hosts (tenant_id, network_id, ip) ON DELETE CASCADE
);
CREATE INDEX discovery_certificates_sha ON sources.discovery_certificates (tenant_id, sha256);
CREATE INDEX discovery_certificates_expiry ON sources.discovery_certificates (tenant_id, not_after);

-- Адреса сертификатов в активных сегментах: актив адреса (как у обнаруженных устройств — привязка «Взять в учёт»
-- или адрес в сетевых фактах реестра) и системы по его активным привязкам; sha — один сертификат ('' — все).
CREATE FUNCTION sources.certificate_rows(p_tenant uuid, p_sha text) RETURNS TABLE (
 sha256 text, subject text, names text[], issuer text, self_signed boolean, not_before timestamptz, not_after timestamptz, key_alg text, sig_hash text,
 first_seen timestamptz, last_seen timestamptz, ip inet, port int, ptr_name text, site text, site_name text, collector_id uuid, asset text, systems text[])
LANGUAGE sql STABLE AS $$
WITH r AS (
 SELECT c.sha256,c.subject,c.names,c.issuer,c.self_signed,c.not_before,c.not_after,c.key_alg,c.sig_hash,c.first_seen,c.last_seen,c.ip,c.port,h.ptr_name,
  n.site_id::text AS site,COALESCE(st.name,'') AS site_name,n.collector_id,
  COALESCE(h.asset_uid::text,
   (SELECT f.asset_uid::text FROM inventory.record_facts12 f JOIN assets.assets a ON a.tenant_id=f.tenant_id AND a.asset_uid=f.asset_uid AND a.merged_into IS NULL AND a.retired_at IS NULL
    WHERE f.tenant_id=h.tenant_id AND f.section_name='network' AND f.field_name='addresses' AND jsonb_typeof(f.value)='array' AND f.value @> jsonb_build_array(jsonb_build_object('ip',host(h.ip))) LIMIT 1),
   (SELECT f.asset_uid::text FROM inventory.current_facts f JOIN assets.assets a ON a.tenant_id=f.tenant_id AND a.asset_uid=f.asset_uid AND a.merged_into IS NULL AND a.retired_at IS NULL
    WHERE f.tenant_id=h.tenant_id AND f.section_name='network' AND f.fact_key LIKE '%.addresses' AND f.value LIKE '[%' AND f.value::jsonb @> jsonb_build_array(jsonb_build_object('ip',host(h.ip))) LIMIT 1)) AS asset
 FROM sources.discovery_certificates c
 JOIN sources.discovery_hosts h ON h.tenant_id=c.tenant_id AND h.network_id=c.network_id AND h.ip=c.ip
 JOIN sources.discovery_networks n ON n.tenant_id=c.tenant_id AND n.network_id=c.network_id AND n.active
 LEFT JOIN scope.sites st ON st.tenant_id=n.tenant_id AND st.site_id=n.site_id
 WHERE c.tenant_id=p_tenant AND (p_sha='' OR c.sha256=p_sha))
SELECT r.sha256,r.subject,r.names,r.issuer,r.self_signed,r.not_before,r.not_after,r.key_alg,r.sig_hash,r.first_seen,r.last_seen,r.ip,r.port,r.ptr_name,r.site,r.site_name,r.collector_id,r.asset,
 COALESCE((SELECT array_agg(DISTINCT sv.name ORDER BY sv.name) FROM cmdb.bindings b JOIN cmdb.components cp ON cp.tenant_id=b.tenant_id AND cp.component_id=b.component_id
  JOIN cmdb.environments en ON en.tenant_id=cp.tenant_id AND en.environment_id=cp.environment_id JOIN cmdb.services sv ON sv.tenant_id=en.tenant_id AND sv.service_uid=en.service_uid AND sv.retired_at IS NULL
  WHERE b.tenant_id=p_tenant AND b.asset_uid::text=r.asset AND b.status='active' AND b.valid_to IS NULL),'{}')
FROM r
$$;
