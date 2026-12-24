-- №284: одну и ту же подсеть могут вести коллекторы разных площадок (у заказчиков часто одинаковые 192.168.x.0/24).
-- В пределах площадки сеть и цель сбора по-прежнему одни. Адрес сам по себе больше не определяет узел — вместе с площадкой.
DROP INDEX sources.discovery_network_cidr;
CREATE UNIQUE INDEX discovery_network_cidr ON sources.discovery_networks (tenant_id, site_id, cidr) WHERE active;

ALTER TABLE sources.remote_targets ADD COLUMN site_id uuid;
UPDATE sources.remote_targets t SET site_id=s.site_id FROM sources.sources s WHERE s.tenant_id=t.tenant_id AND s.source_id=t.collector_id;
ALTER TABLE sources.remote_targets ALTER COLUMN site_id SET NOT NULL;
CREATE FUNCTION sources.target_site() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 SELECT s.site_id INTO NEW.site_id FROM sources.sources s WHERE s.tenant_id=NEW.tenant_id AND s.source_id=NEW.collector_id;
 RETURN NEW;
END $$;
CREATE TRIGGER remote_target_site BEFORE INSERT OR UPDATE OF collector_id ON sources.remote_targets FOR EACH ROW EXECUTE FUNCTION sources.target_site();
DROP INDEX sources.remote_target_once;
CREATE UNIQUE INDEX remote_target_once ON sources.remote_targets (tenant_id, site_id, address, kind) WHERE state <> 'disabled';

DROP INDEX sources.l2_manual_links_ip;
CREATE UNIQUE INDEX l2_manual_links_ip ON sources.l2_manual_links (tenant_id, target_id, ip) WHERE ip IS NOT NULL;

-- Адрес объекта площадки p_own — это тот же узел, что адрес p_ip на площадке p_site: площадка одна, либо у своей площадки
-- нет сегмента с этим адресом (агент записан на другую площадку, чем коллектор, который видит узел).
CREATE FUNCTION sources.same_place(p_tenant uuid, p_own uuid, p_ip inet, p_site uuid) RETURNS boolean LANGUAGE sql STABLE AS $$
SELECT p_own=p_site OR NOT EXISTS(SELECT 1 FROM sources.discovery_networks n WHERE n.tenant_id=p_tenant AND n.site_id=p_own AND n.active AND n.cidr >>= p_ip)
$$;

-- Поиск актива по адресу шёл перебором всех сетевых фактов организации на каждый узел обнаружения.
CREATE INDEX record_facts12_address ON inventory.record_facts12 USING gin (value jsonb_path_ops) WHERE section_name='network' AND field_name='addresses';
CREATE INDEX current_facts_address ON inventory.current_facts USING gin ((value::jsonb) jsonb_path_ops) WHERE section_name='network' AND fact_key LIKE '%.addresses' AND value LIKE '[%';

-- Актив реестра с этим адресом на площадке (по сетевым фактам профилей 1.2 и 1.0); свой по площадке — первым.
CREATE FUNCTION sources.asset_by_ip(p_tenant uuid, p_ip inet, p_site uuid) RETURNS uuid LANGUAGE sql STABLE AS $$
WITH f AS MATERIALIZED ( -- сначала факты по индексу адреса, потом активы
 SELECT 1 AS prio,asset_uid FROM inventory.record_facts12
  WHERE tenant_id=p_tenant AND section_name='network' AND field_name='addresses' AND value @> jsonb_build_array(jsonb_build_object('ip',host(p_ip)))
 UNION ALL
 SELECT 2,asset_uid FROM inventory.current_facts
  WHERE tenant_id=p_tenant AND section_name='network' AND fact_key LIKE '%.addresses' AND value LIKE '[%' AND value::jsonb @> jsonb_build_array(jsonb_build_object('ip',host(p_ip))))
SELECT f.asset_uid FROM f JOIN assets.assets a ON a.tenant_id=p_tenant AND a.asset_uid=f.asset_uid AND a.merged_into IS NULL AND a.retired_at IS NULL
WHERE sources.same_place(p_tenant,a.site_id,p_ip,p_site) ORDER BY a.site_id=p_site DESC,f.prio LIMIT 1
$$;

CREATE OR REPLACE FUNCTION sources.certificate_rows(p_tenant uuid, p_sha text) RETURNS TABLE (
 sha256 text, subject text, names text[], issuer text, self_signed boolean, not_before timestamptz, not_after timestamptz, key_alg text, sig_hash text,
 first_seen timestamptz, last_seen timestamptz, ip inet, port int, ptr_name text, site text, site_name text, collector_id uuid, asset text, systems text[])
LANGUAGE sql STABLE AS $$
WITH r AS (
 SELECT c.sha256,c.subject,c.names,c.issuer,c.self_signed,c.not_before,c.not_after,c.key_alg,c.sig_hash,c.first_seen,c.last_seen,c.ip,c.port,h.ptr_name,
  n.site_id::text AS site,COALESCE(st.name,'') AS site_name,n.collector_id,
  COALESCE(h.asset_uid,sources.asset_by_ip(h.tenant_id,h.ip,n.site_id))::text AS asset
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
