-- №292: у хоста без имени в окнах тишины, порогах и правилах — его адрес, а не идентификатор.
CREATE OR REPLACE FUNCTION monitoring.object_name(tn uuid, k text, obj uuid) RETURNS text LANGUAGE sql STABLE AS $$
 SELECT left(CASE k
  WHEN 'site' THEN (SELECT s.name FROM scope.sites s WHERE s.tenant_id = tn AND s.site_id = obj)
  WHEN 'rack' THEN (SELECT r.name FROM infra.objects r WHERE r.tenant_id = tn AND r.object_id = obj AND r.kind = 'rack')
  WHEN 'system' THEN (SELECT s.name FROM cmdb.services s WHERE s.tenant_id = tn AND s.service_uid = obj)
  WHEN 'environment' THEN (SELECT s.name||' · '||e.name FROM cmdb.environments e JOIN cmdb.services s ON s.tenant_id = e.tenant_id AND s.service_uid = e.service_uid
   WHERE e.tenant_id = tn AND e.environment_id = obj)
  WHEN 'component' THEN (SELECT s.name||' › '||c.name FROM cmdb.components c JOIN cmdb.environments e ON e.tenant_id = c.tenant_id AND e.environment_id = c.environment_id
   JOIN cmdb.services s ON s.tenant_id = e.tenant_id AND s.service_uid = e.service_uid WHERE c.tenant_id = tn AND c.component_id = obj)
  WHEN 'label' THEN (SELECT l.name FROM cmdb.labels l WHERE l.tenant_id = tn AND l.label_id = obj AND l.retired_at IS NULL)
  WHEN 'host' THEN (SELECT COALESCE(NULLIF(b.display_name,''),(SELECT i.normalized_value FROM assets.asset_identifiers i WHERE i.tenant_id = a.tenant_id AND i.asset_uid = a.asset_uid
   AND i.kind = 'hostname' AND i.valid_to IS NULL ORDER BY i.valid_from DESC LIMIT 1),
   (SELECT NULLIF(h.ip,'') FROM cmdb.host_registry h WHERE h.tenant_id = a.tenant_id AND h.asset_uid = a.asset_uid),a.asset_uid::text) FROM assets.assets a
   LEFT JOIN assets.asset_business_fields b ON b.tenant_id = a.tenant_id AND b.asset_uid = a.asset_uid WHERE a.tenant_id = tn AND a.asset_uid = obj) END,256) $$;

-- №295: привязки и правила систем, выведенных раньше, закрываются (история остаётся); основной у хоста становится самая ранняя оставшаяся.
UPDATE cmdb.binding_rules r SET retired_at = now(), revision = r.revision + 1 FROM cmdb.components c, cmdb.environments e, cmdb.services s
 WHERE r.retired_at IS NULL AND c.tenant_id = r.tenant_id AND c.component_id = r.component_id AND e.tenant_id = c.tenant_id AND e.environment_id = c.environment_id
 AND s.tenant_id = e.tenant_id AND s.service_uid = e.service_uid AND s.retired_at IS NOT NULL;
UPDATE cmdb.bindings b SET valid_to = now(), is_primary = false FROM cmdb.components c, cmdb.environments e, cmdb.services s
 WHERE b.valid_to IS NULL AND c.tenant_id = b.tenant_id AND c.component_id = b.component_id AND e.tenant_id = c.tenant_id AND e.environment_id = c.environment_id
 AND s.tenant_id = e.tenant_id AND s.service_uid = e.service_uid AND s.retired_at IS NOT NULL;
UPDATE cmdb.bindings b SET is_primary = true FROM (SELECT DISTINCT ON (tenant_id, asset_uid) tenant_id, binding_id FROM cmdb.bindings x
  WHERE x.valid_to IS NULL AND x.status = 'active' AND NOT EXISTS (SELECT 1 FROM cmdb.bindings p WHERE p.tenant_id = x.tenant_id AND p.asset_uid = x.asset_uid AND p.valid_to IS NULL AND p.is_primary)
  ORDER BY tenant_id, asset_uid, valid_from, binding_id) f WHERE b.tenant_id = f.tenant_id AND b.binding_id = f.binding_id;
