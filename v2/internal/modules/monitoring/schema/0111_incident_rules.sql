-- Owner: monitoring; №268 (решение пользователя 23.12: «раздел мониторинг должен быть полностью настраиваемым»): правила
-- «тревога → инцидент» — сколько угодно, сверху вниз, первое подошедшее; область порога — любой объект окна тишины.

-- Объект (площадка, стойка, система, среда, компонент, метка, хост) покрывает хост — одно место для окон, правил и порогов.
CREATE FUNCTION monitoring.object_covers(tn uuid, k text, obj uuid, a uuid) RETURNS boolean LANGUAGE sql STABLE AS $$
 SELECT CASE k
  WHEN 'host' THEN obj = a
  WHEN 'site' THEN EXISTS (SELECT 1 FROM assets.assets x WHERE x.tenant_id = tn AND x.asset_uid = a AND x.site_id = obj)
  WHEN 'rack' THEN EXISTS (SELECT 1 FROM infra.placements p WHERE p.tenant_id = tn AND p.rack_id = obj AND p.item_kind = 'host' AND p.item_id = a AND p.valid_to IS NULL)
  ELSE EXISTS (SELECT 1 FROM cmdb.bindings b
   JOIN cmdb.components c ON c.tenant_id = b.tenant_id AND c.component_id = b.component_id
   JOIN cmdb.environments e ON e.tenant_id = c.tenant_id AND e.environment_id = c.environment_id
   WHERE b.tenant_id = tn AND b.asset_uid = a AND b.status = 'active' AND b.valid_to IS NULL AND CASE k
    WHEN 'system' THEN e.service_uid = obj WHEN 'environment' THEN e.environment_id = obj WHEN 'component' THEN c.component_id = obj
    WHEN 'label' THEN EXISTS (SELECT 1 FROM cmdb.label_links l WHERE l.tenant_id = tn AND l.label_id = obj
     AND ((l.object_kind = 'component' AND l.object_id = c.component_id) OR (l.object_kind = 'system' AND l.object_id = e.service_uid))) ELSE false END)
   OR (k = 'label' AND EXISTS (SELECT 1 FROM cmdb.label_links l WHERE l.tenant_id = tn AND l.label_id = obj AND l.object_kind = 'host' AND l.object_id = a)) END $$;

CREATE OR REPLACE FUNCTION monitoring.window_covers(tn uuid, w uuid, a uuid) RETURNS boolean LANGUAGE sql STABLE AS $$
 SELECT EXISTS (SELECT 1 FROM monitoring.window_objects o WHERE o.tenant_id = tn AND o.window_id = w AND monitoring.object_covers(tn, o.object_kind, o.object_id, a)) $$;

-- Имя действующего объекта; NULL — объекта нет.
CREATE FUNCTION monitoring.object_name(tn uuid, k text, obj uuid) RETURNS text LANGUAGE sql STABLE AS $$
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
   AND i.kind = 'hostname' AND i.valid_to IS NULL ORDER BY i.valid_from DESC LIMIT 1),a.asset_uid::text) FROM assets.assets a
   LEFT JOIN assets.asset_business_fields b ON b.tenant_id = a.tenant_id AND b.asset_uid = a.asset_uid WHERE a.tenant_id = tn AND a.asset_uid = obj) END,256) $$;

ALTER TABLE monitoring.thresholds DROP CONSTRAINT thresholds_scope_kind_check;
ALTER TABLE monitoring.thresholds ADD CONSTRAINT thresholds_scope_kind_check CHECK (scope_kind IN ('default','site','rack','system','environment','component','label','host'));

CREATE TABLE monitoring.incident_rules (
 tenant_id uuid NOT NULL,
 rule_id uuid NOT NULL,
 name text NOT NULL CHECK (length(name) BETWEEN 1 AND 128),
 position int NOT NULL,
 enabled boolean NOT NULL DEFAULT true,
 severity text NOT NULL DEFAULT 'crit' CHECK (severity IN ('warn','crit')),
 metrics text[] NOT NULL DEFAULT '{}' CHECK (metrics <@ ARRAY['cpu_pct','memory_pct','disk_used_pct','service_down','unreachable']),
 min_criticality text NOT NULL DEFAULT 'any' CHECK (min_criticality IN ('any','low','medium','high','critical')),
 hold_minutes int NOT NULL DEFAULT 5 CHECK (hold_minutes BETWEEN 0 AND 1440),
 impact smallint NOT NULL CHECK (impact BETWEEN 1 AND 3),
 urgency smallint NOT NULL CHECK (urgency BETWEEN 1 AND 3),
 merge_minutes int NOT NULL DEFAULT 60 CHECK (merge_minutes BETWEEN 0 AND 10080),
 during_maintenance boolean NOT NULL DEFAULT false,
 on_close text NOT NULL DEFAULT 'comment' CHECK (on_close IN ('none','comment','resolve')),
 assignee text NOT NULL DEFAULT 'none' CHECK (assignee IN ('none','system','subject')),
 subject_id uuid,
 revision platform.uint64 NOT NULL DEFAULT 1,
 updated_by text NOT NULL CHECK (length(updated_by) BETWEEN 1 AND 128),
 updated_at timestamptz NOT NULL DEFAULT now(),
 retired_at timestamptz,
 PRIMARY KEY (tenant_id, rule_id),
 FOREIGN KEY (tenant_id) REFERENCES access.tenants(tenant_id) ON DELETE RESTRICT,
 CHECK ((assignee = 'subject') = (subject_id IS NOT NULL))
);
CREATE TABLE monitoring.incident_rule_objects (
 tenant_id uuid NOT NULL,
 rule_id uuid NOT NULL,
 object_kind text NOT NULL CHECK (object_kind IN ('site','rack','system','environment','component','label','host')),
 object_id uuid NOT NULL,
 name text NOT NULL CHECK (length(name) BETWEEN 1 AND 256),
 PRIMARY KEY (tenant_id, rule_id, object_kind, object_id),
 FOREIGN KEY (tenant_id, rule_id) REFERENCES monitoring.incident_rules(tenant_id, rule_id) ON DELETE CASCADE
);
ALTER TABLE monitoring.alarms ADD COLUMN incident_rule_id uuid,
 ADD FOREIGN KEY (tenant_id, incident_rule_id) REFERENCES monitoring.incident_rules(tenant_id, rule_id) ON DELETE RESTRICT;
CREATE INDEX alarm_incident_rule ON monitoring.alarms (tenant_id, incident_rule_id, opened_at) WHERE incident_rule_id IS NOT NULL;

-- Прежнее единственное правило из настроек становится первым в списке (тот же id, что у встроенного в коде).
INSERT INTO monitoring.incident_rules(tenant_id,rule_id,name,position,enabled,min_criticality,hold_minutes,impact,urgency,updated_by)
SELECT tenant_id,'00000000-0000-4000-8000-0000000000c5','Критичные системы',1,incident_enabled,incident_min_criticality,incident_hold_minutes,incident_impact,incident_urgency,updated_by FROM monitoring.settings;
