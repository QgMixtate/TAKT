-- Owner: monitoring; макет 60 (принят пользователем 18.12): окна «Тишина и обслуживание». Обслуживание — тревоги
-- по объектам окна записываются подавленными (не горят в «Состоянии», без уведомлений и инцидентов); тишина — тревога
-- открывается заглушённой до конца окна. Повтор — разово, ежедневно или еженедельно (длительность меньше периода).
CREATE TABLE monitoring.windows (
 tenant_id uuid NOT NULL,
 window_id uuid NOT NULL,
 kind text NOT NULL CHECK (kind IN ('maintenance','silence')),
 starts_at timestamptz NOT NULL,
 ends_at timestamptz NOT NULL,
 repeat text NOT NULL DEFAULT 'once' CHECK (repeat IN ('once','daily','weekly')),
 created_by text NOT NULL CHECK (length(created_by) BETWEEN 1 AND 128),
 created_at timestamptz NOT NULL DEFAULT now(),
 revision platform.uint64 NOT NULL DEFAULT 1,
 retired_at timestamptz,
 PRIMARY KEY (tenant_id, window_id),
 FOREIGN KEY (tenant_id) REFERENCES access.tenants(tenant_id) ON DELETE RESTRICT,
 CHECK (ends_at > starts_at),
 CHECK (repeat = 'once' OR ends_at - starts_at < CASE repeat WHEN 'daily' THEN interval '1 day' ELSE interval '7 days' END)
);

-- Объекты окна: площадка, стойка, система, среда, компонент, метка или хост. Ссылка без внешнего ключа (семь видов
-- объектов разных модулей), имя — снимок на момент сохранения.
CREATE TABLE monitoring.window_objects (
 tenant_id uuid NOT NULL,
 window_id uuid NOT NULL,
 object_kind text NOT NULL CHECK (object_kind IN ('site','rack','system','environment','component','label','host')),
 object_id uuid NOT NULL,
 name text NOT NULL CHECK (length(name) BETWEEN 1 AND 256),
 PRIMARY KEY (tenant_id, window_id, object_kind, object_id),
 FOREIGN KEY (tenant_id, window_id) REFERENCES monitoring.windows(tenant_id, window_id) ON DELETE CASCADE
);

ALTER TABLE monitoring.alarms
 ADD COLUMN window_id uuid,
 ADD COLUMN window_maintenance boolean NOT NULL DEFAULT false,
 ADD FOREIGN KEY (tenant_id, window_id) REFERENCES monitoring.windows(tenant_id, window_id) ON DELETE RESTRICT,
 ADD CHECK (NOT window_maintenance OR window_id IS NOT NULL);
CREATE INDEX alarm_window ON monitoring.alarms (tenant_id, window_id, opened_at) WHERE window_id IS NOT NULL;

ALTER TABLE monitoring.alarm_events DROP CONSTRAINT alarm_events_kind_check;
ALTER TABLE monitoring.alarm_events ADD CONSTRAINT alarm_events_kind_check CHECK (kind IN ('opened','escalated','deescalated','acknowledged',
 'silenced','suppressed','released','incident','incident_linked','notified','closed'));

-- Окно действует в момент t (повтор — от starts_at с периодом сутки/неделя).
CREATE FUNCTION monitoring.window_active(s timestamptz, e timestamptz, r text, t timestamptz) RETURNS boolean LANGUAGE sql IMMUTABLE AS $$
 SELECT t >= s AND CASE r WHEN 'once' THEN t < e
  ELSE mod(extract(epoch FROM t - s), CASE r WHEN 'daily' THEN 86400 ELSE 604800 END) < extract(epoch FROM e - s) END $$;

-- Конец текущего повторения окна, действующего в момент t.
CREATE FUNCTION monitoring.window_until(s timestamptz, e timestamptz, r text, t timestamptz) RETURNS timestamptz LANGUAGE sql IMMUTABLE AS $$
 SELECT CASE r WHEN 'once' THEN e
  ELSE t - make_interval(secs => mod(extract(epoch FROM t - s), CASE r WHEN 'daily' THEN 86400 ELSE 604800 END)::double precision) + (e - s) END $$;

-- Объекты окна покрывают хост: сам хост, его площадка, стойка, система/среда/компонент привязки, метка хоста или его
-- компонента/системы.
CREATE FUNCTION monitoring.window_covers(tn uuid, w uuid, a uuid) RETURNS boolean LANGUAGE sql STABLE AS $$
 SELECT EXISTS (SELECT 1 FROM monitoring.window_objects o WHERE o.tenant_id = tn AND o.window_id = w AND (
  (o.object_kind = 'host' AND o.object_id = a)
  OR (o.object_kind = 'site' AND EXISTS (SELECT 1 FROM assets.assets x WHERE x.tenant_id = tn AND x.asset_uid = a AND x.site_id = o.object_id))
  OR (o.object_kind = 'rack' AND EXISTS (SELECT 1 FROM infra.placements p WHERE p.tenant_id = tn AND p.rack_id = o.object_id
   AND p.item_kind = 'host' AND p.item_id = a AND p.valid_to IS NULL))
  OR (o.object_kind IN ('system','environment','component','label') AND EXISTS (SELECT 1 FROM cmdb.bindings b
   JOIN cmdb.components c ON c.tenant_id = b.tenant_id AND c.component_id = b.component_id
   JOIN cmdb.environments e ON e.tenant_id = c.tenant_id AND e.environment_id = c.environment_id
   WHERE b.tenant_id = tn AND b.asset_uid = a AND b.status = 'active' AND b.valid_to IS NULL AND (
    (o.object_kind = 'system' AND e.service_uid = o.object_id) OR (o.object_kind = 'environment' AND e.environment_id = o.object_id)
    OR (o.object_kind = 'component' AND c.component_id = o.object_id)
    OR (o.object_kind = 'label' AND EXISTS (SELECT 1 FROM cmdb.label_links l WHERE l.tenant_id = tn AND l.label_id = o.object_id
     AND ((l.object_kind = 'component' AND l.object_id = c.component_id) OR (l.object_kind = 'system' AND l.object_id = e.service_uid)))))))
  OR (o.object_kind = 'label' AND EXISTS (SELECT 1 FROM cmdb.label_links l WHERE l.tenant_id = tn AND l.label_id = o.object_id
   AND l.object_kind = 'host' AND l.object_id = a)))) $$;
