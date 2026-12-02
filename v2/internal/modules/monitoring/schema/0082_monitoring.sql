-- Owner: monitoring; C55.02 (решения пользователя 02.12, макеты 18–19): пороги метрик (по умолчанию, на компонент, на
-- метку), состояние нарушений по хостам, тревоги с историей (подтверждение, заглушение, подавление окном изменения C49,
-- инцидент C47 по правилу), настройки правила «тревога → инцидент». Метрики — в VictoriaMetrics; здесь только состояние.
CREATE SCHEMA IF NOT EXISTS monitoring;

CREATE TABLE monitoring.thresholds (
 tenant_id uuid NOT NULL,
 rule_id uuid NOT NULL,
 metric text NOT NULL CHECK (metric IN ('cpu_pct','memory_pct','disk_used_pct','service_down','unreachable')),
 scope_kind text NOT NULL CHECK (scope_kind IN ('default','component','label')),
 scope_id uuid,
 warn_value double precision CHECK (warn_value BETWEEN 0 AND 100),
 warn_minutes int NOT NULL DEFAULT 0 CHECK (warn_minutes BETWEEN 0 AND 1440),
 crit_value double precision CHECK (crit_value BETWEEN 0 AND 100),
 crit_minutes int NOT NULL DEFAULT 0 CHECK (crit_minutes BETWEEN 0 AND 1440),
 revision platform.uint64 NOT NULL DEFAULT 1,
 updated_by text NOT NULL CHECK (length(updated_by) BETWEEN 1 AND 128),
 updated_at timestamptz NOT NULL DEFAULT now(),
 retired_at timestamptz,
 PRIMARY KEY (tenant_id, rule_id),
 FOREIGN KEY (tenant_id) REFERENCES access.tenants(tenant_id) ON DELETE RESTRICT,
 CHECK ((scope_kind = 'default') = (scope_id IS NULL)),
 CHECK (warn_value IS NOT NULL OR crit_value IS NOT NULL),
 CHECK (warn_value IS NULL OR crit_value IS NULL OR warn_value <= crit_value)
);
CREATE UNIQUE INDEX threshold_active ON monitoring.thresholds (tenant_id, metric, scope_kind, COALESCE(scope_id, '00000000-0000-0000-0000-000000000000'::uuid)) WHERE retired_at IS NULL;

CREATE TABLE monitoring.settings (
 tenant_id uuid PRIMARY KEY,
 incident_enabled boolean NOT NULL DEFAULT true,
 incident_min_criticality text NOT NULL DEFAULT 'high' CHECK (incident_min_criticality IN ('medium','high','critical')),
 incident_hold_minutes int NOT NULL DEFAULT 5 CHECK (incident_hold_minutes BETWEEN 0 AND 1440),
 incident_impact smallint NOT NULL DEFAULT 2 CHECK (incident_impact BETWEEN 1 AND 3),
 incident_urgency smallint NOT NULL DEFAULT 1 CHECK (incident_urgency BETWEEN 1 AND 3),
 revision platform.uint64 NOT NULL DEFAULT 1,
 updated_by text NOT NULL CHECK (length(updated_by) BETWEEN 1 AND 128),
 updated_at timestamptz NOT NULL DEFAULT now(),
 FOREIGN KEY (tenant_id) REFERENCES access.tenants(tenant_id) ON DELETE RESTRICT
);

-- Нарушение порога: с какого момента значение держится выше «внимания»/«аварии» (для «дольше N мин» и гистерезиса).
CREATE TABLE monitoring.breaches (
 tenant_id uuid NOT NULL,
 asset_uid uuid NOT NULL,
 metric text NOT NULL,
 label text NOT NULL DEFAULT '' CHECK (length(label) <= 256),
 warn_since timestamptz,
 crit_since timestamptz,
 last_value double precision NOT NULL,
 last_at timestamptz NOT NULL,
 PRIMARY KEY (tenant_id, asset_uid, metric, label),
 FOREIGN KEY (tenant_id, asset_uid) REFERENCES assets.assets(tenant_id, asset_uid) ON DELETE RESTRICT
);

CREATE TABLE monitoring.alarms (
 tenant_id uuid NOT NULL,
 alarm_id uuid NOT NULL,
 asset_uid uuid NOT NULL,
 metric text NOT NULL CHECK (metric IN ('cpu_pct','memory_pct','disk_used_pct','service_down','unreachable')),
 label text NOT NULL DEFAULT '' CHECK (length(label) <= 256),
 severity text NOT NULL CHECK (severity IN ('warn','crit')),
 state text NOT NULL CHECK (state IN ('open','closed')),
 opened_at timestamptz NOT NULL,
 closed_at timestamptz,
 last_value double precision NOT NULL,
 rule text NOT NULL CHECK (length(rule) BETWEEN 1 AND 256),
 acknowledged_by text CHECK (length(acknowledged_by) <= 128),
 acknowledged_at timestamptz,
 silenced_until timestamptz,
 suppressed_by uuid,
 incident_id uuid,
 notified boolean NOT NULL DEFAULT false,
 revision platform.uint64 NOT NULL DEFAULT 1,
 PRIMARY KEY (tenant_id, alarm_id),
 UNIQUE (alarm_id),
 FOREIGN KEY (tenant_id, asset_uid) REFERENCES assets.assets(tenant_id, asset_uid) ON DELETE RESTRICT,
 CHECK ((state = 'closed') = (closed_at IS NOT NULL)),
 CHECK ((acknowledged_by IS NULL) = (acknowledged_at IS NULL))
);
CREATE UNIQUE INDEX alarm_open_one ON monitoring.alarms (tenant_id, asset_uid, metric, label) WHERE state = 'open';
CREATE INDEX alarm_state_time ON monitoring.alarms (tenant_id, state, opened_at DESC);
CREATE INDEX alarm_asset ON monitoring.alarms (tenant_id, asset_uid, opened_at DESC);
CREATE INDEX alarm_incident ON monitoring.alarms (tenant_id, incident_id) WHERE incident_id IS NOT NULL;

-- История тревоги — только дописывается.
CREATE TABLE monitoring.alarm_events (
 tenant_id uuid NOT NULL,
 alarm_id uuid NOT NULL,
 seq bigint GENERATED ALWAYS AS IDENTITY,
 at timestamptz NOT NULL DEFAULT now(),
 kind text NOT NULL CHECK (kind IN ('opened','escalated','deescalated','acknowledged','silenced','suppressed','incident','incident_linked','notified','closed')),
 actor text NOT NULL CHECK (length(actor) BETWEEN 1 AND 128),
 detail text NOT NULL DEFAULT '' CHECK (length(detail) <= 512),
 PRIMARY KEY (tenant_id, alarm_id, seq),
 FOREIGN KEY (tenant_id, alarm_id) REFERENCES monitoring.alarms(tenant_id, alarm_id) ON DELETE RESTRICT
);
CREATE FUNCTION monitoring.alarm_events_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'monitoring.alarm_events is append-only' USING ERRCODE = '55000'; END $$;
CREATE TRIGGER alarm_events_append_only BEFORE UPDATE OR DELETE ON monitoring.alarm_events FOR EACH ROW EXECUTE FUNCTION monitoring.alarm_events_append_only();
