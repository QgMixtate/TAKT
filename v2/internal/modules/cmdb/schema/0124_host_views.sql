-- Owner: cmdb; макеты 29–30: представления «Хостов» с правилами и подпиской на новые строки.
-- Представление попадает на центр, когда на него ставят первое правило или подписку; фильтр — ключи реестра хостов.
CREATE TABLE cmdb.host_views (
 tenant_id uuid NOT NULL REFERENCES access.tenants(tenant_id) ON DELETE RESTRICT,
 view_id uuid NOT NULL,
 name text NOT NULL CHECK (length(name) BETWEEN 1 AND 128),
 filter jsonb NOT NULL CHECK (jsonb_typeof(filter) = 'object'),
 labels jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(labels) = 'object'),
 revision platform.uint64 NOT NULL DEFAULT 1,
 created_by text NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now(),
 tracked_at timestamptz,
 PRIMARY KEY (tenant_id, view_id)
);
CREATE UNIQUE INDEX host_view_name ON cmdb.host_views (tenant_id, lower(name));

-- Строки представления на прошлом проходе; seen_at NULL — была до начала наблюдения (не новая).
CREATE TABLE cmdb.host_view_rows (
 tenant_id uuid NOT NULL,
 view_id uuid NOT NULL,
 asset_uid uuid NOT NULL,
 seen_at timestamptz,
 PRIMARY KEY (tenant_id, view_id, asset_uid),
 FOREIGN KEY (tenant_id, view_id) REFERENCES cmdb.host_views(tenant_id, view_id) ON DELETE CASCADE
);

CREATE TABLE cmdb.host_view_rules (
 tenant_id uuid NOT NULL,
 rule_id uuid NOT NULL,
 view_id uuid NOT NULL,
 condition jsonb NOT NULL CHECK (jsonb_typeof(condition) = 'object'),
 labels jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(labels) = 'object'),
 action text NOT NULL CHECK (action IN ('owner','label','ticket')),
 subject_id uuid CHECK ((action = 'label') = (subject_id IS NULL)),
 label_id uuid CHECK ((action = 'label') = (label_id IS NOT NULL)),
 priority smallint CHECK (priority BETWEEN 1 AND 4 AND (action = 'ticket') = (priority IS NOT NULL)),
 once_7d boolean NOT NULL DEFAULT true,
 enabled boolean NOT NULL DEFAULT true,
 revision platform.uint64 NOT NULL DEFAULT 1,
 hosts bigint NOT NULL DEFAULT 0,
 last_run_at timestamptz,
 last_error text CHECK (length(last_error) <= 512),
 created_by text NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY (tenant_id, rule_id),
 FOREIGN KEY (tenant_id, view_id) REFERENCES cmdb.host_views(tenant_id, view_id) ON DELETE CASCADE
);
CREATE INDEX host_view_rule_view ON cmdb.host_view_rules (tenant_id, view_id);

-- «Не чаще раза в 7 дн»: последнее срабатывание правила на хосте.
CREATE TABLE cmdb.host_view_hits (
 tenant_id uuid NOT NULL,
 rule_id uuid NOT NULL,
 asset_uid uuid NOT NULL,
 at timestamptz NOT NULL,
 PRIMARY KEY (tenant_id, rule_id, asset_uid),
 FOREIGN KEY (tenant_id, rule_id) REFERENCES cmdb.host_view_rules(tenant_id, rule_id) ON DELETE CASCADE
);

-- Одна подписка на представление; planned_at — граница уже отправленных строк.
CREATE TABLE cmdb.host_view_subscriptions (
 tenant_id uuid NOT NULL,
 view_id uuid NOT NULL,
 frequency text NOT NULL CHECK (frequency IN ('now','daily','weekly')),
 recipients jsonb NOT NULL CHECK (jsonb_typeof(recipients) = 'array'),
 channels uuid[] NOT NULL DEFAULT '{}' CHECK (cardinality(channels) <= 5),
 revision platform.uint64 NOT NULL DEFAULT 1,
 planned_at timestamptz NOT NULL DEFAULT now(),
 next_at timestamptz NOT NULL,
 updated_by text NOT NULL,
 PRIMARY KEY (tenant_id, view_id),
 FOREIGN KEY (tenant_id, view_id) REFERENCES cmdb.host_views(tenant_id, view_id) ON DELETE CASCADE
);

ALTER TABLE cmdb.changes DROP CONSTRAINT changes_object_type_check;
ALTER TABLE cmdb.changes ADD CONSTRAINT changes_object_type_check CHECK (object_type IN
 ('service','relation','direction','environment','component','binding','binding_rule','component_dependency','label','asset_field','host_view','host_view_rule','host_view_subscription'));
