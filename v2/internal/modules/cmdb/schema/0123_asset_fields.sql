-- Owner: cmdb; макет 34 «Администрирование → Поля актива»: определения полей и значения на хостах и системах.
-- Ссылка на объект — без внешнего ключа (два вида объектов), проверяется модулем, как у меток.
CREATE TABLE cmdb.asset_fields (
 tenant_id uuid NOT NULL REFERENCES access.tenants(tenant_id) ON DELETE RESTRICT,
 field_id uuid NOT NULL,
 name text NOT NULL CHECK (length(name) BETWEEN 1 AND 64),
 kind text NOT NULL CHECK (kind IN ('text','list','person','date')),
 is_unique boolean NOT NULL DEFAULT false CHECK (NOT is_unique OR kind = 'text'),
 options text[] NOT NULL DEFAULT '{}' CHECK (cardinality(options) <= 200 AND (kind = 'list') = (cardinality(options) > 0)),
 objects text[] NOT NULL CHECK (cardinality(objects) BETWEEN 1 AND 2 AND objects <@ ARRAY['host','system']),
 in_filters boolean NOT NULL DEFAULT true,
 required boolean NOT NULL DEFAULT false CHECK (NOT required OR 'host' = ANY(objects)),
 revision platform.uint64 NOT NULL DEFAULT 1,
 created_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY (tenant_id, field_id)
);
CREATE UNIQUE INDEX asset_field_name ON cmdb.asset_fields (tenant_id, lower(name));

-- unique_key заполнен только у уникальных полей: повтор значения отклоняет индекс.
CREATE TABLE cmdb.asset_field_values (
 tenant_id uuid NOT NULL,
 field_id uuid NOT NULL,
 object_kind text NOT NULL CHECK (object_kind IN ('host','system')),
 object_id uuid NOT NULL,
 value text NOT NULL CHECK (length(value) BETWEEN 1 AND 256),
 unique_key text,
 updated_at timestamptz NOT NULL DEFAULT now(),
 updated_by text NOT NULL,
 PRIMARY KEY (tenant_id, field_id, object_kind, object_id),
 UNIQUE (tenant_id, field_id, unique_key),
 FOREIGN KEY (tenant_id, field_id) REFERENCES cmdb.asset_fields(tenant_id, field_id) ON DELETE CASCADE
);
CREATE INDEX asset_field_object ON cmdb.asset_field_values (tenant_id, object_kind, object_id);

-- Значения, введённые при «Взять в учёт»: ждут, пока наблюдение коллектора создаст хост.
CREATE TABLE cmdb.asset_field_pending (
 tenant_id uuid NOT NULL,
 network_id uuid NOT NULL,
 ip text NOT NULL,
 field_id uuid NOT NULL,
 value text NOT NULL,
 actor_ref text NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY (tenant_id, network_id, ip, field_id),
 FOREIGN KEY (tenant_id, field_id) REFERENCES cmdb.asset_fields(tenant_id, field_id) ON DELETE CASCADE
);

ALTER TABLE cmdb.changes DROP CONSTRAINT changes_object_type_check;
ALTER TABLE cmdb.changes ADD CONSTRAINT changes_object_type_check CHECK (object_type IN
 ('service','relation','direction','environment','component','binding','binding_rule','component_dependency','label','asset_field'));
