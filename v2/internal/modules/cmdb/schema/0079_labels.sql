-- Owner: cmdb; C57.04 (решение пользователя 02.12): метки организации — справочник (название, цвет) ведёт
-- администратор; ставятся на системы, компоненты и хосты. Метки вида platform ставит центр по снимку платформы
-- (C57) — вручную не снимаются. Ссылка на объект — без внешнего ключа (три вида объектов), проверяется модулем.
CREATE TABLE cmdb.labels (
 tenant_id uuid NOT NULL,
 label_id uuid NOT NULL,
 name text NOT NULL CHECK (length(name) BETWEEN 1 AND 64),
 color text NOT NULL CHECK (color IN ('magenta','blue','green','amber','violet','teal','grey')),
 kind text NOT NULL DEFAULT 'user' CHECK (kind IN ('user','platform')),
 revision platform.uint64 NOT NULL DEFAULT 1,
 created_at timestamptz NOT NULL DEFAULT now(),
 retired_at timestamptz,
 PRIMARY KEY (tenant_id, label_id),
 UNIQUE (label_id),
 FOREIGN KEY (tenant_id) REFERENCES access.tenants(tenant_id) ON DELETE RESTRICT
);
CREATE UNIQUE INDEX label_active_name ON cmdb.labels (tenant_id, lower(name)) WHERE retired_at IS NULL;

CREATE TABLE cmdb.label_links (
 tenant_id uuid NOT NULL,
 label_id uuid NOT NULL,
 object_kind text NOT NULL CHECK (object_kind IN ('system','component','host')),
 object_id uuid NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now(),
 created_by text NOT NULL CHECK (length(created_by) BETWEEN 1 AND 128),
 PRIMARY KEY (tenant_id, label_id, object_kind, object_id),
 FOREIGN KEY (tenant_id, label_id) REFERENCES cmdb.labels(tenant_id, label_id) ON DELETE CASCADE
);
CREATE INDEX label_link_object ON cmdb.label_links (tenant_id, object_kind, object_id);

ALTER TABLE cmdb.changes DROP CONSTRAINT changes_object_type_check;
ALTER TABLE cmdb.changes ADD CONSTRAINT changes_object_type_check CHECK (object_type IN
 ('service','relation','direction','environment','component','binding','binding_rule','component_dependency','label'));
