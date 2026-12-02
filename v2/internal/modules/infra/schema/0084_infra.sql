-- Owner: infra; C55.03 (решения пользователя 02.12: «вручную + CSV», макет 17): объекты инфраструктуры — помещение,
-- стойка и устройства (шасси, СХД, ИБП, коммутатор, PDU, прочее); размещение хостов реестра и устройств в стойке по
-- юнитам. Кластеры и гипервизоры — из платформ C57 (cmdb.platform_*), здесь не копируются.
CREATE SCHEMA IF NOT EXISTS infra;

CREATE TABLE infra.objects (
 tenant_id uuid NOT NULL,
 object_id uuid NOT NULL,
 kind text NOT NULL CHECK (kind IN ('room','rack','chassis','storage','ups','switch','pdu','other')),
 name text NOT NULL CHECK (length(name) BETWEEN 1 AND 128),
 site_id uuid NOT NULL,
 parent_id uuid,
 height_u smallint CHECK (height_u BETWEEN 1 AND 60),
 model text NOT NULL DEFAULT '' CHECK (length(model) <= 128),
 note text NOT NULL DEFAULT '' CHECK (length(note) <= 512),
 origin text NOT NULL DEFAULT 'manual' CHECK (origin IN ('manual','csv')),
 revision platform.uint64 NOT NULL DEFAULT 1,
 created_by text NOT NULL CHECK (length(created_by) BETWEEN 1 AND 128),
 created_at timestamptz NOT NULL DEFAULT now(),
 retired_at timestamptz,
 PRIMARY KEY (tenant_id, object_id),
 UNIQUE (object_id),
 FOREIGN KEY (tenant_id, site_id) REFERENCES scope.sites(tenant_id, site_id) ON DELETE RESTRICT,
 FOREIGN KEY (tenant_id, parent_id) REFERENCES infra.objects(tenant_id, object_id) ON DELETE RESTRICT,
 CHECK ((kind = 'rack') = (height_u IS NOT NULL)),
 CHECK (kind <> 'room' OR parent_id IS NULL)
);
CREATE UNIQUE INDEX object_active_name ON infra.objects (tenant_id, site_id, kind, COALESCE(parent_id, '00000000-0000-0000-0000-000000000000'::uuid), lower(name)) WHERE retired_at IS NULL;
CREATE INDEX object_parent ON infra.objects (tenant_id, parent_id) WHERE retired_at IS NULL;

-- Размещение в стойке: хост реестра или устройство (объект) занимает юниты unit_from..unit_to. История —
-- закрытием (valid_to), а не удалением.
CREATE TABLE infra.placements (
 tenant_id uuid NOT NULL,
 placement_id uuid NOT NULL,
 rack_id uuid NOT NULL,
 item_kind text NOT NULL CHECK (item_kind IN ('host','object')),
 item_id uuid NOT NULL,
 unit_from smallint NOT NULL CHECK (unit_from BETWEEN 1 AND 60),
 unit_to smallint NOT NULL CHECK (unit_to BETWEEN 1 AND 60),
 valid_from timestamptz NOT NULL DEFAULT now(),
 valid_to timestamptz,
 actor_ref text NOT NULL CHECK (length(actor_ref) BETWEEN 1 AND 128),
 PRIMARY KEY (tenant_id, placement_id),
 FOREIGN KEY (tenant_id, rack_id) REFERENCES infra.objects(tenant_id, object_id) ON DELETE RESTRICT,
 CHECK (unit_to >= unit_from),
 CHECK (valid_to IS NULL OR valid_to >= valid_from)
);
CREATE UNIQUE INDEX placement_item_open ON infra.placements (tenant_id, item_kind, item_id) WHERE valid_to IS NULL;
CREATE INDEX placement_rack_open ON infra.placements (tenant_id, rack_id) WHERE valid_to IS NULL;
