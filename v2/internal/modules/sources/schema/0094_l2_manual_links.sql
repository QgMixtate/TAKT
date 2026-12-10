-- C58.10 (итоговый макет 24): ручная связь узла без связей с портом коммутатора — «Связать» на схеме сети. Узел — хост
-- реестра (актив) или обнаруженное устройство вне реестра (адрес). Коммутатор — цель сбора SNMP с отчётом L2.
CREATE TABLE sources.l2_manual_links (
 tenant_id uuid NOT NULL,
 link_id uuid NOT NULL,
 asset_uid uuid,
 ip inet,
 target_id uuid NOT NULL,
 port text NOT NULL CHECK (length(port) BETWEEN 1 AND 64),
 created_by uuid NOT NULL,
 created_at timestamptz NOT NULL,
 PRIMARY KEY (tenant_id, link_id),
 CHECK ((asset_uid IS NULL) <> (ip IS NULL)),
 FOREIGN KEY (tenant_id, target_id) REFERENCES sources.remote_targets (tenant_id, target_id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX l2_manual_links_asset ON sources.l2_manual_links (tenant_id, asset_uid) WHERE asset_uid IS NOT NULL;
CREATE UNIQUE INDEX l2_manual_links_ip ON sources.l2_manual_links (tenant_id, ip) WHERE ip IS NOT NULL;
