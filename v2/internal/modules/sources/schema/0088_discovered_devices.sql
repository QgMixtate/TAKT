-- Owner: sources; C58.04 (decisions/C58-collector-discovery.md, разделы 5–6): «Обнаруженные устройства» и учётки
-- «этот коллектор, эти сети, эти права».
-- Решение по найденному узлу: new — не разобран; taken — взят в учёт (актив создаётся наблюдением collector этой
-- подсети: take_state requested → (выдано collector: take_dispatched_at) → observed, asset_uid — актив записи); ignored — не показывать как новое (с причиной).
-- bind_component — «Привязать к компоненту» до появления актива: привязка ставится, когда актив создан.
ALTER TABLE sources.discovery_hosts
 ADD COLUMN disposition text NOT NULL DEFAULT 'new' CHECK (disposition IN ('new','taken','ignored')),
 ADD COLUMN disposition_reason text CHECK (length(disposition_reason) BETWEEN 1 AND 256),
 ADD COLUMN disposition_by text,
 ADD COLUMN disposition_at timestamptz,
 ADD COLUMN take_state text CHECK (take_state IN ('requested','observed')),
 ADD COLUMN take_requested_at timestamptz,
 ADD COLUMN take_dispatched_at timestamptz,
 ADD COLUMN asset_uid uuid,
 ADD COLUMN bind_component uuid;
CREATE INDEX discovery_hosts_take ON sources.discovery_hosts (tenant_id, network_id) WHERE take_state = 'requested';

-- Область учётки: all — любой collector (так остаются учётки до C58.04); иначе только перечисленные collector и
-- сегменты. Назначение: collect — сбор только на чтение (как было); install — установка агента (C58.05), область
-- для install обязательна. Центр выдаёт секрет collector только для цели внутри области.
ALTER TABLE sources.collect_credentials
 ADD COLUMN purpose text NOT NULL DEFAULT 'collect' CHECK (purpose IN ('collect','install')),
 ADD COLUMN scope_all boolean NOT NULL DEFAULT true,
 ADD COLUMN scope_collectors uuid[] NOT NULL DEFAULT '{}',
 ADD COLUMN scope_networks uuid[] NOT NULL DEFAULT '{}',
 ADD CONSTRAINT collect_credential_scope CHECK (scope_all OR cardinality(scope_collectors) + cardinality(scope_networks) > 0),
 ADD CONSTRAINT collect_credential_install_scope CHECK (purpose <> 'install' OR NOT scope_all);
