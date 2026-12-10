-- Owner: sources; C58.15 «Автосбор» (решение пользователя 10.12, вариант 1): коллектор собирает сам. Автосбор сегмента
-- включён по умолчанию; у найденного узла — состояние автосбора (собирается целью, агент, платформа, нет способа, нет
-- учётки, учётки не подошли); у цели сбора — пометка «авто» и учётки, которые уже не подошли (перебор в области).
ALTER TABLE sources.discovery_networks ADD COLUMN auto_collect boolean NOT NULL DEFAULT true;
ALTER TABLE sources.discovery_hosts
 ADD COLUMN auto_state text CHECK (auto_state IN ('target','agent','platform','no_method','no_credential','credentials_failed','platform_no_credential')),
 ADD COLUMN auto_kind text CHECK (length(auto_kind) <= 16),
 ADD COLUMN auto_at timestamptz;
ALTER TABLE sources.remote_targets
 ADD COLUMN auto boolean NOT NULL DEFAULT false,
 ADD COLUMN tried_credentials uuid[] NOT NULL DEFAULT '{}';
