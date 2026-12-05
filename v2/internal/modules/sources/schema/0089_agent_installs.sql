-- Owner: sources; C58.05 (decisions/C58-collector-discovery.md, раздел 7; решение пользователя 04.12, вопрос 4):
-- «Установить агент» с collector по SSH/WinRM отдельной учёткой «для установки» (purpose=install, область обязательна).
-- Центр ставит задание; collector забирает его, получает одноразовый код регистрации (1 установка, 1 ч, агент этого
-- collector) и секрет учётки, копирует пакет агента из подписанного выпуска, ставит его фиксированными командами и
-- сообщает итог. Источник агента — по использованию кода (registration_uses). Одна незавершённая установка на адрес.
CREATE TABLE sources.agent_installs (
 tenant_id uuid NOT NULL,
 install_id uuid NOT NULL,
 collector_id uuid NOT NULL,
 collector_kind text NOT NULL DEFAULT 'collector' CHECK (collector_kind = 'collector'),
 network_id uuid NOT NULL,
 ip inet NOT NULL CHECK (family(ip) = 4),
 kind text NOT NULL CHECK (kind IN ('ssh','winrm')),
 port int NOT NULL CHECK (port BETWEEN 1 AND 65535),
 credential_id uuid NOT NULL,
 state text NOT NULL DEFAULT 'queued' CHECK (state IN ('queued','running','done','failed','cancelled')),
 step text CHECK (length(step) <= 32),
 problem text CHECK (length(problem) <= 64),
 code_id uuid,
 host_key_sha256 text CHECK (host_key_sha256 ~ '^SHA256:[A-Za-z0-9+/]{43}$'),
 tls_cert_sha256 text CHECK (tls_cert_sha256 ~ '^[0-9a-f]{64}$'),
 requested_by text NOT NULL,
 requested_at timestamptz NOT NULL DEFAULT now(),
 claimed_at timestamptz,
 finished_at timestamptz,
 PRIMARY KEY (tenant_id, install_id),
 FOREIGN KEY (tenant_id, collector_id, collector_kind) REFERENCES sources.sources (tenant_id, source_id, source_kind) ON DELETE RESTRICT,
 FOREIGN KEY (tenant_id, network_id) REFERENCES sources.discovery_networks (tenant_id, network_id) ON DELETE RESTRICT,
 FOREIGN KEY (tenant_id, credential_id) REFERENCES sources.collect_credentials (tenant_id, credential_id) ON DELETE RESTRICT,
 FOREIGN KEY (tenant_id, code_id) REFERENCES sources.registration_codes (tenant_id, code_id) ON DELETE RESTRICT
);
CREATE UNIQUE INDEX agent_install_open ON sources.agent_installs (tenant_id, ip) WHERE state IN ('queued','running');
CREATE INDEX agent_installs_recent ON sources.agent_installs (tenant_id, requested_at DESC);
