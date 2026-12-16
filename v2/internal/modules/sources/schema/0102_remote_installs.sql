-- Owner: sources; решение пользователя 16.12: «Источники → Установка → Установить удалённо» — агент или коллектор
-- на узел по адресу, по SSH (Linux) или WinRM HTTPS 5986 (Windows) учёткой sudo/admin, введённой один раз. Установку
-- выполняет центр: учётка держится только в памяти процесса на время установки и здесь не хранится (имя пользователя
-- — для журнала). Центр создаёт одноразовый код регистрации (1 установка, 1 ч), копирует пакет из подписанного выпуска,
-- ставит его фиксированными командами и записывает итог шагом и кодом проблемы. Источник — по использованию кода.
CREATE TABLE sources.remote_installs (
 tenant_id uuid NOT NULL,
 install_id uuid NOT NULL,
 component text NOT NULL CHECK (component IN ('agent','collector')),
 site_id uuid NOT NULL,
 collector_source_id uuid,
 address inet NOT NULL CHECK (family(address) = 4),
 kind text NOT NULL CHECK (kind IN ('ssh','winrm')),
 port int NOT NULL CHECK (port BETWEEN 1 AND 65535),
 username text NOT NULL CHECK (length(username) BETWEEN 1 AND 128),
 register_url text NOT NULL CHECK (length(register_url) BETWEEN 8 AND 256),
 state text NOT NULL DEFAULT 'running' CHECK (state IN ('running','done','failed')),
 step text CHECK (length(step) <= 32),
 problem text CHECK (length(problem) <= 64),
 code_id uuid NOT NULL,
 host_key_sha256 text CHECK (host_key_sha256 ~ '^SHA256:[A-Za-z0-9+/]{43}$'),
 tls_cert_sha256 text CHECK (tls_cert_sha256 ~ '^[0-9a-f]{64}$'),
 requested_by text NOT NULL,
 requested_at timestamptz NOT NULL DEFAULT now(),
 finished_at timestamptz,
 PRIMARY KEY (tenant_id, install_id),
 CHECK ((component = 'agent') = (collector_source_id IS NOT NULL)),
 FOREIGN KEY (tenant_id, code_id) REFERENCES sources.registration_codes (tenant_id, code_id) ON DELETE RESTRICT
);
CREATE UNIQUE INDEX remote_install_open ON sources.remote_installs (tenant_id, address) WHERE state = 'running';
CREATE INDEX remote_installs_recent ON sources.remote_installs (tenant_id, requested_at DESC);
