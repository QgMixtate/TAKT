-- Owner: sources; C58.14 (итоговый макет 36): учётные записи облаков РФ. Облако собирает центр (фоновая роль worker),
-- а не коллектор площадки: в API облака ходят по HTTPS из центра (прокси — через HTTPS_PROXY окружения центра).
-- Учётные данные — учётка сбора вида облака (секрет — в хранилище секретов центра): Yandex Cloud — авторизованный ключ
-- сервисного аккаунта; VK Cloud и SberCloud — пользователь и пароль (только чтение). Каталоги (Yandex — ID или имя
-- каталога) или проекты (VK, SberCloud — ID проекта) — область сбора.
ALTER TABLE sources.collect_credentials DROP CONSTRAINT collect_credentials_kind_check;
ALTER TABLE sources.collect_credentials ADD CONSTRAINT collect_credentials_kind_check CHECK (kind IN ('ssh','winrm','snmp','vsphere','ovirt','proxmox','redfish','kubernetes','yandex_cloud','vk_cloud','sber_cloud'));

CREATE TABLE sources.cloud_accounts (
 tenant_id uuid NOT NULL,
 account_id uuid NOT NULL,
 provider text NOT NULL CHECK (provider IN ('yandex_cloud','vk_cloud','sber_cloud')),
 name text NOT NULL CHECK (length(name) BETWEEN 1 AND 128),
 credential_id uuid NOT NULL,
 scopes text[] NOT NULL CHECK (cardinality(scopes) BETWEEN 1 AND 32),
 region text CHECK (region ~ '^[a-z0-9-]{1,32}$'),
 interval_seconds int NOT NULL DEFAULT 3600 CHECK (interval_seconds BETWEEN 900 AND 86400),
 state text NOT NULL DEFAULT 'active' CHECK (state IN ('active','disabled')),
 collect_requested_at timestamptz,
 last_attempt_at timestamptz,
 last_collected_at timestamptz,
 last_error text CHECK (length(last_error) <= 128),
 org text CHECK (length(org) <= 256),
 scope_names jsonb NOT NULL DEFAULT '{}'::jsonb,
 counts jsonb NOT NULL DEFAULT '{}'::jsonb,
 instance_id uuid,
 revision platform.uint64 NOT NULL DEFAULT 1,
 created_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY (tenant_id, account_id),
 FOREIGN KEY (tenant_id, credential_id, provider) REFERENCES sources.collect_credentials (tenant_id, credential_id, kind) ON DELETE RESTRICT
);
CREATE UNIQUE INDEX cloud_account_name ON sources.cloud_accounts (tenant_id, provider, lower(name)) WHERE state = 'active';
