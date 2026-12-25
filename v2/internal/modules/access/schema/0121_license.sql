-- Owner: access; C56.03: файл лицензии установки (тенанта) и начало встроенной пробной (решение 25.12, 2а).
-- Начало пробной записывается при первом обращении центра к лицензии тенанта (для существующих — после обновления).
CREATE TABLE access.license_trials (
 tenant_id uuid PRIMARY KEY REFERENCES access.tenants (tenant_id) ON DELETE RESTRICT,
 started_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE access.licenses (
 tenant_id uuid PRIMARY KEY REFERENCES access.tenants (tenant_id) ON DELETE RESTRICT,
 license_id uuid NOT NULL,
 file text NOT NULL CHECK (length(file) BETWEEN 1 AND 65536),
 uploaded_at timestamptz NOT NULL DEFAULT now(),
 actor_ref text NOT NULL
);
