-- Owner: access; C56.03: файл лицензии установки (тенанта) и начало встроенной пробной (решение 25.12, 2а).
-- Для существующих тенантов пробная начинается с обновления до этой версии.
ALTER TABLE access.tenants ADD COLUMN created_at timestamptz NOT NULL DEFAULT now();
CREATE TABLE access.licenses (
 tenant_id uuid PRIMARY KEY REFERENCES access.tenants (tenant_id) ON DELETE RESTRICT,
 license_id uuid NOT NULL,
 file text NOT NULL CHECK (length(file) BETWEEN 1 AND 65536),
 uploaded_at timestamptz NOT NULL DEFAULT now(),
 actor_ref text NOT NULL
);
