-- Owner: reports; свои отчёты (решение пользователя 24.12): шаблон — название и блоки по порядку; форма пользователя —
-- файл Word с метками {{…}}. Данные отчёта не хранятся: их строит браузер по правам того, кто выгружает.
CREATE SCHEMA IF NOT EXISTS reports;

CREATE TABLE reports.templates (
 tenant_id uuid NOT NULL,
 template_id uuid NOT NULL,
 name text NOT NULL CHECK (length(name) BETWEEN 1 AND 128),
 blocks jsonb NOT NULL CHECK (jsonb_typeof(blocks) = 'array' AND length(blocks::text) <= 262144),
 form_name text CHECK (length(form_name) BETWEEN 1 AND 128),
 form bytea CHECK (octet_length(form) BETWEEN 1 AND 5242880),
 form_marks jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(form_marks) = 'array'),
 revision platform.uint64 NOT NULL DEFAULT 1,
 updated_by text NOT NULL CHECK (length(updated_by) BETWEEN 1 AND 128),
 updated_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY (tenant_id, template_id),
 CHECK ((form IS NULL) = (form_name IS NULL))
);
CREATE UNIQUE INDEX template_name ON reports.templates (tenant_id, lower(name));
