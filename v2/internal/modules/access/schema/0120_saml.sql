-- Owner: access; S9 (макеты 79–80): единый вход SAML через сервер входа заказчика (ADFS) и журнал входов.
-- Из метаданных хранятся только идентификатор, адрес входа и сертификаты подписи. Запрос входа не хранится: его
-- идентификатор — хэш секрета из cookie браузера. Журнал заодно не даёт принять одно подтверждение дважды.
CREATE TABLE access.saml_settings (
 tenant_id uuid PRIMARY KEY REFERENCES access.tenants (tenant_id) ON DELETE RESTRICT,
 enabled boolean NOT NULL,
 settings jsonb NOT NULL CHECK (jsonb_typeof(settings) = 'object'),
 checked_at timestamptz NOT NULL DEFAULT now(),
 revision platform.uint64 NOT NULL DEFAULT 1,
 actor_ref text NOT NULL,
 updated_at timestamptz NOT NULL DEFAULT now()
);
-- страница входа одна на центр: кнопка единого входа — одной организации
CREATE UNIQUE INDEX saml_settings_enabled ON access.saml_settings ((true)) WHERE enabled;
CREATE TABLE access.saml_logins (
 tenant_id uuid NOT NULL REFERENCES access.tenants (tenant_id) ON DELETE RESTRICT,
 assertion_hash text NOT NULL,
 at timestamptz NOT NULL DEFAULT clock_timestamp(),
 name text NOT NULL CHECK (length(name) <= 512),
 result text NOT NULL CHECK (result IN ('started','ok','test','not_found','no_role','directory','failed')),
 PRIMARY KEY (tenant_id, assertion_hash)
);
CREATE INDEX saml_logins_recent ON access.saml_logins (tenant_id, at DESC);
