-- Owner: messaging; макет 30: каналы Mattermost для подписок. Адрес вебхука — секрет, хранится в хранилище секретов.
CREATE TABLE messaging.chat_channels (
 tenant_id uuid NOT NULL REFERENCES access.tenants(tenant_id) ON DELETE RESTRICT,
 channel_id uuid NOT NULL,
 name text NOT NULL CHECK (length(name) BETWEEN 1 AND 64),
 actor_ref text NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY (tenant_id, channel_id)
);
CREATE UNIQUE INDEX chat_channel_name ON messaging.chat_channels (tenant_id, lower(name));
-- письмо в канал: та же очередь, повторы и журнал, что у почты; получатель — «Mattermost · #канал»
ALTER TABLE messaging.mail_letters ADD COLUMN channel_id uuid;
CREATE INDEX mail_letters_rule ON messaging.mail_letters (tenant_id, rule_id, created_at DESC);
