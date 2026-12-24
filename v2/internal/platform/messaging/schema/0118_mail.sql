-- Owner: messaging; S3 (макеты 74–75): почтовый сервер, рассылки и журнал писем. Пароль в БД не хранится (хранилище секретов).
CREATE TABLE messaging.mail_settings (
 tenant_id uuid PRIMARY KEY REFERENCES access.tenants(tenant_id) ON DELETE RESTRICT,
 settings jsonb NOT NULL,
 revision platform.uint64 NOT NULL DEFAULT 1,
 actor_ref text NOT NULL,
 last_ok_at timestamptz,
 last_error text CHECK (length(last_error) <= 512),
 last_error_at timestamptz
);

-- seen_xid — граница прочитанных событий outbox: берутся события транзакций с seen_xid до самой старой незавершённой,
-- поэтому каждое событие попадает в письма ровно один раз и не теряется из-за долгой транзакции.
CREATE TABLE messaging.mail_rules (
 tenant_id uuid NOT NULL REFERENCES access.tenants(tenant_id) ON DELETE RESTRICT,
 rule_id uuid NOT NULL,
 events text[] NOT NULL CHECK (cardinality(events) BETWEEN 1 AND 16),
 criticality text[] NOT NULL DEFAULT '{}',
 sites uuid[] NOT NULL DEFAULT '{}' CHECK (cardinality(sites) <= 200),
 frequency text NOT NULL CHECK (frequency IN ('now','daily','weekly')),
 recipients jsonb NOT NULL,
 active boolean NOT NULL DEFAULT true,
 revision platform.uint64 NOT NULL DEFAULT 1,
 actor_ref text NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now(),
 seen_xid xid8 NOT NULL DEFAULT pg_current_xact_id(),
 planned_at timestamptz,
 next_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY (tenant_id, rule_id)
);

CREATE TABLE messaging.mail_letters (
 tenant_id uuid NOT NULL REFERENCES access.tenants(tenant_id) ON DELETE RESTRICT,
 letter_id uuid NOT NULL,
 rule_id uuid,
 recipient text NOT NULL CHECK (length(recipient) <= 320),
 subject text NOT NULL CHECK (length(subject) <= 512),
 letter jsonb NOT NULL,
 state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','sent','failed')),
 attempts integer NOT NULL DEFAULT 0,
 next_attempt_at timestamptz NOT NULL DEFAULT now(),
 error text CHECK (length(error) <= 512),
 created_at timestamptz NOT NULL DEFAULT now(),
 sent_at timestamptz,
 PRIMARY KEY (tenant_id, letter_id)
);
CREATE INDEX mail_letters_due ON messaging.mail_letters (next_attempt_at) WHERE state = 'pending';
CREATE INDEX mail_letters_time ON messaging.mail_letters (tenant_id, created_at DESC);
CREATE INDEX outbox_alarm_xid ON messaging.outbox_events (tenant_id, transaction_id) WHERE event_type IN ('alarm.opened.v1','alarm.escalated.v1','alarm.closed.v1');
