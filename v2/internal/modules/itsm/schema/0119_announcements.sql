-- Owner: itsm; S6 (макеты 76–77): объявления о сбоях, работах и сообщения — в «Состоянии», на портале сотрудника и письмом.
-- mail_xid — транзакция, в которой включено письмо: по ней рассылка берёт объявление ровно один раз (как события outbox).
CREATE TABLE itsm.announcements (
 tenant_id uuid NOT NULL REFERENCES access.tenants (tenant_id) ON DELETE RESTRICT,
 announcement_id uuid NOT NULL,
 kind text NOT NULL CHECK (kind IN ('outage','work','info')),
 title text NOT NULL CHECK (length(title) BETWEEN 1 AND 256),
 body text NOT NULL DEFAULT '' CHECK (length(body) <= 4000),
 systems uuid[] NOT NULL DEFAULT '{}' CHECK (cardinality(systems) <= 50),
 alarm_id uuid,
 starts_at timestamptz NOT NULL,
 ends_at timestamptz CHECK (ends_at > starts_at),
 on_portal boolean NOT NULL,
 on_state boolean NOT NULL,
 mail_xid xid8,
 revision platform.uint64 NOT NULL DEFAULT 1,
 actor_ref text NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now(),
 updated_at timestamptz NOT NULL DEFAULT now(),
 closed_at timestamptz,
 PRIMARY KEY (tenant_id, announcement_id)
);
CREATE INDEX announcements_open ON itsm.announcements (tenant_id, starts_at DESC) WHERE closed_at IS NULL;
CREATE INDEX announcements_mail ON itsm.announcements (tenant_id, mail_xid) WHERE mail_xid IS NOT NULL;
