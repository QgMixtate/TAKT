-- Owner: sources; C58.02 (decisions/C58-collector-discovery.md, решение пользователя 04.12, вариант (а)): collector сам
-- сообщает свои сети подписанным отчётом SURVEYSCAN-NETWORKS-V1. Сети интерфейсов (≤ /22) центр сразу включает как
-- сегменты (подсети обнаружения C51, origin='reported'); сети за маршрутизатором, слишком широкие и уже закреплённые
-- за другим collector — «найдены, включить?» (segment_proposals). Сегменты без отчёта не удаляются.
ALTER TABLE sources.discovery_networks
 ADD COLUMN origin text NOT NULL DEFAULT 'manual' CHECK (origin IN ('manual','reported')),
 ADD COLUMN interface text CHECK (length(interface) BETWEEN 1 AND 64),
 ADD COLUMN reported_at timestamptz;

-- Последний отчёт collector (что он видит сейчас): интерфейсы, маршруты, соседи и отсечённые сети с причиной.
CREATE TABLE sources.collector_network_reports (
 tenant_id uuid NOT NULL,
 collector_id uuid NOT NULL,
 collector_kind text NOT NULL DEFAULT 'collector' CHECK (collector_kind = 'collector'),
 report_id uuid NOT NULL,
 platform text NOT NULL CHECK (platform IN ('linux','windows')),
 collected_at timestamptz NOT NULL,
 received_at timestamptz NOT NULL DEFAULT now(),
 interfaces jsonb NOT NULL,
 routes jsonb NOT NULL,
 neighbors jsonb NOT NULL,
 ignored jsonb NOT NULL DEFAULT '[]',
 PRIMARY KEY (tenant_id, collector_id),
 FOREIGN KEY (tenant_id, collector_id, collector_kind) REFERENCES sources.sources (tenant_id, source_id, source_kind) ON DELETE RESTRICT
);

CREATE TABLE sources.segment_proposals (
 tenant_id uuid NOT NULL,
 proposal_id uuid NOT NULL,
 collector_id uuid NOT NULL,
 collector_kind text NOT NULL DEFAULT 'collector' CHECK (collector_kind = 'collector'),
 site_id uuid NOT NULL,
 cidr cidr NOT NULL CHECK (family(cidr) = 4 AND masklen(cidr) BETWEEN 8 AND 32),
 reason text NOT NULL CHECK (reason IN ('routed','too_wide','other_collector')),
 via text NOT NULL DEFAULT '' CHECK (length(via) <= 64),
 state text NOT NULL DEFAULT 'proposed' CHECK (state IN ('proposed','accepted','rejected')),
 first_reported timestamptz NOT NULL,
 last_reported timestamptz NOT NULL,
 decided_by text,
 decided_at timestamptz,
 network_ids uuid[] NOT NULL DEFAULT '{}',
 revision platform.uint64 NOT NULL DEFAULT 1,
 PRIMARY KEY (tenant_id, proposal_id),
 UNIQUE (tenant_id, collector_id, cidr),
 FOREIGN KEY (tenant_id, collector_id, collector_kind) REFERENCES sources.sources (tenant_id, source_id, source_kind) ON DELETE RESTRICT,
 FOREIGN KEY (tenant_id, site_id) REFERENCES scope.sites (tenant_id, site_id) ON DELETE RESTRICT
);
CREATE INDEX segment_proposals_open ON sources.segment_proposals (tenant_id, state, last_reported DESC);
