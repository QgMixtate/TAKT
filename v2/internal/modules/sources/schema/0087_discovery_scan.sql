-- Owner: sources; C58.03 (decisions/C58-collector-discovery.md, раздел 5): «Обнаружить всё», расписание площадки и
-- «Сканировать сейчас» — адрес, диапазон или подсеть одной формой, только внутри сегмента (решение пользователя 04.12,
-- вопрос 3: D-13 без изменений). Запуск по части сегмента хранит диапазон адресов; пропуски (C21) засчитываются только
-- узлам внутри диапазона. Пробы запуска можно сузить (по умолчанию — пробы сегмента).
ALTER TABLE sources.discovery_runs DROP CONSTRAINT discovery_runs_trigger_check;
ALTER TABLE sources.discovery_runs
 ADD CONSTRAINT discovery_runs_trigger_check CHECK (trigger IN ('manual','schedule','all','site_schedule','scan')),
 ADD COLUMN range_from inet CHECK (range_from IS NULL OR family(range_from) = 4),
 ADD COLUMN range_to inet CHECK (range_to IS NULL OR family(range_to) = 4),
 ADD COLUMN probes text[] CHECK (probes IS NULL OR (cardinality(probes) BETWEEN 1 AND 3 AND probes <@ ARRAY['tcp','arp','icmp'])),
 ADD CONSTRAINT discovery_run_range CHECK ((range_from IS NULL) = (range_to IS NULL) AND (range_from IS NULL OR range_from <= range_to));

-- Расписание обнаружения площадки: все активные сегменты площадки (каждый — своим collector), не чаще раза в час.
CREATE TABLE sources.site_discovery_schedules (
 tenant_id uuid NOT NULL,
 site_id uuid NOT NULL,
 schedule_minutes int NOT NULL CHECK (schedule_minutes BETWEEN 60 AND 10080),
 active boolean NOT NULL DEFAULT true,
 changed_by text NOT NULL,
 changed_at timestamptz NOT NULL DEFAULT now(),
 revision platform.uint64 NOT NULL DEFAULT 1,
 PRIMARY KEY (tenant_id, site_id),
 FOREIGN KEY (tenant_id, site_id) REFERENCES scope.sites (tenant_id, site_id) ON DELETE RESTRICT
);
