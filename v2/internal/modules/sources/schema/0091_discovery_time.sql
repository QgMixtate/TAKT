-- C58.07 (итоговый макет 14 «Обнаружение»): время запуска у расписания площадки («ежедневно 02:00») и
-- «собрать подробно» у «Сканировать сейчас» — после обследования найденным узлам ставятся цели сбора учётками в области.
ALTER TABLE sources.site_discovery_schedules
 ADD COLUMN at_minute smallint CHECK (at_minute BETWEEN 0 AND 1439),
 ADD CONSTRAINT site_schedule_at_period CHECK (at_minute IS NULL OR schedule_minutes IN (1440, 10080));

ALTER TABLE sources.discovery_runs
 ADD COLUMN collect boolean NOT NULL DEFAULT false,
 ADD COLUMN collect_credential uuid,
 ADD CONSTRAINT discovery_run_collect_credential CHECK (collect OR collect_credential IS NULL);

-- Последний срок запуска по времени суток (UTC, минуты от полуночи) не позже now: ежедневно — сегодня/вчера в at_minute,
-- еженедельно — в тот же день недели, что и изменение расписания.
CREATE FUNCTION sources.discovery_slot(at_minute int, period int, anchor timestamptz, at timestamptz) RETURNS timestamptz
LANGUAGE sql IMMUTABLE AS $$
 SELECT CASE WHEN period = 10080 THEN d - make_interval(days => ((extract(dow FROM d AT TIME ZONE 'UTC')::int - extract(dow FROM anchor AT TIME ZONE 'UTC')::int + 7) % 7)) ELSE d END
 FROM (SELECT CASE WHEN t > at THEN t - interval '1 day' ELSE t END AS d
       FROM (SELECT (date_trunc('day', at AT TIME ZONE 'UTC') + make_interval(mins => at_minute)) AT TIME ZONE 'UTC' AS t) x) y
$$;

-- Название ОС collector из отчёта о сетях (макет 13: «col-msk1-01 · 10.10.0.5 · Astra 1.7»).
ALTER TABLE sources.collector_network_reports
 ADD COLUMN os_name text CHECK (length(os_name) BETWEEN 1 AND 64);
