-- Owner: sources; макеты 63–64 (decisions/final-mockups): ход сканирования — collector во время прохода сообщает,
-- сколько адресов пройдено и кто ответил (progress_*), «Остановить» снимает запуск; итог — сколько узлов поставлено
-- на подробный сбор (collected). №213: сегмент своей подсети нового collector сканируется сразу (trigger new_segment).
ALTER TABLE sources.discovery_runs DROP CONSTRAINT discovery_runs_trigger_check;
ALTER TABLE sources.discovery_runs
 ADD CONSTRAINT discovery_runs_trigger_check CHECK (trigger IN ('manual','schedule','all','site_schedule','scan','new_segment')),
 ADD COLUMN progress_done int CHECK (progress_done >= 0),
 ADD COLUMN progress_found int CHECK (progress_found >= 0),
 ADD COLUMN progress_new int CHECK (progress_new >= 0),
 ADD COLUMN progress_at timestamptz,
 ADD COLUMN collected int CHECK (collected >= 0);
