-- Owner: sources; макеты 49–50 (16.12): удалённая установка сразу на несколько адресов — пакет установок с общим ходом.
-- batch_id объединяет установки одного запуска («Установить · 12»); started_at — когда центр взял установку из очереди
-- (шаг queued → connect), по нему прерванные установки закрываются, а не по времени запроса пакета.
ALTER TABLE sources.remote_installs ADD COLUMN batch_id uuid, ADD COLUMN started_at timestamptz;
UPDATE sources.remote_installs SET batch_id = install_id, started_at = requested_at;
CREATE INDEX remote_installs_batch ON sources.remote_installs (tenant_id, batch_id);
