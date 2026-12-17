-- Owner: sources; ISSUES №193: версия агента/коллектора, как он сам её сообщает в заголовке User-Agent машинных
-- запросов (surveyscan-agent/… , surveyscan-collector/…). Контракт C03 не меняется; старые сборки — NULL («неизвестна»).
ALTER TABLE sources.sources ADD COLUMN reported_version text CHECK (reported_version ~ '^[0-9A-Za-z._+-]{1,64}$'),
 ADD COLUMN reported_version_at timestamptz;
