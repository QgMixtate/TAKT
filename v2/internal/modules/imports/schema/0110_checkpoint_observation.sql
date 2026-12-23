-- №87: очистка наблюдений проверяет внешний ключ import_checkpoints по наблюдению.
CREATE INDEX import_checkpoints_observation ON imports.import_checkpoints(observation_id);
