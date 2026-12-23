-- №87 (решение пользователя 23.12): сырые наблюдения хранятся 30 дней. Подписанное наблюдение по-прежнему нельзя
-- изменить; удалить можно только в транзакции очистки, которая явно отметила себя
-- (set_config('surveyscan.retention','observations',true) — действует до конца транзакции).
CREATE OR REPLACE FUNCTION inventory.immutable_evidence() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='DELETE' AND current_setting('surveyscan.retention', true)='observations' THEN RETURN OLD; END IF;
 RAISE EXCEPTION 'observation evidence is immutable' USING ERRCODE='23514';
END $$;
CREATE INDEX observations_received ON inventory.observations(received_at);
-- Удаление проверяет внешние ключи по наблюдению: без индексов каждая строка — полный просмотр фактов.
CREATE INDEX current_facts_observation ON inventory.current_facts(observation_id);
CREATE INDEX record_facts12_observation ON inventory.record_facts12(observation_id);
CREATE INDEX section_state_attempt ON inventory.section_state(last_attempt_id);
CREATE INDEX section_state_success ON inventory.section_state(last_success_id);
CREATE INDEX record_section_state12_attempt ON inventory.record_section_state12(last_attempt_id);
CREATE INDEX record_section_source_state12_attempt ON inventory.record_section_source_state12(last_attempt_id);
