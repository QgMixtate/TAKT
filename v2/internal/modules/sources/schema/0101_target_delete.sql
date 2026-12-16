-- Owner: sources; 16.12 (решение пользователя): цель сбора удаляется из центра. Если узел найден обследованием,
-- автосбор больше не заводит для него цель, пока администратор не вернёт автосбор узла (снимает отметку).
ALTER TABLE sources.discovery_hosts
 ADD COLUMN auto_excluded_at timestamptz,
 ADD COLUMN auto_excluded_by text CHECK (length(auto_excluded_by) <= 128);
-- Источник удаляется из центра (16.12): сертификат отзывается, источник уходит из списка «Источников»; запись остаётся
-- для истории и происхождения данных хостов (observations ссылаются на source_id).
ALTER TABLE sources.sources
 ADD COLUMN removed_at timestamptz,
 ADD COLUMN removed_by text CHECK (length(removed_by) <= 128);
