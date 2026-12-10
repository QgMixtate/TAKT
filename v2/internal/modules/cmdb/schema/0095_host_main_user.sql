-- C58.12 (итоговый макет 31 «Основной пользователь»): основной пользователь хоста — по входам за 30 дней (строки
-- users_groups kind=logon, C15) или закреплённый вручную. Реестр хостов хранит результат для списка (колонки, поиск,
-- сортировка); ручное закрепление — отдельной таблицей (снимается — снова «по входам»).
CREATE TABLE cmdb.host_main_users (
 tenant_id uuid NOT NULL,
 asset_uid uuid NOT NULL,
 subject_id uuid NOT NULL,
 pinned_by uuid NOT NULL,
 pinned_at timestamptz NOT NULL,
 PRIMARY KEY (tenant_id, asset_uid),
 FOREIGN KEY (tenant_id, asset_uid) REFERENCES assets.assets (tenant_id, asset_uid) ON DELETE RESTRICT
);

ALTER TABLE cmdb.host_registry
 ADD COLUMN main_user_state text NOT NULL DEFAULT 'none' CHECK (main_user_state IN ('none','auto','manual','unmatched')),
 ADD COLUMN main_user_id uuid,
 ADD COLUMN main_user_name text NOT NULL DEFAULT '',
 ADD COLUMN main_user_department text NOT NULL DEFAULT '',
 ADD COLUMN main_user_account text NOT NULL DEFAULT '';
CREATE INDEX host_registry_main_user ON cmdb.host_registry (tenant_id, main_user_id);
