-- Owner: responsibility; 16.12 (макет 55, просьба пользователя: «как добавлять пользователя из AD … отдельной вкладкой
-- выводить пользователи AD»). Синхронизация хранит всех пользователей каталога (без паролей); в оргструктуру попадают
-- все (режим каталога people=all, как раньше) или только выбранные администратором (people=selected, selected=true).
CREATE TABLE responsibility.directory_people (
 tenant_id uuid NOT NULL REFERENCES access.tenants(tenant_id) ON DELETE RESTRICT,
 external_id text NOT NULL CHECK (length(external_id) BETWEEN 1 AND 128),
 login text NOT NULL DEFAULT '' CHECK (length(login) <= 256),
 name text NOT NULL CHECK (length(name) BETWEEN 1 AND 512),
 mail text NOT NULL DEFAULT '' CHECK (length(mail) <= 512),
 ou text NOT NULL DEFAULT '' CHECK (length(ou) <= 1024),
 disabled boolean NOT NULL,
 selected boolean NOT NULL DEFAULT false,
 seen_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY (tenant_id, external_id)
);
CREATE INDEX directory_people_name ON responsibility.directory_people(tenant_id, name, external_id);
