-- Owner: access; ISSUES №159 (решения пользователя 03.12, макеты 20–21): «Вход в ТАКТ» в карточке сотрудника.
-- Сотрудник из AD входит паролем AD, роль ему даёт администратор ТАКТ (группы AD не влияют) — снимается ограничение
-- C46.01 «из каталога — только заявитель». Локальная учётка: разовый пароль (срок 24 ч), при первом входе — смена.
ALTER TABLE access.users DROP CONSTRAINT users_directory_requester;
ALTER TABLE access.users ADD COLUMN password_change_required boolean NOT NULL DEFAULT false;
ALTER TABLE access.users ADD COLUMN password_expires_at timestamptz;
ALTER TABLE access.users ADD COLUMN last_login_at timestamptz;
ALTER TABLE access.users ADD CONSTRAINT users_directory_no_local_password CHECK (auth_source = 'local' OR (NOT password_change_required AND password_expires_at IS NULL));
