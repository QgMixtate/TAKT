-- ISSUES №195: удалённая учётка (вход невозможен, логин освобождён); строка остаётся — на неё ссылаются события безопасности.
ALTER TABLE access.users ADD COLUMN removed_at timestamptz;
