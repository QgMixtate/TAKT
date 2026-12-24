-- Owner: sources; №212: удалённая установка по SMB (445/tcp, ADMIN$ и временная служба) — Windows, где закрыт WinRM.
ALTER TABLE sources.remote_installs DROP CONSTRAINT remote_installs_kind_check;
ALTER TABLE sources.remote_installs ADD CONSTRAINT remote_installs_kind_check CHECK (kind IN ('ssh','winrm','smb'));
