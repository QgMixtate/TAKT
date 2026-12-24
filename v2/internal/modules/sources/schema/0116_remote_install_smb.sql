-- Owner: sources; №212: удалённая установка по SMB (445/tcp, ADMIN$ и временная служба) — Windows, где закрыт WinRM.
ALTER TABLE sources.remote_installs DROP CONSTRAINT remote_installs_kind_check;
ALTER TABLE sources.remote_installs ADD CONSTRAINT remote_installs_kind_check CHECK (kind IN ('ssh','winrm','smb'));
-- Сбор с Windows без WinRM: winrm_transport='wmi' — WMI по DCOM (135/tcp и динамический порт), сертификатов нет.
ALTER TABLE sources.remote_targets DROP CONSTRAINT remote_targets_winrm_transport_check;
ALTER TABLE sources.remote_targets ADD CONSTRAINT remote_targets_winrm_transport_check CHECK (winrm_transport IN ('https','http_kerberos','wmi')
 AND (winrm_transport <> 'wmi' OR tls_server_name IS NULL AND tls_ca_pem IS NULL AND tls_cert_sha256 IS NULL AND tls_cert_origin IS NULL));
