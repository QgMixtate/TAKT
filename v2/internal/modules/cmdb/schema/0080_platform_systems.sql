-- Owner: cmdb; C57.04 (решение пользователя 02.12, макеты 13–15): отдельного раздела «Платформы» нет — экземпляр
-- платформы (vCenter, zVirt, KVM, Hyper-V, AD) после первого снимка становится системой в «Системах» с меткой
-- «платформа · <вид>». Связь экземпляра с его системой; если систему вывели вручную — не создаётся заново.
ALTER TABLE cmdb.platform_instances ADD COLUMN service_uid uuid;
ALTER TABLE cmdb.platform_instances ADD CONSTRAINT platform_instance_service FOREIGN KEY (tenant_id, service_uid) REFERENCES cmdb.services(tenant_id, service_uid) ON DELETE RESTRICT;
CREATE UNIQUE INDEX platform_instance_service_once ON cmdb.platform_instances (tenant_id, service_uid) WHERE service_uid IS NOT NULL;
