-- C58.14 (итоговый макет 36): облака РФ — Yandex Cloud, VK Cloud, SberCloud как платформы снимков C57. Учётная запись
-- облака — экземпляр платформы и система «<облако> · <имя>»; объекты снимка: каталог или проект (folder), ВМ, диски,
-- сети и подсети, группы безопасности, внешние адреса.
ALTER TABLE cmdb.platform_instances DROP CONSTRAINT platform_instances_platform_check;
ALTER TABLE cmdb.platform_instances ADD CONSTRAINT platform_instances_platform_check CHECK (platform IN ('kvm','vsphere','ovirt','redfish','ad','hyperv','proxmox','kubernetes','yandex_cloud','vk_cloud','sber_cloud'));
ALTER TABLE cmdb.platform_objects DROP CONSTRAINT platform_objects_kind_check;
ALTER TABLE cmdb.platform_objects ADD CONSTRAINT platform_objects_kind_check CHECK (kind IN ('datacenter','cluster','host','vm','datastore','network','pool','chassis','bmc','computer','namespace','image','folder','disk','subnet','security_group','address'));
