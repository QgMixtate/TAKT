-- C58.13 (итоговый макет 37): платформа «Kubernetes» — кластер как система в «Системах»; объекты снимка:
-- кластер, узлы (host), пространства имён (namespace) и образы контейнеров (image).
ALTER TABLE cmdb.platform_instances DROP CONSTRAINT platform_instances_platform_check;
ALTER TABLE cmdb.platform_instances ADD CONSTRAINT platform_instances_platform_check CHECK (platform IN ('kvm','vsphere','ovirt','redfish','ad','hyperv','proxmox','kubernetes'));
ALTER TABLE cmdb.platform_objects DROP CONSTRAINT platform_objects_kind_check;
ALTER TABLE cmdb.platform_objects ADD CONSTRAINT platform_objects_kind_check CHECK (kind IN ('datacenter','cluster','host','vm','datastore','network','pool','chassis','bmc','computer','namespace','image'));
