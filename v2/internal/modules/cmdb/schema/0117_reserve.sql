-- Owner: cmdb; S10 (макеты 72–73): резервирование компонента (минимум работающих хостов) и вид зависимости системы.
ALTER TABLE cmdb.components ADD COLUMN min_hosts integer CHECK (min_hosts BETWEEN 1 AND 100000);
-- Прежние связи — информационные: цвета систем после обновления не меняются.
ALTER TABLE cmdb.relations
 ADD COLUMN impact text NOT NULL DEFAULT 'info' CHECK (impact IN ('required','reserve','info')),
 ADD COLUMN to_component_id uuid,
 ADD COLUMN reserve_group text CHECK (length(reserve_group) BETWEEN 1 AND 128),
 ADD COLUMN reserve_min integer CHECK (reserve_min BETWEEN 1 AND 100),
 ADD FOREIGN KEY (tenant_id, to_component_id) REFERENCES cmdb.components(tenant_id, component_id) ON DELETE RESTRICT,
 ADD CHECK (relation_type = 'depends_on' OR (impact = 'info' AND to_component_id IS NULL)),
 ADD CHECK ((impact = 'reserve') = (reserve_group IS NOT NULL) AND (reserve_group IS NULL) = (reserve_min IS NULL));
DROP INDEX cmdb.relation_active_edge;
CREATE UNIQUE INDEX relation_active_edge ON cmdb.relations (tenant_id, relation_type,
 COALESCE(from_asset_uid, from_service_uid), COALESCE(to_component_id, to_asset_uid, to_service_uid)) WHERE valid_to IS NULL;
