-- Owner: assets; C56.03 (решение 25.12, 4а): лимит активов лицензии исчерпан — наблюдение записано, запись источника
-- ждёт; актив создаётся при следующем наблюдении, когда лимит позволит. Число ждущих видно администратору.
CREATE TABLE assets.license_waiting (
 tenant_id uuid NOT NULL,
 source_record_key uuid NOT NULL,
 since timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY (tenant_id, source_record_key),
 FOREIGN KEY (tenant_id, source_record_key) REFERENCES assets.source_records (tenant_id, source_record_key) ON DELETE CASCADE
);
