-- Owner: cmdb; макет 65 «Новая система → Хосты»: правило автопривязки по метке хоста (pattern — label_id).
ALTER TABLE cmdb.binding_rules DROP CONSTRAINT binding_rules_kind_check;
ALTER TABLE cmdb.binding_rules ADD CONSTRAINT binding_rules_kind_check CHECK (kind IN ('subnet','hostname_glob','ad_ou','software','asset_class','label'));
