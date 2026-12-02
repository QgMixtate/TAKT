-- Owner: monitoring; C55.02 ч. 3 (решение пользователя 02.12: «с фильтрацией»): проверки доступности ping/TCP с collector
-- своей площадки — включение и фильтр «системы с критичностью не ниже» (any — все хосты реестра с адресом).
ALTER TABLE monitoring.settings
 ADD COLUMN probe_enabled boolean NOT NULL DEFAULT true,
 ADD COLUMN probe_min_criticality text NOT NULL DEFAULT 'medium' CHECK (probe_min_criticality IN ('any','low','medium','high','critical'));
