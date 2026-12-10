-- C58.07 (итоговый макет 13 «Площадки»): код и адрес площадки — поиск «площадка, код, адрес», шапка карточки.
ALTER TABLE scope.sites
 ADD COLUMN code text NOT NULL DEFAULT '' CHECK (length(code) <= 32 AND code !~ '[\r\n\t]'),
 ADD COLUMN address text NOT NULL DEFAULT '' CHECK (length(address) <= 256 AND address !~ '[\r\n\t]');
