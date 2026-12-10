-- C58.09 (итоговые макеты 12 и 24): последний отчёт L2 устройства (цель сбора SNMP) — порты, соседи LLDP, таблица MAC — и
-- счётчики трафика портов двух последних отчётов: загрузка канала = разница октетов × 8 / время / скорость порта.
CREATE TABLE sources.l2_devices (
 tenant_id uuid NOT NULL,
 target_id uuid NOT NULL,
 collector_id uuid NOT NULL,
 report_id uuid NOT NULL,
 collected_at timestamptz NOT NULL,
 received_at timestamptz NOT NULL,
 sys_name text NOT NULL,
 sys_descr text NOT NULL,
 ports jsonb NOT NULL CHECK (jsonb_typeof(ports) = 'array'),
 neighbors jsonb NOT NULL CHECK (jsonb_typeof(neighbors) = 'array'),
 macs jsonb NOT NULL CHECK (jsonb_typeof(macs) = 'array'),
 PRIMARY KEY (tenant_id, target_id),
 FOREIGN KEY (tenant_id, target_id) REFERENCES sources.remote_targets (tenant_id, target_id) ON DELETE CASCADE
);

CREATE TABLE sources.l2_counters (
 tenant_id uuid NOT NULL,
 target_id uuid NOT NULL,
 if_index int NOT NULL CHECK (if_index >= 1),
 speed_mbps bigint NOT NULL CHECK (speed_mbps >= 0),
 at timestamptz NOT NULL,
 in_octets numeric(20) NOT NULL,
 out_octets numeric(20) NOT NULL,
 prev_at timestamptz,
 prev_in numeric(20),
 prev_out numeric(20),
 PRIMARY KEY (tenant_id, target_id, if_index),
 FOREIGN KEY (tenant_id, target_id) REFERENCES sources.l2_devices (tenant_id, target_id) ON DELETE CASCADE
);
