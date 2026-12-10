package contracts

import (
	"errors"
	"time"
)

// C58.09 — отчёт L2 сетевого устройства (contracts/c58-l2.schema.json): после каждого сбора цели SNMP collector сообщает
// порты (скорость, состояние, счётчики трафика, агрегат LACP), соседей LLDP и таблицу MAC. Подписан ключом collector с
// префиксом L2SignaturePrefix — отдельный машинный канал, как отчёт сетей C58.02; конверт C03 не меняется. Центр по нему
// строит связи устройств на схеме сети (макет 12) и считает загрузку каналов по разнице счётчиков двух отчётов.
const L2SignaturePrefix = "SURVEYSCAN-L2-V1\n"

type L2Port struct {
	Index     int     `json:"index"` // ifIndex
	Name      string  `json:"name"`
	Alias     string  `json:"alias"`
	MAC       string  `json:"mac"`
	SpeedMbps uint64  `json:"speed_mbps"`
	AdminUp   bool    `json:"admin_up"`
	OperUp    bool    `json:"oper_up"`
	InOctets  *uint64 `json:"in_octets,omitempty"` // нет — устройство не отдаёт 64-битные счётчики
	OutOctets *uint64 `json:"out_octets,omitempty"`
	LAG       int     `json:"lag,omitempty"` // ifIndex агрегата LACP, в который входит порт
}

type L2Neighbor struct {
	LocalPort int    `json:"local_port"` // номер порта LLDP (обычно ifIndex)
	ChassisID string `json:"chassis_id"`
	PortID    string `json:"port_id"`
	PortDesc  string `json:"port_desc"`
	SysName   string `json:"sys_name"`
}

type L2MAC struct {
	MAC     string `json:"mac"`
	IfIndex int    `json:"if_index"`
	VLAN    int    `json:"vlan"`
}

type L2Report struct {
	Major       int          `json:"major"`
	ReportID    string       `json:"report_id"`
	Tenant      string       `json:"tenant_id"`
	Source      string       `json:"source_id"`
	Generation  string       `json:"generation_id"`
	Target      string       `json:"target_id"` // цель сбора SNMP (устройство)
	CollectedAt time.Time    `json:"collected_at"`
	SysName     string       `json:"sys_name"`
	SysDescr    string       `json:"sys_descr"`
	Ports       []L2Port     `json:"ports"`
	Neighbors   []L2Neighbor `json:"neighbors"`
	MACs        []L2MAC      `json:"macs"`
}

// Check — ограничения отчёта (как в схеме): до 1024 портов, 512 соседей, 16384 MAC; время — не старше 1 ч и не в
// будущем больше чем на 2 мин; строки — короткие, без управляющих символов.
func (r L2Report) Check(now time.Time) error {
	bad := errors.New("l2 report invalid")
	if r.Major != 1 || !metricsUUID.MatchString(r.ReportID) || !metricsUUID.MatchString(r.Tenant) || !metricsUUID.MatchString(r.Source) || !metricsUUID.MatchString(r.Generation) ||
		!metricsUUID.MatchString(r.Target) || r.CollectedAt.Before(now.Add(-time.Hour)) || r.CollectedAt.After(now.Add(2*time.Minute)) ||
		r.Ports == nil || r.Neighbors == nil || r.MACs == nil || len(r.Ports) > 1024 || len(r.Neighbors) > 512 || len(r.MACs) > 16384 ||
		!l2Text(r.SysName, 255) || !l2Text(r.SysDescr, 512) {
		return bad
	}
	seen := map[int]bool{}
	for _, p := range r.Ports {
		if p.Index < 1 || seen[p.Index] || !l2Text(p.Name, 64) || !l2Text(p.Alias, 128) || !networkMAC.MatchString(p.MAC) || p.LAG < 0 || p.SpeedMbps > 4000000 {
			return bad
		}
		seen[p.Index] = true
	}
	for _, n := range r.Neighbors {
		if n.LocalPort < 1 || !l2Text(n.ChassisID, 64) || !l2Text(n.PortID, 64) || !l2Text(n.PortDesc, 128) || !l2Text(n.SysName, 255) || n.ChassisID == "" {
			return bad
		}
	}
	for _, m := range r.MACs {
		if m.MAC == "" || !networkMAC.MatchString(m.MAC) || m.IfIndex < 0 || m.VLAN < 0 || m.VLAN > 4094 {
			return bad
		}
	}
	return nil
}

func l2Text(s string, max int) bool {
	if len(s) > max {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}
