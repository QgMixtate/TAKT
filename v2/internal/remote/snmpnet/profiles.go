package snmpnet

import (
	"strconv"
	"strings"

	"github.com/gosnmp/gosnmp"
)

// Unit — паспорт устройства (шасси, член стека, принтер, ИБП, СХД): производитель, модель, серийный номер.
type Unit struct{ Name, Vendor, Model, Serial string }

// Volume — том устройства хранения (HOST-RESOURCES-MIB hrStorageFixedDisk).
type Volume struct {
	Name        string
	Total, Free uint64
}

const (
	oidEntity     = ".1.3.6.1.2.1.47.1.1.1.1"  // ENTITY-MIB entPhysicalTable
	oidPrtSerial  = ".1.3.6.1.2.1.43.5.1.1.17" // Printer-MIB prtGeneralSerialNumber
	oidHrDevType  = ".1.3.6.1.2.1.25.3.2.1.2"  // HOST-RESOURCES-MIB hrDeviceType
	oidHrDevDescr = ".1.3.6.1.2.1.25.3.2.1.3"  // hrDeviceDescr
	oidHrPrinter  = ".1.3.6.1.2.1.25.3.1.5"    // значение hrDeviceType: принтер
	oidStorage    = ".1.3.6.1.2.1.25.2.3.1"    // hrStorageTable
	oidHrFixed    = ".1.3.6.1.2.1.25.2.1.4"    // значение hrStorageType: постоянный диск
	oidUPS        = ".1.3.6.1.2.1.33.1.1"      // UPS-MIB upsIdent
	oidAPC        = ".1.3.6.1.4.1.318.1.1.1.1" // PowerNet-MIB upsIdent (APC)
	oidSynology   = ".1.3.6.1.4.1.6574.1.5"    // SYNOLOGY-SYSTEM-MIB
	oidQNAP       = ".1.3.6.1.4.1.24681.1.2"   // QNAP NAS-MIB systemInfo
	oidMikroTik   = ".1.3.6.1.4.1.14988.1.1.7" // MIKROTIK-MIB mtxrSystem
	maxUnits      = 64
	maxVolumes    = 256
	entityChassis = 3
	entityStack   = 11
)

func text(p gosnmp.SnmpPDU) string { return strings.TrimSpace(pduString(p)) }

// column — столбец таблицы: индекс строки → значение.
func column(pdus []gosnmp.SnmpPDU, oid string) map[string]gosnmp.SnmpPDU {
	out := map[string]gosnmp.SnmpPDU{}
	for _, p := range pdus {
		if i, ok := suffix(p.Name, oid); ok {
			out[i] = p
		}
	}
	return out
}

// profiles — паспорта и тома. Опрашиваются все известные MIB: устройство отвечает только на свои, остальные пусты.
func profiles(walk func(name, oid string) []gosnmp.SnmpPDU) ([]Unit, []Volume) {
	units := parseEntity(walk("entity", oidEntity))
	scalar := func(name, vendor, oid, model, serial, maker string) {
		v := column(walk(name, oid), oid)
		u := Unit{Name: name, Vendor: vendor, Model: text(v[model]), Serial: text(v[serial])}
		if maker != "" && text(v[maker]) != "" {
			u.Vendor = text(v[maker])
		}
		if u.Model != "" || u.Serial != "" {
			units = append(units, u)
		}
	}
	if len(units) == 0 { // ENTITY-MIB подробнее; фирменные ветви — для устройств без неё
		units = parsePrinter(walk("hr_device_type", oidHrDevType), walk("hr_device", oidHrDevDescr), walk("printer", oidPrtSerial))
		scalar("ups", "APC", oidAPC, "1.1.0", "2.3.0", "")
		if len(units) == 0 {
			scalar("ups", "", oidUPS, "2.0", "", "1.0")
		}
		scalar("nas", "Synology", oidSynology, "1.0", "2.0", "")
		scalar("nas", "QNAP", oidQNAP, "12.0", "", "")
		scalar("router", "MikroTik", oidMikroTik, "8.0", "3.0", "")
	}
	return units[:min(len(units), maxUnits)], parseVolumes(walk("storage", oidStorage))
}

func parseEntity(pdus []gosnmp.SnmpPDU) []Unit {
	class, descr, name, serial := column(pdus, oidEntity+".5"), column(pdus, oidEntity+".2"), column(pdus, oidEntity+".7"), column(pdus, oidEntity+".11")
	vendor, model := column(pdus, oidEntity+".12"), column(pdus, oidEntity+".13")
	var out []Unit
	for _, p := range pdus { // порядок устройства, а не карты
		i, ok := suffix(p.Name, oidEntity+".5")
		if c, _ := pduInt(class[i]); !ok || c != entityChassis && c != entityStack {
			continue
		}
		u := Unit{Name: text(name[i]), Vendor: text(vendor[i]), Model: text(model[i]), Serial: text(serial[i])}
		if u.Name == "" {
			u.Name = text(descr[i])
		}
		if u.Model != "" || u.Serial != "" {
			out = append(out, u)
		}
	}
	return out
}

func parsePrinter(types, descrs, serials []gosnmp.SnmpPDU) []Unit {
	var out []Unit
	descr, serial := column(descrs, oidHrDevDescr), column(serials, oidPrtSerial)
	for _, p := range types {
		i, ok := suffix(p.Name, oidHrDevType)
		if !ok || strings.TrimPrefix(pduOID(p), ".") != oidHrPrinter[1:] {
			continue
		}
		// индекс prtGeneralTable — hrDeviceIndex принтера, но многие отвечают единственной строкой с индексом 1
		s, ok := serial[i]
		if !ok && len(serial) == 1 {
			for _, only := range serial {
				s = only
			}
		}
		if u := (Unit{Name: "printer", Model: text(descr[i]), Serial: text(s)}); u.Model != "" || u.Serial != "" {
			out = append(out, u)
		}
	}
	return out
}

func parseVolumes(pdus []gosnmp.SnmpPDU) []Volume {
	descr, unit := column(pdus, oidStorage+".3"), column(pdus, oidStorage+".4")
	size, used := column(pdus, oidStorage+".5"), column(pdus, oidStorage+".6")
	var out []Volume
	for _, p := range pdus {
		i, ok := suffix(p.Name, oidStorage+".2")
		if !ok || strings.TrimPrefix(pduOID(p), ".") != oidHrFixed[1:] || len(out) == maxVolumes {
			continue
		}
		v := Volume{Name: text(descr[i])}
		block, _ := pduInt(unit[i])
		// счётчики Integer32: у томов больше 2^31 блоков net-snmp отдаёт отрицательное число — это беззнаковые 32 бита
		blocks := func(p gosnmp.SnmpPDU) uint64 { n, _ := pduInt(p); return uint64(uint32(n)) }
		if v.Name == "" || block <= 0 {
			continue
		}
		total, busy := blocks(size[i]), blocks(used[i])
		v.Total, v.Free = total*uint64(block), (total-min(busy, total))*uint64(block)
		out = append(out, v)
	}
	return out
}

func unitName(u Unit, n int) string {
	if u.Name != "" {
		return u.Name
	}
	return "unit " + strconv.Itoa(n+1)
}
