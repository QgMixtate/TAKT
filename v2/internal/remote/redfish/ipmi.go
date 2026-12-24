package redfish

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	ipmi "github.com/bougou/go-ipmi/pkg/client"
	"github.com/bougou/go-ipmi/pkg/types"
)

// ipmiPort — порт IPMI по стандарту; у цели задан порт HTTPS, поэтому он здесь постоянный (в тестах другой).
var ipmiPort = 623

// CollectIPMI — BMC без Redfish (старые iLO, iDRAC, Supermicro): IPMI 2.0 (RMCP+) с правами User, только чтение.
// IPMI 1.5 и набор шифров 0 (вход без пароля) не используются.
func CollectIPMI(ctx context.Context, t Target) (*Inventory, error) {
	timeout := t.Timeout
	if timeout <= 0 {
		timeout = 3 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	c, e := ipmi.NewClient(t.Host, ipmiPort, t.User, string(t.Password))
	if e != nil {
		return nil, ErrAuth // логин длиннее 16 знаков в IPMI невозможен
	}
	c.WithCipherSuiteID(types.CipherSuiteID17, types.CipherSuiteID3).WithMaxPrivilegeLevel(types.PrivilegeLevelUser).WithTimeout(5 * time.Second).WithRetry(2)
	if e = c.Connect(ctx); e != nil {
		var n net.Error
		if errors.Is(e, context.DeadlineExceeded) || errors.As(e, &n) {
			return nil, ErrNotRedfish // на 623/udp никто не ответил
		}
		return nil, ErrAuth
	}
	defer func() {
		ctx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_ = c.Close(ctx)
	}()
	id, e := c.GetDeviceID(ctx)
	if e != nil {
		return nil, e
	}
	inv := &Inventory{Product: "IPMI", Errors: []string{}}
	bmc := Manager{ID: "BMC", Name: "IPMI", Self: "ipmi", FirmwareVersion: fmt.Sprintf("%d.%02x", id.MajorFirmwareRevision, id.MinorFirmwareRevision)}
	sys := System{Self: "ipmi", Name: "BMC " + t.Host, PowerState: "Off"}
	ch := Chassis{Self: "ipmi", Name: "IPMI"}
	if st, e := c.GetChassisStatus(ctx); e != nil {
		sys.PowerState = ""
		inv.Errors = append(inv.Errors, "chassis:unavailable")
	} else if st.PowerIsOn {
		sys.PowerState = "On"
	}
	if g, e := c.GetSystemGUID(ctx); e == nil {
		sys.UUID = systemUUID(g.GUID)
	}
	if fru, e := c.GetFRU(ctx, 0, ""); e != nil {
		inv.Errors = append(inv.Errors, "system:unavailable")
	} else {
		if p := fru.ProductInfoArea; p != nil {
			sys.Manufacturer, sys.Model, sys.SerialNumber = text(p.Manufacturer), text(p.Name), text(p.SerialNumber)
			ch.AssetTag = text(p.AssetTag)
		}
		if b := fru.BoardInfoArea; b != nil && sys.Manufacturer == "" {
			sys.Manufacturer = text(b.Manufacturer)
		}
		if b := fru.BoardInfoArea; b != nil && sys.Model == "" {
			sys.Model = text(b.ProductName)
		}
		if a := fru.ChassisInfoArea; a != nil {
			ch.SerialNumber = text(a.SerialNumber)
		}
		ch.Manufacturer, ch.Model = sys.Manufacturer, sys.Model
	}
	if sys.Model != "" {
		sys.Name = sys.Model
	}
	sensors, e := c.GetSensors(ctx)
	if e != nil {
		inv.Errors = append(inv.Errors, "sensors:unavailable")
	}
	sensorSummary(&ch, sensors)
	ref := link{ID: "ipmi"}
	sys.Links.Chassis, sys.Links.ManagedBy = []link{ref}, []link{ref}
	inv.Systems, inv.Chassis, inv.Managers = []System{sys}, []Chassis{ch}, []Manager{bmc}
	return inv, nil
}

// sensorSummary — БП, вентиляторы и температуры, как в сводке Power/Thermal у Redfish.
func sensorSummary(ch *Chassis, sensors []*types.Sensor) {
	for _, s := range sensors {
		if s.NotPresent || s.ScanningDisabled || !s.IsReadingValid() {
			continue
		}
		critical := false
		switch s.Threshold.ThresholdStatus {
		case types.SensorThresholdStatus_LCR, types.SensorThresholdStatus_LNR, types.SensorThresholdStatus_UCR, types.SensorThresholdStatus_UNR:
			critical = s.IsThreshold()
		}
		switch s.SensorType {
		case types.SensorTypeTemperature:
			if s.IsThreshold() && s.Value > ch.MaxTempC {
				ch.MaxTempC = s.Value
			}
			if critical {
				ch.TempsBad++
			}
		case types.SensorTypeFan:
			if ch.Fans++; critical {
				ch.FansBad++
			}
		case types.SensorTypePowerSupply: // биты состояния: 0 — БП есть, 1 — отказ, 2 — близок отказ, 3 — нет питания на входе
			if s.IsThreshold() {
				continue
			}
			present, bad := false, false
			for _, ev := range s.DiscreteActiveEvents() {
				present = present || ev == 0
				bad = bad || ev >= 1 && ev <= 3
			}
			if present {
				if ch.PSUs++; bad {
					ch.PSUsBad++
				}
			}
		}
	}
}

func text(b []byte) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if r < 32 || r > 126 {
			return -1
		}
		return r
	}, string(b)))
}

// systemUUID — BIOS UUID из System GUID. Порядок байтов у производителей разный: берётся тот, при котором UUID имеет
// допустимую версию; если подходят несколько или ни одного — пусто, чтобы не сопоставить сервер с чужим хостом.
func systemUUID(raw [16]byte) string {
	found, ambiguous := "", false
	for _, mode := range []types.GUIDMode{types.GUIDModeRFC4122, types.GUIDModeSMBIOS, types.GUIDModeIPMI} {
		u, e := types.ParseGUID(raw[:], mode)
		if e != nil || u.Version() < 1 || u.Version() > 5 || u[8]>>6 != 2 {
			continue
		}
		if strings.HasPrefix(u.String(), "4c4c4544-") { // Dell: начало UUID всегда одно («DELL»), порядок байтов виден сразу
			return u.String()
		}
		if found != "" && found != u.String() {
			ambiguous = true
		}
		found = u.String()
	}
	if ambiguous {
		return ""
	}
	return found
}
