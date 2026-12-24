package agent

import (
	"context"
	"errors"
	"time"

	"github.com/QgMixtate/surveyscan/v2/contracts"
	"github.com/QgMixtate/surveyscan/v2/internal/remote/snmpnet"
)

// SNMPTarget — сетевое устройство по SNMPv3 authPriv или SNMPv2c (C51.03, собирает collector). Ключи — из памяти (collector
// получает их у центра по mTLS перед каждым сбором), не из файлов.
type SNMPTarget struct {
	Addr      string // host:port
	User      string
	AuthProto string // SHA | SHA256 | SHA512
	PrivProto string // AES | AES256 | AES256C
	Community bool   // SNMPv2c: Keys отдаёт community первым значением
	Keys      func(context.Context) (auth, priv []byte, err error)
	// OnL2 — C58.09: порты, счётчики, LLDP и таблица MAC после каждого сбора (отчёт L2 collector); nil — не сообщать
	OnL2 func(contracts.L2Report)
}

type snmpKeys struct {
	auth, priv []byte
}

func (k snmpKeys) Read(_ context.Context, alias string) ([]byte, error) {
	switch alias {
	case "auth", "community":
		return k.auth, nil
	case "priv":
		return k.priv, nil
	}
	return nil, errors.New("unknown alias")
}

// NewSNMPCollect12 — функция сбора для цикла профиля 1.2 (платформа network/snmp).
func NewSNMPCollect12(t SNMPTarget) func(context.Context) (Snapshot, error) {
	return func(ctx context.Context) (Snapshot, error) {
		if t.Keys == nil {
			return Snapshot{}, errors.New("snmp keys provider required")
		}
		auth, priv, err := t.Keys(ctx)
		if err != nil {
			return Snapshot{}, errors.New("snmp credential unavailable from the center")
		}
		p := snmpnet.Profile{User: t.User, AuthProto: t.AuthProto, PrivProto: t.PrivProto, AuthAlias: "auth", PrivAlias: "priv", MinInterval: 20 * time.Millisecond}
		if t.Community {
			p.Community = "community"
		}
		r, err := snmpnet.Collect(ctx, snmpKeys{auth, priv}, t.Addr, p)
		if err != nil {
			return Snapshot{}, err
		}
		return networkSnapshot(r, t.OnL2), nil
	}
}

// networkSnapshot — разделы сетевого устройства и отчёт L2; источник данных — SNMP или командная строка.
func networkSnapshot(r snmpnet.Result, onL2 func(contracts.L2Report)) Snapshot {
	if onL2 != nil {
		rep := snmpnet.L2(r)
		rep.CollectedAt = time.Now().UTC()
		onL2(rep)
	}
	sections := snmpnet.Sections12(r, time.Now())
	return Snapshot{Candidates: snmpnet.Candidates12(sections), Sections: sections}
}
