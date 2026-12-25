// Package license — файл лицензии ТАКТ (C56.03): формат, подпись Ed25519 производителя, офлайн-проверка и состояние.
// Закрытый ключ и выпуск — у производителя (cmd/takt-license); в центре — только открытые ключи, вшитые при сборке.
package license

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	Format      = "takt-license-v1"
	GracePeriod = 30 * 24 * time.Hour // рабочая лицензия после срока: 30 дней полной работы, затем только чтение
	TrialPeriod = 30 * 24 * time.Hour // встроенная пробная (решение 25.12, 2а): с первого запуска центра, без файла
	TrialAssets = 250
	TrialSites  = 3
	WarnPercent = 90
	maxFile     = 64 << 10
)

// Modules — модули сверх ядра «Каталог» (C56 §2); ядро есть в любой лицензии.
var Modules = []string{"discovery", "platforms", "monitoring", "warehouse", "itsm", "integrations", "search", "scale"}

// VendorKeys — открытые ключи производителя (base64url, через запятую), вшиваются при сборке выпуска:
// -X github.com/QgMixtate/surveyscan/v2/internal/platform/license.VendorKeys=… Не секрет. Без ключа — только пробная.
var VendorKeys string

var testKeys []ed25519.PublicKey

// TrustKeysForTest — одноразовый ключ производителя в тестах (во время выполнения задать ключ нельзя: только сборкой).
func TrustKeysForTest(keys ...ed25519.PublicKey) { testKeys = keys }

// License — подписанное содержимое файла. Limits: 0 — без ограничения.
type License struct {
	Format    string    `json:"format"`
	ID        string    `json:"license_id"`
	Customer  string    `json:"customer"`
	TenantID  string    `json:"tenant_id"`
	Kind      string    `json:"kind"` // commercial | trial
	IssuedAt  time.Time `json:"issued_at"`
	NotBefore time.Time `json:"not_before"`
	ExpiresAt time.Time `json:"expires_at"`
	Modules   []string  `json:"modules"`
	Limits    Limits    `json:"limits"`
	Versions  Versions  `json:"versions"`
}

type Limits struct {
	Assets int `json:"assets"`
	Sites  int `json:"sites"`
}

// Versions — допустимые старшие номера версий центра, включительно.
type Versions struct {
	FromMajor int `json:"from_major"`
	ToMajor   int `json:"to_major"`
}

// File — то, что лежит на диске у заказчика: подписываются ровно байты payload (без канонизации JSON).
type File struct {
	Payload   string `json:"payload"`   // base64url JSON License
	KeyID     string `json:"key_id"`    // KeyID ключа производителя
	Signature string `json:"signature"` // base64url Ed25519(payload bytes)
}

var (
	ErrFormat    = errors.New("файл лицензии повреждён или не того формата")
	ErrSignature = errors.New("подпись лицензии не проверена ключом производителя")
	ErrTenant    = errors.New("лицензия выдана для другой установки")
	ErrVersion   = errors.New("лицензия не действует для этой версии центра")
	uuidPattern  = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

func KeyID(pub ed25519.PublicKey) string {
	h := sha256.Sum256(pub)
	return hex.EncodeToString(h[:8])
}

// Sign — только у производителя (cmd/takt-license).
func Sign(l License, key ed25519.PrivateKey) ([]byte, error) {
	if e := l.validate(); e != nil {
		return nil, e
	}
	payload, e := json.Marshal(l)
	if e != nil {
		return nil, e
	}
	f := File{Payload: base64.RawURLEncoding.EncodeToString(payload), KeyID: KeyID(key.Public().(ed25519.PublicKey)),
		Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, payload))}
	return json.MarshalIndent(f, "", "  ")
}

func trusted() []ed25519.PublicKey {
	keys := append([]ed25519.PublicKey{}, testKeys...)
	for _, s := range strings.Split(VendorKeys, ",") {
		if raw, e := base64.RawURLEncoding.DecodeString(strings.TrimSpace(s)); e == nil && len(raw) == ed25519.PublicKeySize {
			keys = append(keys, raw)
		}
	}
	return keys
}

// Parse — подпись ключом производителя и строгий разбор; привязку и версию проверяет Check.
func Parse(raw []byte) (License, error) {
	var l License
	var f File
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if len(raw) > maxFile || d.Decode(&f) != nil {
		return l, ErrFormat
	}
	payload, e1 := base64.RawURLEncoding.Strict().DecodeString(f.Payload)
	sig, e2 := base64.RawURLEncoding.Strict().DecodeString(f.Signature)
	if e1 != nil || e2 != nil || len(sig) != ed25519.SignatureSize {
		return l, ErrFormat
	}
	ok := false
	for _, k := range trusted() {
		if KeyID(k) == f.KeyID && ed25519.Verify(k, payload, sig) {
			ok = true
		}
	}
	if !ok {
		return l, ErrSignature
	}
	d = json.NewDecoder(bytes.NewReader(payload))
	d.DisallowUnknownFields()
	if d.Decode(&l) != nil {
		return l, ErrFormat
	}
	return l, l.validate()
}

func (l License) validate() error {
	known := map[string]bool{}
	for _, m := range Modules {
		known[m] = true
	}
	for _, m := range l.Modules {
		if !known[m] {
			return ErrFormat
		}
		delete(known, m) // повтор модуля — ошибка
	}
	if l.Format != Format || !uuidPattern.MatchString(l.ID) || !uuidPattern.MatchString(l.TenantID) || (l.Kind != "commercial" && l.Kind != "trial") ||
		l.Customer == "" || len(l.Customer) > 512 || l.IssuedAt.IsZero() || !l.ExpiresAt.After(l.NotBefore) ||
		l.Limits.Assets < 0 || l.Limits.Sites < 0 || l.Versions.FromMajor < 0 || l.Versions.ToMajor < l.Versions.FromMajor {
		return ErrFormat
	}
	return nil
}

// Check — лицензия этой установки и этой версии центра (version — buildinfo.Version, «1.4.2» или «0.0.0-c56»).
func (l License) Check(tenantID, version string) error {
	if l.TenantID != tenantID {
		return ErrTenant
	}
	major, e := strconv.Atoi(strings.SplitN(version, ".", 2)[0])
	if e != nil || major < l.Versions.FromMajor || major > l.Versions.ToMajor {
		return ErrVersion
	}
	return nil
}

// Mode — что разрешено сейчас.
type Mode string

const (
	Active   Mode = "active"    // всё по лицензии
	Grace    Mode = "grace"     // срок рабочей истёк, льготные 30 дней — всё работает, предупреждение
	ReadOnly Mode = "read_only" // после льготы или пробной: чтение, вход, загрузка лицензии; сбор продолжается
)

// State — действующее состояние установки для центра и Web.
type State struct {
	Kind       string    `json:"kind"`         // commercial | trial | builtin_trial
	Mode       Mode      `json:"mode"`         // active | grace | read_only
	Customer   string    `json:"customer"`     // пусто для встроенной пробной
	LicenseID  string    `json:"license_id"`   // пусто для встроенной пробной
	ExpiresAt  time.Time `json:"expires_at"`   // срок лицензии (или пробной)
	ReadOnlyAt time.Time `json:"read_only_at"` // когда наступит (наступило) «только чтение»
	Modules    []string  `json:"modules"`      // включённые модули сверх ядра
	Limits     Limits    `json:"limits"`
}

// Evaluate — состояние по лицензии (nil — нет файла; not_before не наступил — тоже как без файла) и началу встроенной
// пробной (первый запуск центра).
func Evaluate(l *License, trialStart, now time.Time) State {
	if l == nil || now.Before(l.NotBefore) {
		end := trialStart.Add(TrialPeriod)
		s := State{Kind: "builtin_trial", Mode: Active, ExpiresAt: end, ReadOnlyAt: end, Modules: append([]string{}, Modules...),
			Limits: Limits{Assets: TrialAssets, Sites: TrialSites}}
		if !now.Before(end) {
			s.Mode = ReadOnly
		}
		return s
	}
	s := State{Kind: l.Kind, Mode: Active, Customer: l.Customer, LicenseID: l.ID, ExpiresAt: l.ExpiresAt, ReadOnlyAt: l.ExpiresAt,
		Modules: append([]string{}, l.Modules...), Limits: l.Limits}
	if l.Kind == "commercial" {
		s.ReadOnlyAt = l.ExpiresAt.Add(GracePeriod)
	}
	switch {
	case !now.Before(s.ReadOnlyAt):
		s.Mode = ReadOnly
	case !now.Before(l.ExpiresAt):
		s.Mode = Grace
	}
	return s
}

// Module — включён ли модуль (ядро «core» — всегда).
func (s State) Module(name string) bool {
	if name == "core" {
		return true
	}
	for _, m := range s.Modules {
		if m == name {
			return true
		}
	}
	return false
}

// Allows — можно ли ещё один объект при used уже учтённых (limit 0 — без ограничения).
func Allows(limit, used int) bool { return limit == 0 || used < limit }

// Warn — использование достигло 90 % лимита.
func Warn(limit, used int) bool { return limit > 0 && used*100 >= limit*WarnPercent }
