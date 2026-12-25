package license

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

const tenant = "11111111-2222-4333-8444-555555555555"

func sample(now time.Time) License {
	return License{Format: Format, ID: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", Customer: "ООО Пример", TenantID: tenant, Kind: "commercial",
		IssuedAt: now, NotBefore: now.Add(-time.Hour), ExpiresAt: now.Add(365 * 24 * time.Hour), Modules: []string{"discovery", "itsm"},
		Limits: Limits{Assets: 1000, Sites: 5}, Versions: Versions{FromMajor: 0, ToMajor: 1}}
}

func TestSignParseCheck(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	otherPub, otherKey, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now().UTC().Truncate(time.Second)
	raw, e := Sign(sample(now), key)
	if e != nil {
		t.Fatal(e)
	}
	TrustKeysForTest()
	if _, e = Parse(raw); e != ErrSignature {
		t.Fatalf("без доверенного ключа: %v", e)
	}
	VendorKeys = base64.RawURLEncoding.EncodeToString(otherPub) + "," + base64.RawURLEncoding.EncodeToString(pub)
	defer func() { VendorKeys = "" }()
	l, e := Parse(raw)
	if e != nil || l.Customer != "ООО Пример" || l.Limits.Assets != 1000 {
		t.Fatalf("верная лицензия: %v %+v", e, l)
	}
	if l.Check(tenant, "1.4.2") != nil || l.Check("99999999-2222-4333-8444-555555555555", "1.0.0") != ErrTenant ||
		l.Check(tenant, "2.0.0") != ErrVersion || l.Check(tenant, "0.0.0-c56") != nil || l.Check(tenant, "dev") != ErrVersion {
		t.Fatal("Check")
	}

	var f File
	json.Unmarshal(raw, &f)
	payload, _ := base64.RawURLEncoding.DecodeString(f.Payload)
	forged := strings.Replace(string(payload), `"assets":1000`, `"assets":0`, 1)
	f.Payload = base64.RawURLEncoding.EncodeToString([]byte(forged))
	bad, _ := json.Marshal(f)
	if _, e = Parse(bad); e != ErrSignature {
		t.Fatalf("изменённый лимит: %v", e)
	}
	resigned, _ := Sign(sample(now), otherKey) // чужой ключ из списка доверенных не делает подпись своего ключа
	json.Unmarshal(resigned, &f)
	f.KeyID = KeyID(pub)
	bad, _ = json.Marshal(f)
	if _, e = Parse(bad); e != ErrSignature {
		t.Fatalf("подпись другим ключом под чужим key_id: %v", e)
	}
	for _, broken := range []string{"", "{}", `{"payload":"x","key_id":"y","signature":"z"}`, string(raw[:len(raw)-2])} {
		if _, e = Parse([]byte(broken)); e == nil {
			t.Fatalf("принят %q", broken)
		}
	}
	for _, mutate := range []func(*License){
		func(l *License) { l.Modules = []string{"unknown"} },
		func(l *License) { l.Modules = []string{"itsm", "itsm"} },
		func(l *License) { l.Limits.Assets = -1 },
		func(l *License) { l.ExpiresAt = l.NotBefore },
		func(l *License) { l.TenantID = "x" },
		func(l *License) { l.Kind = "free" },
	} {
		l := sample(now)
		mutate(&l)
		if _, e = Sign(l, key); e == nil {
			t.Fatalf("неверная лицензия подписана: %+v", l)
		}
	}
}

func TestEvaluate(t *testing.T) {
	now := time.Date(2027, 1, 10, 0, 0, 0, 0, time.UTC)
	day := 24 * time.Hour
	s := Evaluate(nil, now.Add(-10*day), now)
	if s.Kind != "builtin_trial" || s.Mode != Active || s.Limits != (Limits{TrialAssets, TrialSites}) || !s.Module("scale") || !s.Module("core") {
		t.Fatalf("пробная: %+v", s)
	}
	if Evaluate(nil, now.Add(-31*day), now).Mode != ReadOnly {
		t.Fatal("пробная после 30 дней — только чтение")
	}
	l := sample(now)
	l.ExpiresAt = now.Add(day)
	if s = Evaluate(&l, now.Add(-100*day), now); s.Mode != Active || s.Module("warehouse") || !s.Module("itsm") || s.ReadOnlyAt != l.ExpiresAt.Add(GracePeriod) {
		t.Fatalf("рабочая: %+v", s)
	}
	if Evaluate(&l, now, now.Add(2*day)).Mode != Grace || Evaluate(&l, now, now.Add(32*day)).Mode != ReadOnly {
		t.Fatal("льготный период и только чтение")
	}
	l.Kind = "trial"
	if Evaluate(&l, now, now.Add(2*day)).Mode != ReadOnly {
		t.Fatal("пробная файлом — без льготы")
	}
	l.NotBefore = now.Add(day)
	if Evaluate(&l, now, now).Kind != "builtin_trial" {
		t.Fatal("not_before в будущем — как без файла")
	}
	if !Allows(0, 1e6) || !Allows(10, 9) || Allows(10, 10) || Warn(10, 8) || !Warn(10, 9) || Warn(0, 100) {
		t.Fatal("лимиты")
	}
}
