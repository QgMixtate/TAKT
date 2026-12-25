// takt-license — утилита производителя: ключ подписи и выпуск файлов лицензии ТАКТ (C56.03). Закрытый ключ — файл
// у производителя (0600), в репозиторий, CI выпуска и к заказчику не попадает; в центр вшивается только открытый ключ.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/license"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/privatefile"
)

const usage = `takt-license keygen --out КЛЮЧ
    новый ключ подписи (файл 0600); печатает открытый ключ для сборки центра (make LICENSE_KEYS=…)
takt-license issue --key КЛЮЧ --customer ЗАКАЗЧИК --tenant ID_УСТАНОВКИ [--kind commercial|trial] --days N
    [--modules all|discovery,itsm,…] [--assets N] [--sites N] [--to-major N] --out ФАЙЛ
    --tenant new — новый ID для установки с нуля (takt-install install --license ФАЙЛ);
    лимит 0 — без ограничения; модули: ` + "discovery, platforms, monitoring, warehouse, itsm, integrations, search, scale" + `
takt-license show --file ФАЙЛ --public-key КЛЮЧ
    проверка подписи и содержимое`

func main() {
	commands := map[string]func([]string) error{"keygen": keygen, "issue": issue, "show": show}
	if len(os.Args) < 2 || commands[os.Args[1]] == nil {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	if e := commands[os.Args[1]](os.Args[2:]); e != nil {
		fmt.Fprintln(os.Stderr, "takt-license:", e)
		os.Exit(1)
	}
}

func parse(fs *flag.FlagSet, args []string) {
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
}

func keygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	out := fs.String("out", "", "файл закрытого ключа")
	parse(fs, args)
	if *out == "" {
		return errors.New("--out обязателен")
	}
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		return e
	}
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	f, e := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if e != nil {
		return e // в том числе: файл уже есть — ключ не перезаписывается
	}
	if _, e = f.Write(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})); e == nil {
		e = f.Sync()
	}
	if e2 := f.Close(); e == nil {
		e = e2
	}
	if e != nil {
		return e
	}
	fmt.Printf("открытый ключ (make LICENSE_KEYS=… при сборке центра и комплекта — TAKT_LICENSE_KEYS): %s\nkey_id: %s\n", base64.RawURLEncoding.EncodeToString(pub), license.KeyID(pub))
	return nil
}

func loadKey(path string) (ed25519.PrivateKey, error) {
	raw, e := privatefile.Read(path, 4096) // 0600, обычный файл
	if e != nil {
		return nil, errors.New("ключ подписи: нужен обычный файл, доступный только владельцу")
	}
	b, _ := pem.Decode(raw)
	if b == nil {
		return nil, errors.New("ключ подписи: не PEM")
	}
	k, e := x509.ParsePKCS8PrivateKey(b.Bytes)
	key, ok := k.(ed25519.PrivateKey)
	if e != nil || !ok {
		return nil, errors.New("ключ подписи: не Ed25519")
	}
	return key, nil
}

func issue(args []string) error {
	fs := flag.NewFlagSet("issue", flag.ContinueOnError)
	keyFile := fs.String("key", "", "")
	customer := fs.String("customer", "", "")
	tenant := fs.String("tenant", "", "")
	kind := fs.String("kind", "commercial", "")
	days := fs.Int("days", 0, "")
	modules := fs.String("modules", "", "")
	assets := fs.Int("assets", 0, "")
	sites := fs.Int("sites", 0, "")
	toMajor := fs.Int("to-major", 1, "")
	out := fs.String("out", "", "")
	parse(fs, args)
	if *days < 1 || *out == "" {
		return errors.New("нужны --days ≥ 1 и --out")
	}
	key, e := loadKey(*keyFile)
	if e != nil {
		return e
	}
	list := []string{}
	if *modules == "all" {
		list = append(list, license.Modules...)
	} else if *modules != "" {
		for _, m := range strings.Split(*modules, ",") {
			list = append(list, strings.TrimSpace(m))
		}
	}
	if *tenant == "new" {
		*tenant = identifier.New()
	}
	now := time.Now().UTC().Truncate(time.Second)
	l := license.License{Format: license.Format, ID: identifier.New(), Customer: *customer, TenantID: strings.ToLower(*tenant), Kind: *kind,
		IssuedAt: now, NotBefore: now.Add(-24 * time.Hour), ExpiresAt: now.AddDate(0, 0, *days), Modules: list,
		Limits: license.Limits{Assets: *assets, Sites: *sites}, Versions: license.Versions{FromMajor: 0, ToMajor: *toMajor}}
	raw, e := license.Sign(l, key)
	if e != nil {
		return fmt.Errorf("лицензия не выпущена: %w (заказчик, ID установки, тип, модули, лимиты)", e)
	}
	if e = os.WriteFile(*out, append(raw, '\n'), 0o644); e != nil {
		return e
	}
	fmt.Printf("%s: лицензия %s для %s до %s, ID установки %s\n", *out, l.ID, l.Customer, l.ExpiresAt.Format("2006-01-02"), l.TenantID)
	return nil
}

func show(args []string) error {
	fs := flag.NewFlagSet("show", flag.ContinueOnError)
	file := fs.String("file", "", "")
	pub := fs.String("public-key", "", "")
	parse(fs, args)
	raw, e := os.ReadFile(*file)
	if e != nil {
		return e
	}
	license.VendorKeys = *pub
	l, e := license.Parse(raw)
	if e != nil {
		return e
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(l)
}
