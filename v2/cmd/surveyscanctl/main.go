package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/QgMixtate/surveyscan/v2/internal/platform/buildinfo"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/wire"
	"github.com/QgMixtate/surveyscan/v2/internal/portable"
	"github.com/QgMixtate/surveyscan/v2/internal/usercli"
)

// portableVerify — проверка незашифрованного пакета portable без центра (подпись manifest, записи 1.2) по открытому
// ключу из init (раньше — `surveyscan-portable verify` на Go; Go-portable выведен, C52). Зашифрованный пакет
// проверяет импорт в центре.
func portableVerify(args []string) int {
	fs := flag.NewFlagSet("portable-verify", flag.ContinueOnError)
	pkg := fs.String("package", "", "файл пакета")
	pubKey := fs.String("public-key", "", "base64url открытого ключа из init")
	if fs.Parse(args) != nil || *pkg == "" {
		fmt.Fprintln(os.Stderr, "portable-verify --package ФАЙЛ --public-key КЛЮЧ")
		return 2
	}
	data, err := os.ReadFile(*pkg)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if portable.Encrypted(data) {
		id, err := portable.EnvelopeKeyID(data)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		fmt.Printf("ENCRYPTED: package for centre key %s (%d bytes); signature and records are verified on import\n", id, len(data))
		return 0
	}
	pub, err := base64.RawURLEncoding.DecodeString(*pubKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		fmt.Fprintln(os.Stderr, "--public-key: нужен base64url открытого ключа из init")
		return 2
	}
	v, err := wire.NewInventory12()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	key := ed25519.PublicKey(pub)
	res, err := portable.Import(data, map[string]ed25519.PublicKey{portable.KeyID(key): key}, portable.Known{}, portable.DefaultLimits(), v)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	fmt.Printf("VERIFIED: source_id=%s observations=%d accepted=%d quarantined=%d\n", res.Manifest.SourceID, len(res.Manifest.Items), len(res.Accepted), len(res.Quarantined))
	for _, q := range res.Quarantined {
		fmt.Printf("  quarantined %s: %s\n", q.ID, q.Reason)
	}
	return 0
}

func main() {
	if len(os.Args) == 2 && (os.Args[1] == "version" || os.Args[1] == "--version") {
		if e := buildinfo.Print(os.Stdout, "cli"); e != nil {
			os.Exit(5)
		}
		return
	}
	if len(os.Args) >= 2 && os.Args[1] == "portable-verify" {
		os.Exit(portableVerify(os.Args[2:]))
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	os.Exit(usercli.Run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}
