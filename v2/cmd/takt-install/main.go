// takt-install — установка центра TAKT из комплекта закрытого контура (C56.02). Шаг 1: verify.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/QgMixtate/surveyscan/v2/internal/platform/buildinfo"
)

// releaseFingerprint — отпечаток ключа выпуска (не секрет), вшивается при сборке комплекта: -X main.releaseFingerprint=…
var releaseFingerprint string

const usage = `takt-install verify [--bundle КАТАЛОГ] [--fingerprint ОТПЕЧАТОК]
  проверка распакованного комплекта: подпись SHA256SUMS ключом выпуска и SHA-256 каждого файла.
  До распаковки архив проверяется так: gpg --verify takt-<версия>.tar.gz.asc takt-<версия>.tar.gz`

func main() {
	if len(os.Args) == 2 && (os.Args[1] == "version" || os.Args[1] == "--version") {
		if e := buildinfo.Print(os.Stdout, "takt-install"); e != nil {
			os.Exit(1)
		}
		return
	}
	if len(os.Args) < 2 || os.Args[1] != "verify" {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	os.Exit(verify(os.Args[2:]))
}

func verify(args []string) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	exe, _ := os.Executable()
	bundle := fs.String("bundle", filepath.Dir(exe), "каталог распакованного комплекта")
	trusted := fs.String("fingerprint", releaseFingerprint, "отпечаток ключа выпуска")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, usage)
		return 2
	}
	n, e := verifyBundle(*bundle, *trusted)
	if e != nil {
		fmt.Fprintln(os.Stderr, "takt-install: комплект не прошёл проверку:", e)
		return 1
	}
	fmt.Printf("takt-install: комплект проверен — %d файлов, подпись ключа %s\n", n, *trusted)
	return 0
}
