package collector

import (
	"os"
	"strings"
	"unicode/utf8"
)

// osName — название ОС collector для списка коллекторов (C58.07): PRETTY_NAME из /etc/os-release или, на Windows,
// ProductName из реестра (osNameWindows). Не больше 64 байт, одна строка; не прочиталось — пусто.
func osName() string {
	name := osNameWindows()
	if name == "" {
		if b, e := os.ReadFile("/etc/os-release"); e == nil {
			name = parseOSRelease(string(b))
		}
	}
	return clipOSName(name)
}

func parseOSRelease(text string) string {
	vals := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok {
			vals[k] = strings.Trim(v, `"'`)
		}
	}
	if vals["PRETTY_NAME"] != "" {
		return vals["PRETTY_NAME"]
	}
	return strings.TrimSpace(vals["NAME"] + " " + vals["VERSION_ID"])
}

func clipOSName(s string) string {
	s = strings.Join(strings.FieldsFunc(s, func(r rune) bool { return r == '\x00' || r == '\r' || r == '\n' || r == '\t' }), " ")
	s = strings.TrimSpace(s)
	for len(s) > 64 {
		_, size := utf8.DecodeLastRuneInString(s)
		s = s[:len(s)-size]
	}
	return strings.TrimSpace(s)
}
