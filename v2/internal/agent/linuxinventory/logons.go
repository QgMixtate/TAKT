package linuxinventory

import (
	"sort"
	"strings"
	"time"
)

// C58.12 (итоговый макет 31 «Основной пользователь»): входы за 30 дней из вывода `last --time-format iso -w`
// (util-linux и wtmpdb). По учётной записи — число разных дней со входом (дата по времени записи) и последний вход
// (UTC). Псевдозаписи (reboot, shutdown, runlevel), заголовок и итог («wtmp begins …») пропускаются. Не больше
// maxLogons учётных записей: по убыванию дней, затем последнего входа, затем имени.

const maxLogons = 256

// LogonWindow — окно учёта входов.
const LogonWindow = 30 * 24 * time.Hour

var logonPseudo = map[string]bool{"reboot": true, "shutdown": true, "runlevel": true, "wtmp": true, "wtmpdb": true, "btmp": true}

func logonTime(s string) (time.Time, bool) {
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05-0700"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// Logons разбирает вывод last; now — момент сбора.
func Logons(text string, now time.Time) []Row {
	type acc struct {
		days map[string]bool
		last time.Time
	}
	by := map[string]*acc{}
	for _, l := range lines(text) {
		f := strings.Fields(l)
		if len(f) < 3 || logonPseudo[f[0]] {
			continue
		}
		name := clean(f[0], 256)
		if name == "" {
			continue
		}
		for _, x := range f[1:] {
			t, ok := logonTime(x)
			if !ok {
				continue
			}
			if t.After(now.Add(time.Hour)) || !t.After(now.Add(-LogonWindow)) {
				break
			}
			a := by[name]
			if a == nil {
				a = &acc{days: map[string]bool{}}
				by[name] = a
			}
			a.days[x[:10]] = true
			if t.After(a.last) {
				a.last = t
			}
			break
		}
	}
	names := make([]string, 0, len(by))
	for n := range by {
		names = append(names, n)
	}
	sort.Slice(names, func(i, j int) bool {
		a, b := by[names[i]], by[names[j]]
		if len(a.days) != len(b.days) {
			return len(a.days) > len(b.days)
		}
		if !a.last.Equal(b.last) {
			return a.last.After(b.last)
		}
		return names[i] < names[j]
	})
	rows := []Row{}
	for _, n := range names {
		if len(rows) >= maxLogons {
			break
		}
		a := by[n]
		rows = append(rows, Row{"kind": "logon", "name": n, "days": min(len(a.days), 30), "last": a.last.UTC().Format("2006-01-02T15:04:05Z")})
	}
	return rows
}
