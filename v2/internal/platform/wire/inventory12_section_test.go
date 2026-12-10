package wire

import (
	"encoding/json"
	"testing"
)

func TestInventory12WorkerSectionUsesDraftSchema(t *testing.T) {
	v, err := NewInventory12()
	if err != nil {
		t.Fatal(err)
	}
	for _, fixture := range inventory12Fixtures(t) {
		if fixture.ID != "all-sections" {
			continue
		}
		var payload struct {
			Sections []json.RawMessage `json:"sections"`
		}
		if json.Unmarshal(fixture.Payload, &payload) != nil {
			t.Fatal("fixture unavailable")
		}
		for _, b := range payload.Sections {
			section, err := v.Section(b)
			if err != nil || section.Count != len(section.Records) {
				t.Fatal("valid draft section rejected")
			}
			var invalid map[string]any
			json.Unmarshal(b, &invalid)
			invalid["record_count"] = 500
			bad, _ := json.Marshal(invalid)
			if _, err = v.Section(bad); err == nil {
				t.Fatal("worker count mismatch accepted")
			}
		}
	}
	if _, err := v.Section([]byte(`{"name":"updates","password":"canary"}`)); err == nil {
		t.Fatal("arbitrary worker fields accepted")
	}
}

// C58.12: строка «вход» в users_groups — имя, дней со входом за 30 дн (1–30), последний вход в UTC; SID не обязателен.
func TestInventory12UsersGroupsLogon(t *testing.T) {
	v, err := NewInventory12()
	if err != nil {
		t.Fatal(err)
	}
	section := func(row string) []byte {
		return []byte(`{"name":"users_groups","collected_at":"2026-12-10T07:00:00Z","status":"ok","collection_complete":true,"reason_code":"COLLECTED","record_count":1,"records":[` + row + `]}`)
	}
	for row, want := range map[string]bool{
		`{"kind":"logon","name":"CORP\\o.smirnova","sid":"S-1-5-21-1-1104","days":21,"last":"2026-12-10T06:55:00Z"}`: true,
		`{"kind":"logon","name":"ivanov","days":1,"last":"2026-12-09T18:00:00Z"}`:                                    true,
		`{"kind":"logon","name":"ivanov","days":31,"last":"2026-12-09T18:00:00Z"}`:                                   false,
		`{"kind":"logon","name":"ivanov","days":0,"last":"2026-12-09T18:00:00Z"}`:                                    false,
		`{"kind":"logon","name":"ivanov","days":2,"last":"2026-12-09T21:00:00+03:00"}`:                               false,
		`{"kind":"logon","name":"ivanov","days":2}`:                                                                  false,
		`{"kind":"logon","name":"ivanov","days":2,"last":"2026-12-09T18:00:00Z","uid":1000}`:                         false,
	} {
		if _, err := v.Section(section(row)); (err == nil) != want {
			t.Fatalf("%s: accepted=%v, want %v", row, err == nil, want)
		}
	}
}
