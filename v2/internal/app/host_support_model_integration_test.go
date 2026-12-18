//go:build integration

package app_test

import "testing"

// №183: «Хосты → Поддержка», столбец «Оборудование» — модель ПК, а не версия прошивки: как в карточке (№89), значение
// model записи bios без пробела («2.19.1») и записи «BIOS» Windows-агента («Q70 Ver. 01.29.01», №201) — версия BIOS
// и не показывается.
func TestHostSupportHardwareModel(t *testing.T) {
	f := registrySetup(t)
	if _, err := f.registry.ConfigureInventoryProtocol12(true); err != nil {
		t.Fatal(err)
	}
	o := testObservation12(t, f, "1")
	for i := range o.Sections {
		if o.Sections[i].Name == "hardware" {
			o.Sections[i].Records = []map[string]any{
				{"kind": "bios", "name": "BIOS", "vendor": "American Megatrends", "model": "Q70 Ver. 01.29.01"},
				{"kind": "bios", "name": "System", "vendor": "Dell Inc.", "model": "PowerEdge R640"},
			}
			o.Sections[i].Count = 2
		}
	}
	res := f.ingest(t, o)
	if res.AssetID == nil {
		t.Fatalf("asset: %+v", res)
	}
	if e := f.registry.RefreshHostRegistry(f.ctx, tenant, []string{*res.AssetID}); e != nil {
		t.Fatal(e)
	}
	page, err := f.registry.HostSupport(f.ctx, f.identity, "", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range page.Items {
		if x.AssetUID == *res.AssetID {
			if x.Hardware != "PowerEdge R640" {
				t.Fatalf("hardware = %q, want the system model", x.Hardware)
			}
			return
		}
	}
	t.Fatalf("host missing: %+v", page.Items)
}
