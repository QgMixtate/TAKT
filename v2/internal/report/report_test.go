package report

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"image"
	"image/png"
	"io"
	"os"
	"slices"
	"strings"
	"testing"
)

func sample(t *testing.T) Doc {
	var img bytes.Buffer
	if err := png.Encode(&img, image.NewGray(image.Rect(0, 0, 400, 200))); err != nil {
		t.Fatal(err)
	}
	return Doc{Title: "Отчёт <ЦОД> & Ко", Blocks: []Block{
		{Kind: "heading", Text: "Состав"},
		{Kind: "text", Title: "Вывод", Text: "Строка 1\nСтрока <2>"},
		{Kind: "table", Title: "Хосты", Columns: []string{"Имя", "Кол-во"}, Rows: [][]string{{"=cmd()", "12"}, {"a&b", "007"}}},
		{Kind: "map", Title: "Схема", Image: img.Bytes()},
		{Kind: "signatures", Title: "Подписи", Rows: [][]string{{"Администратор", "И. И. Иванов"}}},
	}}
}

// open проверяет, что каждая часть — корректный XML, и возвращает содержимое.
func open(t *testing.T, raw []byte) map[string]string {
	t.Helper()
	z, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, f := range z.File {
		r, _ := f.Open()
		data, _ := io.ReadAll(r)
		if _, dup := out[f.Name]; dup {
			t.Error("duplicate part", f.Name)
		}
		out[f.Name] = string(data)
		if strings.HasSuffix(f.Name, ".png") {
			continue
		}
		for d := xml.NewDecoder(bytes.NewReader(data)); ; {
			if _, err = d.Token(); err == io.EOF {
				break
			} else if err != nil {
				t.Fatalf("%s: %v", f.Name, err)
			}
		}
	}
	return out
}

func save(t *testing.T, name string, raw []byte) {
	if dir := os.Getenv("SURVEYSCAN_TEST_REPORT_DIR"); dir != "" { // посмотреть файлы в Word или LibreOffice
		if err := os.WriteFile(dir+"/"+name, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDocxAndXlsx(t *testing.T) {
	d := sample(t)
	raw, err := Docx(d)
	if err != nil {
		t.Fatal(err)
	}
	save(t, "own.docx", raw)
	doc := open(t, raw)["word/document.xml"]
	if strings.Count(doc, "<w:sectPr>") != 2 || strings.Count(doc, `w:orient="landscape"`) != 1 || !strings.Contains(doc, "Отчёт &lt;ЦОД&gt; &amp; Ко") {
		t.Error("landscape section only for the map, text escaped")
	}
	if raw, err = Xlsx(d); err != nil {
		t.Fatal(err)
	}
	save(t, "own.xlsx", raw)
	sheet := open(t, raw)["xl/worksheets/sheet1.xml"]
	if !strings.Contains(sheet, "<v>12</v>") || strings.Contains(sheet, "<v>007</v>") || strings.Contains(sheet, "<f>") {
		t.Error("numbers typed, codes with leading zeros and formulas kept as text")
	}
	bad := d
	bad.Blocks = []Block{{Kind: "table", Columns: []string{"a"}, Rows: [][]string{{"1", "2"}}}}
	if _, err = Docx(bad); err != ErrDocument {
		t.Error("ragged table must be rejected")
	}
	if _, err = Xlsx(Doc{Title: "x", Blocks: d.Blocks[:2]}); err != ErrDocument {
		t.Error("nothing to export without tables")
	}
}

func TestFillForm(t *testing.T) {
	d := sample(t)
	// форма: метка разбита на фрагменты, блок в таблице, конец раздела в абзаце метки, метка в колонтитуле, лишняя метка
	form, err := Docx(Doc{Title: "форма", Blocks: []Block{{Kind: "text", Text: "x"}}})
	if err != nil {
		t.Fatal(err)
	}
	parts, _ := unpack(form)
	for i, p := range parts {
		switch p.name {
		case "word/document.xml":
			parts[i].data = []byte(xmlH + `<w:document ` + docNS + `><w:body><w:p/>` +
				`<w:p><w:r><w:t>Дата: {{да</w:t></w:r><w:r><w:rPr><w:b/></w:rPr><w:t>та}}, </w:t></w:r><w:r><w:t>{{ вывод }} {{нет такой}}</w:t></w:r></w:p>` +
				`<w:tbl><w:tr><w:tc><w:p><w:r><w:t>{{Таблица: ХОСТЫ}}</w:t></w:r></w:p></w:tc></w:tr></w:tbl>` +
				`<w:p><w:pPr>` + section(true) + `</w:pPr><w:r><w:t>{{Схема}}</w:t></w:r></w:p>` + section(false) + `</w:body></w:document>`)
		case "word/footer1.xml":
			parts[i].data = []byte(xmlH + `<w:ftr ` + docNS + `><w:p><w:r><w:t>{{автор}}</w:t></w:r></w:p></w:ftr>`)
		}
	}
	if form, err = pack(parts); err != nil {
		t.Fatal(err)
	}
	marks, err := Marks(form)
	if err != nil || !slices.Equal(marks, []string{"дата", "вывод", "нет такой", "Таблица: ХОСТЫ", "Схема", "автор"}) {
		t.Fatal(marks, err)
	}
	raw, missing, err := Fill(form, d, map[string]string{"Дата": "24.12.2026", "Автор": "И & К"})
	if err != nil || !slices.Equal(missing, []string{"нет такой"}) {
		t.Fatal(missing, err)
	}
	save(t, "form.docx", raw)
	got := open(t, raw)
	doc := got["word/document.xml"]
	if text := paragraphText(doc); !strings.Contains(text, "Дата: 24.12.2026, Строка 1Строка <2> {{нет такой}}") || !strings.Contains(text, "=cmd()") {
		t.Error(text)
	}
	if strings.Count(doc, "<w:sectPr>") != 2 || !strings.Contains(doc, `r:embed="taktImage1"`) || got["word/media/takt1.png"] == "" ||
		!strings.Contains(got["word/_rels/document.xml.rels"], "taktImage1") || !strings.Contains(got["word/footer1.xml"], "И &amp; К") {
		t.Error("picture, section break and footer of the form")
	}
	for name, bad := range map[string][]byte{"not a zip": []byte("PK"), "no word": func() []byte { b, _ := Xlsx(d); return b }()} {
		if _, err = Marks(bad); err != ErrForm {
			t.Error(name, err)
		}
	}
}

// №313: у ячеек подписей задана ширина — иначе Word сжимает пустую линию для подписи.
func TestDocxSignatureWidths(t *testing.T) {
	raw, err := Docx(sample(t))
	if err != nil {
		t.Fatal(err)
	}
	doc := open(t, raw)["word/document.xml"]
	signs := doc[strings.LastIndex(doc, "<w:tbl>"):]
	if !strings.Contains(signs, `<w:tblLayout w:type="fixed"/>`) || strings.Count(signs, "<w:tcW ") != 3 {
		t.Fatal(signs)
	}
}
