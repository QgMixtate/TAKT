package report

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// Xlsx — таблицы отчёта, по листу на таблицу. Значения — строки или числа, формул нет.
func Xlsx(d Doc) ([]byte, error) {
	if err := d.Validate(); err != nil {
		return nil, err
	}
	const ns = `xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"`
	const kind = `application/vnd.openxmlformats-officedocument.spreadsheetml.`
	var parts []part
	var types, sheets, rels strings.Builder
	used := map[string]bool{}
	for _, b := range d.Blocks {
		if b.Kind != "table" {
			continue
		}
		n := len(parts) + 1
		name := sheetName(b.Title, n, used)
		var s strings.Builder
		s.WriteString(xmlH + `<worksheet ` + ns + `><sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews><cols>`)
		for i, c := range b.Columns {
			width := utf8.RuneCountInString(c) + 2
			for _, r := range b.Rows[:min(len(b.Rows), 200)] {
				width = max(width, utf8.RuneCountInString(r[i])+2)
			}
			fmt.Fprintf(&s, `<col min="%d" max="%d" width="%d" customWidth="1"/>`, i+1, i+1, min(width, 60))
		}
		s.WriteString("</cols><sheetData><row>")
		for _, c := range b.Columns {
			s.WriteString(`<c t="inlineStr" s="1"><is><t xml:space="preserve">` + esc(c) + `</t></is></c>`)
		}
		s.WriteString("</row>")
		for _, r := range b.Rows {
			s.WriteString("<row>")
			for _, v := range r {
				if number.MatchString(v) {
					s.WriteString("<c><v>" + v + "</v></c>")
				} else {
					s.WriteString(`<c t="inlineStr"><is><t xml:space="preserve">` + esc(v) + `</t></is></c>`)
				}
			}
			s.WriteString("</row>")
		}
		fmt.Fprintf(&s, `</sheetData><autoFilter ref="A1:%s%d"/></worksheet>`, column(len(b.Columns)), len(b.Rows)+1)
		parts = append(parts, part{fmt.Sprintf("xl/worksheets/sheet%d.xml", n), []byte(s.String())})
		fmt.Fprintf(&types, `<Override PartName="/xl/worksheets/sheet%d.xml" ContentType="%sworksheet+xml"/>`, n, kind)
		fmt.Fprintf(&sheets, `<sheet name="%s" sheetId="%d" r:id="sheet%d"/>`, esc(name), n, n)
		fmt.Fprintf(&rels, `<Relationship Id="sheet%d" Type="%s/worksheet" Target="worksheets/sheet%d.xml"/>`, n, relNS, n)
	}
	if len(parts) == 0 {
		return nil, ErrDocument // выгружать нечего: в отчёте нет таблиц
	}
	const pkg = `http://schemas.openxmlformats.org/package/2006/`
	parts = append([]part{
		{"[Content_Types].xml", []byte(xmlH + `<Types xmlns="` + pkg + `content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="` + kind + `sheet.main+xml"/><Override PartName="/xl/styles.xml" ContentType="` + kind + `styles+xml"/>` + types.String() + `</Types>`)},
		{"_rels/.rels", []byte(xmlH + `<Relationships xmlns="` + pkg + `relationships"><Relationship Id="rId1" Type="` + relNS + `/officeDocument" Target="xl/workbook.xml"/></Relationships>`)},
		{"xl/workbook.xml", []byte(xmlH + `<workbook ` + ns + ` xmlns:r="` + relNS + `"><sheets>` + sheets.String() + `</sheets></workbook>`)},
		{"xl/_rels/workbook.xml.rels", []byte(xmlH + `<Relationships xmlns="` + pkg + `relationships">` + rels.String() + `<Relationship Id="styles1" Type="` + relNS + `/styles" Target="styles.xml"/></Relationships>`)},
		{"xl/styles.xml", []byte(xmlH + `<styleSheet ` + ns + `><fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><name val="Calibri"/></font></fonts><fills count="2"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill></fills><borders count="1"><border/></borders><cellStyleXfs count="1"><xf/></cellStyleXfs><cellXfs count="2"><xf xfId="0"/><xf xfId="0" fontId="1" applyFont="1"/></cellXfs></styleSheet>`)},
	}, parts...)
	return pack(parts)
}

func column(n int) string {
	if n > 26 {
		return string(rune('A'+(n-1)/26-1)) + string(rune('A'+(n-1)%26))
	}
	return string(rune('A' + n - 1))
}

// sheetName — имя листа по правилам Excel: до 31 знака, без []:*?/\, без повторов.
func sheetName(title string, n int, used map[string]bool) string {
	clean := strings.Trim(strings.Map(func(r rune) rune {
		if strings.ContainsRune(`[]:*?/\`, r) || r < 0x20 {
			return ' '
		}
		return r
	}, title), " '")
	r := []rune(clean)
	name := string(r[:min(len(r), 31)])
	if name == "" || used[strings.ToLower(name)] {
		name = fmt.Sprintf("%s %d", string(r[:min(len(r), 26)]), n)
	}
	name = strings.TrimSpace(name)
	used[strings.ToLower(name)] = true
	return name
}
