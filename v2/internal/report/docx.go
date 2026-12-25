package report

import (
	"bytes"
	"fmt"
	"html"
	"image/png"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	docNS = `xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"`
	xmlH  = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` + "\n"
	relNS = `http://schemas.openxmlformats.org/officeDocument/2006/relationships`
	ooxml = `application/vnd.openxmlformats-officedocument.wordprocessingml.`
	// A4 с полями 20 и 15 мм, в twips (1/1440 дюйма)
	pageShort, pageLong, marginL, marginR = 11906, 16838, 1134, 851
	emuPerTwip                            = 635
)

type media struct {
	images [][]byte
}

func runs(text, props string) string {
	var b strings.Builder
	b.WriteString("<w:r>" + props)
	for i, line := range strings.Split(text, "\n") {
		if i > 0 {
			b.WriteString("<w:br/>")
		}
		b.WriteString(`<w:t xml:space="preserve">` + esc(line) + "</w:t>")
	}
	return b.String() + "</w:r>"
}

func paragraph(text, pPr, rPr string) string { return "<w:p>" + pPr + runs(text, rPr) + "</w:p>" }

// xml — содержимое блока без заголовка; width — доступная ширина в twips. Стили формы пользователя неизвестны,
// поэтому оформление задано прямо.
func (m *media) xml(b Block, width, height int) string {
	switch b.Kind {
	case "table":
		return table(b)
	case "signatures":
		var s strings.Builder
		cols := []int{width * 38 / 100, width * 27 / 100, width * 35 / 100} // №313: без явной ширины ячеек Word сжимает пустую линию подписи
		fmt.Fprintf(&s, `<w:tbl><w:tblPr><w:tblW w:w="%d" w:type="dxa"/><w:tblLayout w:type="fixed"/></w:tblPr><w:tblGrid><w:gridCol w:w="%d"/><w:gridCol w:w="%d"/><w:gridCol w:w="%d"/></w:tblGrid>`, cols[0]+cols[1]+cols[2], cols[0], cols[1], cols[2])
		for _, r := range b.Rows {
			s.WriteString(`<w:tr><w:trPr><w:cantSplit/><w:trHeight w:val="700"/></w:trPr>`)
			for i, v := range []string{r[0], "", r[1]} {
				line := ""
				if i == 1 {
					line = `<w:tcBorders><w:bottom w:val="single" w:sz="4" w:space="0" w:color="000000"/></w:tcBorders>`
				}
				fmt.Fprintf(&s, `<w:tc><w:tcPr><w:tcW w:w="%d" w:type="dxa"/>`, cols[i])
				s.WriteString(line + `<w:vAlign w:val="bottom"/></w:tcPr>` + paragraph(v, "", "") + `</w:tc>`)
			}
			s.WriteString("</w:tr>")
		}
		return s.String() + "</w:tbl><w:p/>"
	case "map":
		c, _ := png.DecodeConfig(bytes.NewReader(b.Image)) // проверено в Validate
		m.images = append(m.images, b.Image)
		n := len(m.images)
		cx, cy := width*emuPerTwip, width*emuPerTwip*c.Height/c.Width
		if limit := height * emuPerTwip; cy > limit {
			cx, cy = limit*c.Width/c.Height, limit
		}
		name := esc("Схема сети " + b.Title)
		return fmt.Sprintf(`<w:p><w:pPr><w:jc w:val="center"/></w:pPr><w:r><w:drawing><wp:inline xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing" distT="0" distB="0" distL="0" distR="0"><wp:extent cx="%[1]d" cy="%[2]d"/><wp:docPr id="%[3]d" name="%[4]s" descr="%[4]s"/><a:graphic xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture"><pic:pic xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture"><pic:nvPicPr><pic:cNvPr id="%[3]d" name="takt%[5]d.png"/><pic:cNvPicPr/></pic:nvPicPr><pic:blipFill><a:blip r:embed="taktImage%[5]d" xmlns:r="%[6]s"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill><pic:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="%[1]d" cy="%[2]d"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></pic:spPr></pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p>`,
			cx, cy, 9000+n, name, n, relNS)
	}
	return paragraph(b.Text, "", "")
}

func table(b Block) string {
	var s strings.Builder
	s.WriteString(`<w:tbl><w:tblPr><w:tblW w:w="5000" w:type="pct"/><w:tblBorders>`)
	for _, side := range []string{"top", "left", "bottom", "right", "insideH", "insideV"} {
		s.WriteString(`<w:` + side + ` w:val="single" w:sz="4" w:space="0" w:color="BFC7D1"/>`)
	}
	s.WriteString(`</w:tblBorders><w:tblCellMar><w:left w:w="70" w:type="dxa"/><w:right w:w="70" w:type="dxa"/></w:tblCellMar></w:tblPr><w:tblGrid>` +
		strings.Repeat("<w:gridCol/>", len(b.Columns)) + `</w:tblGrid><w:tr><w:trPr><w:cantSplit/><w:tblHeader/></w:trPr>`)
	const tight, small = `<w:pPr><w:spacing w:before="30" w:after="30"/></w:pPr>`, `<w:rPr><w:sz w:val="18"/></w:rPr>`
	for _, c := range b.Columns {
		s.WriteString(`<w:tc><w:tcPr><w:shd w:val="clear" w:color="auto" w:fill="EEF2F7"/></w:tcPr>` + paragraph(c, tight, `<w:rPr><w:b/><w:sz w:val="18"/></w:rPr>`) + `</w:tc>`)
	}
	s.WriteString("</w:tr>")
	for _, r := range b.Rows {
		s.WriteString(`<w:tr><w:trPr><w:cantSplit/></w:trPr>`)
		for _, v := range r {
			s.WriteString(`<w:tc><w:tcPr/>` + paragraph(v, tight, small) + `</w:tc>`)
		}
		s.WriteString("</w:tr>")
	}
	return s.String() + "</w:tbl><w:p/>" // абзац после таблицы обязателен в ячейке и отделяет соседние таблицы
}

func section(landscape bool) string {
	w, h, orient := pageShort, pageLong, ""
	if landscape {
		w, h, orient = pageLong, pageShort, ` w:orient="landscape"`
	}
	return fmt.Sprintf(`<w:sectPr><w:footerReference w:type="default" r:id="footer1"/><w:pgSz w:w="%d" w:h="%d"%s/><w:pgMar w:top="1134" w:right="%d" w:bottom="1134" w:left="%d" w:header="567" w:footer="567" w:gutter="0"/></w:sectPr>`, w, h, orient, marginR, marginL)
}

// Docx — отчёт в собственном оформлении. Широкие таблицы и схемы — на альбомных листах.
func Docx(d Doc) ([]byte, error) {
	if err := d.Validate(); err != nil {
		return nil, err
	}
	var m media
	var body strings.Builder
	body.WriteString(paragraph(d.Title, `<w:pPr><w:pStyle w:val="Title"/></w:pPr>`, ""))
	landscape := false
	for i, b := range d.Blocks {
		if b.Kind == "heading" && i+1 < len(d.Blocks) {
			b = d.Blocks[i+1] // раздел — на листе своего первого блока
		}
		wide := landscape // текст и подписи не начинают новый лист
		switch b.Kind {
		case "table":
			wide = len(b.Columns) > 6
		case "map":
			c, _ := png.DecodeConfig(bytes.NewReader(b.Image))
			wide = c.Width > c.Height
		}
		b = d.Blocks[i]
		if wide != landscape {
			body.WriteString("<w:p><w:pPr>" + section(landscape) + "</w:pPr></w:p>")
			landscape = wide
		}
		title, style := b.Title, "Heading2"
		if b.Kind == "heading" {
			title, style = b.Text, "Heading1"
		}
		if title != "" {
			body.WriteString(paragraph(title, `<w:pPr><w:pStyle w:val="`+style+`"/></w:pPr>`, ""))
		}
		if b.Kind == "heading" {
			continue
		}
		w, h := pageShort, pageLong
		if landscape {
			w, h = h, w
		}
		body.WriteString(m.xml(b, w-marginL-marginR, h-4000)) // запас на поля, название блока и отчёта
	}
	body.WriteString(section(landscape))
	parts := []part{
		{"[Content_Types].xml", []byte(xmlH + `<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Default Extension="png" ContentType="image/png"/><Override PartName="/word/document.xml" ContentType="` + ooxml + `document.main+xml"/><Override PartName="/word/styles.xml" ContentType="` + ooxml + `styles+xml"/><Override PartName="/word/footer1.xml" ContentType="` + ooxml + `footer+xml"/></Types>`)},
		{"_rels/.rels", []byte(xmlH + `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="` + relNS + `/officeDocument" Target="word/document.xml"/></Relationships>`)},
		{"word/document.xml", []byte(xmlH + `<w:document ` + docNS + `><w:body>` + body.String() + `</w:body></w:document>`)},
		{"word/styles.xml", []byte(xmlH + styles)},
		{"word/footer1.xml", []byte(xmlH + `<w:ftr ` + docNS + `><w:p><w:pPr><w:jc w:val="right"/></w:pPr>` + runs(d.Title+" · стр. ", grey) + `<w:r>` + grey + `<w:fldChar w:fldCharType="begin"/></w:r><w:r>` + grey + `<w:instrText xml:space="preserve"> PAGE </w:instrText></w:r><w:r>` + grey + `<w:fldChar w:fldCharType="end"/></w:r></w:p></w:ftr>`)},
		{"word/_rels/document.xml.rels", []byte(xmlH + `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="styles1" Type="` + relNS + `/styles" Target="styles.xml"/><Relationship Id="footer1" Type="` + relNS + `/footer" Target="footer1.xml"/></Relationships>`)},
	}
	return pack(m.attach(parts))
}

const grey = `<w:rPr><w:color w:val="6B7686"/><w:sz w:val="16"/></w:rPr>`

const styles = `<w:styles ` + docNS + `><w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii="Calibri" w:hAnsi="Calibri" w:cs="Calibri" w:eastAsia="Calibri"/><w:sz w:val="22"/><w:lang w:val="ru-RU"/></w:rPr></w:rPrDefault><w:pPrDefault><w:pPr><w:spacing w:after="120"/></w:pPr></w:pPrDefault></w:docDefaults>` +
	`<w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/></w:style>` +
	`<w:style w:type="paragraph" w:styleId="Title"><w:name w:val="Title"/><w:basedOn w:val="Normal"/><w:pPr><w:spacing w:after="240"/></w:pPr><w:rPr><w:b/><w:sz w:val="36"/></w:rPr></w:style>` +
	`<w:style w:type="paragraph" w:styleId="Heading1"><w:name w:val="heading 1"/><w:basedOn w:val="Normal"/><w:pPr><w:keepNext/><w:spacing w:before="280" w:after="120"/><w:outlineLvl w:val="0"/></w:pPr><w:rPr><w:b/><w:sz w:val="30"/></w:rPr></w:style>` +
	`<w:style w:type="paragraph" w:styleId="Heading2"><w:name w:val="heading 2"/><w:basedOn w:val="Normal"/><w:pPr><w:keepNext/><w:spacing w:before="200" w:after="100"/><w:outlineLvl w:val="1"/></w:pPr><w:rPr><w:b/><w:sz w:val="25"/></w:rPr></w:style></w:styles>`

// attach добавляет картинки, их связи и тип PNG к частям документа.
func (m *media) attach(parts []part) []part {
	if len(m.images) == 0 {
		return parts
	}
	var rels strings.Builder
	for i, img := range m.images {
		name := "takt" + strconv.Itoa(i+1) + ".png"
		parts = append(parts, part{"word/media/" + name, img})
		fmt.Fprintf(&rels, `<Relationship Id="taktImage%d" Type="%s/image" Target="media/%s"/>`, i+1, relNS, name)
	}
	for i, p := range parts {
		switch p.name {
		case "word/_rels/document.xml.rels":
			parts[i].data = bytes.Replace(p.data, []byte("</Relationships>"), []byte(rels.String()+"</Relationships>"), 1)
		case "[Content_Types].xml":
			if !bytes.Contains(bytes.ToLower(p.data), []byte(`extension="png"`)) {
				at := bytes.Index(p.data, []byte("<Types"))
				at += bytes.IndexByte(p.data[at:], '>') + 1
				parts[i].data = slices.Concat(p.data[:at], []byte(`<Default Extension="png" ContentType="image/png"/>`), p.data[at:])
			}
		}
	}
	return parts
}

var (
	paraOpen = regexp.MustCompile(`<w:p(?: [^>]*)?>`)
	textRun  = regexp.MustCompile(`<w:t(?: [^>]*)?>([^<]*)</w:t>`)
	mark     = regexp.MustCompile(`\{\{\s*([^{}]+?)\s*\}\}`)
	pageSize = regexp.MustCompile(`<w:pgSz[^>]* w:w="([0-9]+)"`)
	leftM    = regexp.MustCompile(`<w:pgMar[^>]* w:left="([0-9]+)"`)
	rightM   = regexp.MustCompile(`<w:pgMar[^>]* w:right="([0-9]+)"`)
)

// Key — имя метки без учёта регистра и лишних пробелов; вид блока впереди («таблица: Хосты») необязателен.
func Key(s string) string {
	s = strings.ToLower(strings.Join(strings.Fields(s), " "))
	if kind, name, ok := strings.Cut(s, ":"); ok && slices.Contains([]string{"текст", "таблица", "показатели", "схема", "подписи"}, strings.TrimSpace(kind)) {
		return strings.TrimSpace(name)
	}
	return s
}

func textual(name string) bool {
	return name == "word/document.xml" || (strings.HasPrefix(name, "word/header") || strings.HasPrefix(name, "word/footer")) && strings.HasSuffix(name, ".xml")
}

// paragraphs обходит абзацы без вложенных (абзац с надписью внутри пропускается, сами надписи обходятся).
func paragraphs(s string, f func(p string) string) string {
	var out strings.Builder
	for {
		end := strings.Index(s, "</w:p>")
		if end < 0 {
			return out.String() + s
		}
		start := -1
		for _, m := range paraOpen.FindAllStringIndex(s[:end], -1) {
			if s[m[1]-2] != '/' {
				start = m[0]
			}
		}
		end += len("</w:p>")
		if start < 0 {
			out.WriteString(s[:end])
		} else {
			out.WriteString(s[:start] + f(s[start:end]))
		}
		s = s[end:]
	}
}

func paragraphText(p string) string {
	var b strings.Builder
	for _, m := range textRun.FindAllStringSubmatch(p, -1) {
		b.WriteString(html.UnescapeString(m[1]))
	}
	return b.String()
}

// Marks — метки формы в порядке появления, без повторов.
func Marks(form []byte) ([]string, error) {
	parts, err := unpack(form)
	if err != nil {
		return nil, err
	}
	out, seen := []string{}, map[string]bool{}
	for _, p := range parts {
		if !textual(p.name) {
			continue
		}
		paragraphs(string(p.data), func(s string) string {
			for _, m := range mark.FindAllStringSubmatch(paragraphText(s), -1) {
				if !seen[Key(m[1])] {
					seen[Key(m[1])] = true
					out = append(out, m[1])
				}
			}
			return s
		})
	}
	return out, nil
}

// Fill подставляет в форму значения values и блоки отчёта (метка — название блока). Таблица, схема и подписи
// заменяют абзац, в котором нет ничего, кроме метки; текст подставляется внутрь абзаца с его оформлением. Неизвестные
// метки остаются в документе и возвращаются списком.
func Fill(form []byte, d Doc, values map[string]string) ([]byte, []string, error) {
	if err := d.Validate(); err != nil {
		return nil, nil, err
	}
	parts, err := unpack(form)
	if err != nil {
		return nil, nil, err
	}
	texts, blocks := map[string]string{}, map[string]Block{}
	for _, b := range d.Blocks {
		if b.Title == "" {
			continue
		}
		if b.Kind == "text" || b.Kind == "heading" {
			texts[Key(b.Title)] = b.Text
		} else {
			blocks[Key(b.Title)] = b
		}
	}
	for k, v := range values {
		texts[Key(k)] = v
	}
	var m media
	missing := []string{}
	for i, p := range parts {
		if !textual(p.name) {
			continue
		}
		src, body := string(p.data), p.name == "word/document.xml"
		// shortcut: ширина — по последнему разделу формы; схема в узкой ячейке таблицы выйдет за край, тогда считать по ячейке
		width := last(pageSize, src, pageShort) - last(leftM, src, marginL) - last(rightM, src, marginR)
		parts[i].data = []byte(paragraphs(src, func(s string) string {
			text := paragraphText(s)
			found := mark.FindAllStringSubmatchIndex(text, -1)
			if len(found) == 0 {
				return s
			}
			name := func(f []int) string { return text[f[2]:f[3]] }
			if b, ok := blocks[Key(name(found[0]))]; ok && body && len(found) == 1 && strings.TrimSpace(text) == text[found[0][0]:found[0][1]] {
				out := m.xml(b, width, 12000)
				if at := strings.Index(s, "<w:sectPr"); at >= 0 { // конец раздела формы не теряется вместе с абзацем
					out += "<w:p><w:pPr>" + s[at:strings.Index(s, "</w:sectPr>")] + "</w:sectPr></w:pPr></w:p>"
				}
				return out
			}
			var cuts [][3]any
			for _, f := range found {
				if v, ok := texts[Key(name(f))]; ok {
					cuts = append(cuts, [3]any{f[0], f[1], v})
				} else {
					missing = append(missing, name(f))
				}
			}
			return substitute(s, cuts)
		}))
	}
	raw, err := pack(m.attach(parts))
	return raw, missing, err
}

func last(re *regexp.Regexp, s string, def int) int {
	if all := re.FindAllStringSubmatch(s, -1); len(all) > 0 {
		if n, err := strconv.Atoi(all[len(all)-1][1]); err == nil {
			return n
		}
	}
	return def
}

// substitute заменяет отрезки текста абзаца. Word дробит метку на несколько фрагментов: значение пишется в фрагмент, где
// она начинается, остаток метки убирается из следующих.
func substitute(p string, cuts [][3]any) string {
	at := 0
	return textRun.ReplaceAllStringFunc(p, func(t string) string {
		text := html.UnescapeString(textRun.FindStringSubmatch(t)[1])
		from, to := at, at+len(text)
		at = to
		var out strings.Builder
		pos := from
		for _, c := range cuts {
			a, b := c[0].(int), c[1].(int)
			if b <= from || a >= to {
				continue
			}
			if a > pos {
				out.WriteString(esc(text[pos-from : a-from]))
			}
			if a >= from {
				out.WriteString(strings.ReplaceAll(esc(strings.ReplaceAll(c[2].(string), "\n", "\x01")), esc("\x01"), `</w:t><w:br/><w:t xml:space="preserve">`))
			}
			pos = min(b, to)
		}
		out.WriteString(esc(text[pos-from:]))
		return `<w:t xml:space="preserve">` + out.String() + `</w:t>`
	})
}
