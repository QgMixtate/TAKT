// Package report собирает файлы своих отчётов: Word (собственное оформление или форма пользователя с метками) и Excel.
// Только стандартная библиотека; данные приходят готовыми строками и не интерпретируются.
package report

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"errors"
	"image/png"
	"io"
	"regexp"
	"strings"
	"time"
)

// Block — готовый блок отчёта. Kind: heading, text, table, map (схема, PNG), signatures (строки «должность, ФИО»).
type Block struct {
	Kind    string     `json:"kind"`
	Title   string     `json:"title,omitempty"`
	Text    string     `json:"text,omitempty"`
	Columns []string   `json:"columns,omitempty"`
	Rows    [][]string `json:"rows,omitempty"`
	Image   []byte     `json:"image,omitempty"`
}

type Doc struct {
	Title  string  `json:"title"`
	Blocks []Block `json:"blocks"`
}

var (
	ErrDocument = errors.New("report: invalid document")
	ErrForm     = errors.New("report: the form is not a Word document (.docx)")
)

const (
	maxBlocks, maxColumns, maxRows = 50, 40, 20000
	maxPixels                      = 12000
	maxParts, maxUnpacked          = 2000, 64 << 20
)

// Validate — пределы и целостность: PNG настоящий, число ячеек в строке совпадает с заголовком.
func (d Doc) Validate() error {
	if strings.TrimSpace(d.Title) == "" || len(d.Title) > 512 || len(d.Blocks) == 0 || len(d.Blocks) > maxBlocks {
		return ErrDocument
	}
	for _, b := range d.Blocks {
		switch b.Kind {
		case "heading", "text":
		case "table":
			if len(b.Columns) == 0 {
				return ErrDocument
			}
		case "signatures":
			b.Columns = []string{"role", "name"}
		case "map":
			c, err := png.DecodeConfig(bytes.NewReader(b.Image))
			if err != nil || c.Width < 1 || c.Height < 1 || c.Width > maxPixels || c.Height > maxPixels {
				return ErrDocument
			}
		default:
			return ErrDocument
		}
		if len(b.Columns) > maxColumns || len(b.Rows) > maxRows {
			return ErrDocument
		}
		for _, r := range b.Rows {
			if len(r) != len(b.Columns) {
				return ErrDocument
			}
		}
	}
	return nil
}

func esc(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

type part struct {
	name string
	data []byte
}

func pack(parts []part) ([]byte, error) {
	var out bytes.Buffer
	z := zip.NewWriter(&out)
	for _, p := range parts {
		w, err := z.CreateHeader(&zip.FileHeader{Name: p.name, Method: zip.Deflate, Modified: time.Now()})
		if err != nil {
			return nil, err
		}
		if _, err = w.Write(p.data); err != nil {
			return nil, err
		}
	}
	err := z.Close()
	return out.Bytes(), err
}

// unpack — части файла формы с пределом распакованного размера (архив пользователя — недоверенный).
func unpack(form []byte) ([]part, error) {
	z, err := zip.NewReader(bytes.NewReader(form), int64(len(form)))
	if err != nil || len(z.File) > maxParts {
		return nil, ErrForm
	}
	left := int64(maxUnpacked)
	var out []part
	word := false
	for _, f := range z.File {
		if strings.HasSuffix(f.Name, "/") {
			continue
		}
		r, err := f.Open()
		if err != nil {
			return nil, ErrForm
		}
		data, err := io.ReadAll(io.LimitReader(r, left+1))
		r.Close()
		if left -= int64(len(data)); err != nil || left < 0 {
			return nil, ErrForm
		}
		if f.Name == "[Content_Types].xml" {
			// шаблон с макросами (.docm) не принимается
			word = bytes.Contains(data, []byte("wordprocessingml.document.main+xml"))
		}
		out = append(out, part{f.Name, data})
	}
	if !word {
		return nil, ErrForm
	}
	return out, nil
}

var number = regexp.MustCompile(`^(0|-?[1-9][0-9]{0,14})(\.[0-9]{1,6})?$`)
