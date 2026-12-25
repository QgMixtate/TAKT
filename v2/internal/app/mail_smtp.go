package app

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"html"
	"mime"
	"mime/multipart"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
)

// S3: отправка писем через SMTP-сервер организации (STARTTLS, TLS или без шифрования).

type MailSettings struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Security string `json:"security"` // starttls | tls | none
	From     string `json:"from"`
	Username string `json:"username"`
	CAName   string `json:"ca_name"`
	CAPEM    string `json:"ca_pem"` // пусто — системные УЦ
	BaseURL  string `json:"base_url"`
}

var mailHost = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.:-]{0,251}[A-Za-z0-9])?$`)

// certs — сертификаты УЦ из настроек.
func (s MailSettings) certs() ([]*x509.Certificate, error) {
	out, rest := []*x509.Certificate{}, []byte(s.CAPEM)
	for {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			return nil, domain.Invalid
		}
		c, e := x509.ParseCertificate(b.Bytes)
		if e != nil {
			return nil, domain.Invalid
		}
		out = append(out, c)
	}
	if s.CAPEM != "" && len(out) == 0 {
		return nil, domain.Invalid
	}
	return out, nil
}

func (s *MailSettings) validate() error {
	s.BaseURL = strings.TrimRight(strings.TrimSpace(s.BaseURL), "/")
	u, e := url.Parse(s.BaseURL)
	if e != nil || u.Scheme != "https" && u.Scheme != "http" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || len(s.BaseURL) > 512 {
		return domain.Invalid
	}
	if _, e = mail.ParseAddress(s.From); e != nil || strings.ContainsAny(s.From, "\r\n") || len(s.From) > 512 {
		return domain.Invalid
	}
	if !mailHost.MatchString(s.Host) || s.Port < 1 || s.Port > 65535 || len(s.CAPEM) > 32768 || len(s.CAName) > 256 || len(s.Username) > 256 || strings.ContainsAny(s.Username, "\r\n\x00") {
		return domain.Invalid
	}
	switch s.Security {
	case "starttls", "tls":
	case "none": // логин и пароль без шифрования не передаются
		if s.Username != "" {
			return domain.Invalid
		}
	default:
		return domain.Invalid
	}
	_, e = s.certs()
	return e
}

// loginAuth — AUTH LOGIN: Exchange часто не предлагает PLAIN. Соединение к этому моменту уже зашифровано.
type loginAuth struct {
	user, password string
	step           int
}

func (a *loginAuth) Start(info *smtp.ServerInfo) (string, []byte, error) {
	if !info.TLS {
		return "", nil, errors.New("соединение не зашифровано")
	}
	return "LOGIN", nil, nil
}

func (a *loginAuth) Next(_ []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	a.step++
	switch a.step {
	case 1:
		return []byte(a.user), nil
	case 2:
		return []byte(a.password), nil
	}
	return nil, errors.New("сервер запросил лишний шаг входа")
}

type mailClient struct {
	c    *smtp.Client
	conn net.Conn
	from string
}

const mailTimeout = 30 * time.Second

func dialMail(ctx context.Context, s MailSettings, password string) (*mailClient, error) {
	from, e := mail.ParseAddress(s.From)
	if e != nil {
		return nil, e
	}
	conf := &tls.Config{ServerName: s.Host, MinVersion: tls.VersionTLS12}
	certs, e := s.certs()
	if e != nil {
		return nil, e
	}
	if len(certs) > 0 {
		conf.RootCAs = x509.NewCertPool()
		for _, c := range certs {
			conf.RootCAs.AddCert(c)
		}
	}
	d := net.Dialer{Timeout: 10 * time.Second}
	conn, e := d.DialContext(ctx, "tcp", net.JoinHostPort(s.Host, strconv.Itoa(s.Port)))
	if e != nil {
		return nil, e
	}
	_ = conn.SetDeadline(time.Now().Add(mailTimeout))
	raw := conn
	if s.Security == "tls" {
		conn = tls.Client(conn, conf)
	}
	c, e := smtp.NewClient(conn, s.Host)
	if e != nil {
		conn.Close()
		return nil, e
	}
	fail := func(e error) (*mailClient, error) { c.Close(); return nil, e }
	if name, _ := os.Hostname(); mailHost.MatchString(name) {
		if e = c.Hello(name); e != nil {
			return fail(e)
		}
	}
	if s.Security == "starttls" {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return fail(errors.New("сервер не поддерживает STARTTLS"))
		}
		if e = c.StartTLS(conf); e != nil {
			return fail(e)
		}
	}
	if s.Username != "" {
		_, offered := c.Extension("AUTH")
		var auth smtp.Auth = smtp.PlainAuth("", s.Username, password, s.Host)
		if methods := strings.Fields(strings.ToUpper(offered)); !slices.Contains(methods, "PLAIN") && slices.Contains(methods, "LOGIN") {
			auth = &loginAuth{user: s.Username, password: password}
		}
		if e = c.Auth(auth); e != nil {
			return fail(e)
		}
	}
	return &mailClient{c, raw, from.Address}, nil
}

// send — одно письмо. permanent — сервер отклонил именно его (5xx).
func (m *mailClient) send(to string, message []byte) (permanent bool, e error) {
	_ = m.conn.SetDeadline(time.Now().Add(mailTimeout))
	e = m.c.Mail(m.from)
	if e == nil {
		e = m.c.Rcpt(to)
	}
	if e == nil {
		w, err := m.c.Data()
		if e = err; e == nil {
			if _, e = w.Write(message); e == nil {
				e = w.Close()
			}
		}
	}
	if e != nil {
		var reply *textproto.Error
		permanent = errors.As(e, &reply) && reply.Code >= 500
		_ = m.c.Reset()
	}
	return permanent, e
}

type MailLine struct {
	Label string `json:"label"`
	Text  string `json:"text"`
	URL   string `json:"url"` // «#/раздел/…» от адреса ТАКТ; пусто — без ссылки
	Extra string `json:"extra"`
}

type MailLetter struct {
	Subject string     `json:"subject"`
	At      time.Time  `json:"at"`
	Lines   []MailLine `json:"lines"`
	Action  *MailLine  `json:"action"`
	Hosts   int        `json:"hosts,omitempty"` // подписка на представление: сколько новых хостов
	Bulk    bool       `json:"bulk,omitempty"`  // массовое: в очереди уступает тревогам
}

// message — письмо в формате MIME: текст и HTML. Все данные экранируются.
func (l MailLetter) message(s MailSettings, to, id string, loc *time.Location) ([]byte, error) {
	from, e := mail.ParseAddress(s.From)
	if e != nil {
		return nil, e
	}
	link := func(u string) string { return s.BaseURL + "/" + u }
	at := l.At.In(loc).Format("02.01 15:04")
	var text, page strings.Builder
	fmt.Fprintf(&text, "%s\r\nТАКТ · %s\r\n\r\n", l.Subject, at)
	fmt.Fprintf(&page, `<!doctype html><html lang="ru"><body style="font:14px/1.6 Arial,sans-serif;color:#1c2534"><b style="font-size:16px">%s</b><br><span style="color:#667085">ТАКТ · %s</span><br><br>`, html.EscapeString(l.Subject), at)
	for _, x := range l.Lines {
		label := ""
		if x.Label != "" {
			label = x.Label + ": "
		}
		extra := ""
		if x.Extra != "" {
			extra = " · " + x.Extra
		}
		value := html.EscapeString(x.Text)
		if x.URL != "" {
			value = `<a href="` + html.EscapeString(link(x.URL)) + `">` + value + `</a>`
		}
		text.WriteString(label + x.Text + extra + "\r\n")
		page.WriteString(html.EscapeString(label) + value + html.EscapeString(extra) + "<br>\r\n")
	}
	if l.Action != nil {
		fmt.Fprintf(&text, "\r\n%s: %s\r\n", l.Action.Text, link(l.Action.URL))
		fmt.Fprintf(&page, `<br><a href="%s">%s</a>`, html.EscapeString(link(l.Action.URL)), html.EscapeString(l.Action.Text))
	}
	page.WriteString("</body></html>\r\n")
	var out, body bytes.Buffer
	parts := multipart.NewWriter(&body)
	for _, p := range [][2]string{{"text/plain", text.String()}, {"text/html", page.String()}} {
		w, e := parts.CreatePart(textproto.MIMEHeader{"Content-Type": {p[0] + "; charset=utf-8"}, "Content-Transfer-Encoding": {"base64"}})
		if e != nil {
			return nil, e
		}
		enc := base64.StdEncoding.EncodeToString([]byte(p[1]))
		for len(enc) > 76 {
			fmt.Fprintf(w, "%s\r\n", enc[:76])
			enc = enc[76:]
		}
		fmt.Fprintf(w, "%s\r\n", enc)
	}
	if e = parts.Close(); e != nil {
		return nil, e
	}
	subject := strings.NewReplacer("\r", " ", "\n", " ").Replace(l.Subject)
	domainPart := from.Address[strings.LastIndexByte(from.Address, '@')+1:]
	fmt.Fprintf(&out, "From: %s\r\nTo: <%s>\r\nSubject: %s\r\nDate: %s\r\nMessage-ID: <%s@%s>\r\nAuto-Submitted: auto-generated\r\nMIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=%s\r\n\r\n",
		from.String(), to, mime.BEncoding.Encode("utf-8", subject), l.At.In(loc).Format(time.RFC1123Z), id, domainPart, parts.Boundary())
	out.Write(body.Bytes())
	return out.Bytes(), nil
}
