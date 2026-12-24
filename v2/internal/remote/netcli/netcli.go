// Package netcli — сетевые устройства через командную строку по SSH: Cisco (IOS, IOS-XE), Huawei VRP, MikroTik RouterOS,
// Eltex MES. Только команды просмотра, список закрыт в этом файле; данные цели в команды не попадают. Результат — тот же,
// что у SNMP (snmpnet.Result), поэтому карточка и схема сети общие.
package netcli

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/QgMixtate/surveyscan/v2/internal/remote/snmpnet"
)

const (
	Cisco    = "cisco"
	Huawei   = "huawei"
	MikroTik = "mikrotik"
	Eltex    = "eltex"
)

var (
	ErrUnknown = errors.New("netcli: network OS not recognised")
	ErrShell   = errors.New("netcli: device shell did not answer")
)

var loginWait = 15 * time.Second // в тестах короче

const (
	commandWait = 60 * time.Second
	maxOutput   = 8 << 20
)

type vendor struct {
	setup    []string // отключить постраничный вывод (действует только на этот сеанс)
	commands []string
	parse    func(out map[string]string, prompt string) snmpnet.Result
}

var vendors = map[string]vendor{
	Cisco: {[]string{"terminal length 0", "terminal width 511"},
		[]string{"show version", "show inventory", "show interfaces", "show ip arp", "show lldp neighbors detail", "show cdp neighbors detail", "show mac address-table"}, parseCisco},
	Huawei: {[]string{"screen-length 0 temporary"},
		[]string{"display version", "display device manufacture-info", "display interface", "display arp all", "display lldp neighbor", "display mac-address"}, parseHuawei},
	Eltex: {[]string{"terminal datadump"},
		[]string{"show system", "show version", "show system id", "show interfaces description", "show ip interface", "show arp", "show lldp neighbors", "show mac address-table"}, parseEltex},
	MikroTik: {nil,
		[]string{"/system identity print", "/system resource print", "/system routerboard print", "/interface print terse without-paging", "/ip address print terse without-paging",
			"/ip arp print terse without-paging", "/ip neighbor print terse without-paging", "/interface bridge host print terse without-paging"}, parseMikroTik},
}

// Known — имя сетевой ОС, с которой умеет работать Collect.
func Known(name string) bool { _, ok := vendors[name]; return ok }

// Dial — новое соединение с устройством: часть устройств закрывает его после каждой команды.
type Dial func(context.Context) (*ssh.Client, error)

// Detect — сетевая ОС устройства; ErrUnknown — это не она.
func Detect(ctx context.Context, dial Dial) (string, error) {
	c, e := dial(ctx)
	if e != nil {
		return "", e
	}
	out, _ := run(ctx, c, "/system resource print")
	c.Close()
	if strings.Contains(out, "board-name:") && strings.Contains(out, "version:") {
		return MikroTik, nil
	}
	if c, e = dial(ctx); e != nil {
		return "", e
	}
	defer c.Close()
	sh, e := openShell(ctx, c)
	if e != nil {
		return "", ErrUnknown
	}
	for _, probe := range []struct{ cmd, mark, name string }{
		{"show version", "Cisco ", Cisco}, {"display version", "Versatile Routing Platform", Huawei}, {"show system", "System Description:", Eltex}} {
		if out, e = sh.run(ctx, probe.cmd); e != nil {
			return "", ErrUnknown
		}
		if strings.Contains(out, probe.mark) {
			return probe.name, nil
		}
	}
	return "", ErrUnknown
}

// Collect — выполнить закрытый список команд просмотра и разобрать вывод. Отказ отдельной команды не мешает остальным.
func Collect(ctx context.Context, name string, dial Dial) (snmpnet.Result, error) {
	v, ok := vendors[name]
	if !ok {
		return snmpnet.Result{}, ErrUnknown
	}
	c, e := dial(ctx)
	if e != nil {
		return snmpnet.Result{}, e
	}
	defer c.Close()
	out := map[string]string{}
	prompt := ""
	if name == MikroTik { // RouterOS выполняет команды каналом exec, без раскраски и приглашения
		for _, cmd := range v.commands {
			out[cmd], _ = run(ctx, c, cmd)
		}
	} else {
		sh, e := openShell(ctx, c)
		if e != nil {
			return snmpnet.Result{}, e
		}
		prompt = sh.prompt
		for _, cmd := range append(append([]string{}, v.setup...), v.commands...) {
			if out[cmd], e = sh.run(ctx, cmd); e != nil {
				return snmpnet.Result{}, e
			}
		}
	}
	if ctx.Err() != nil {
		return snmpnet.Result{}, ctx.Err()
	}
	r := v.parse(out, strings.Trim(prompt, "<>[]#> \t"))
	if r.System.Name == "" {
		return r, ErrShell // без имени устройства наблюдение некуда привязать
	}
	r.Tables = map[string]snmpnet.Status{}
	for table, n := range map[string]int{"system": 1, "if_table": len(r.Interfaces), "arp": len(r.ARP), "lldp": len(r.Neighbors), "fdb": len(r.FDB)} {
		r.Tables[table] = snmpnet.StatusOK
		if n == 0 {
			r.Tables[table] = snmpnet.StatusUnavailable
		}
	}
	return r, nil
}

// run — одна команда каналом exec.
func run(ctx context.Context, c *ssh.Client, cmd string) (string, error) {
	ctx, stop := context.WithTimeout(ctx, commandWait)
	defer stop()
	defer context.AfterFunc(ctx, func() { _ = c.Close() })()
	s, e := c.NewSession()
	if e != nil {
		return "", e
	}
	defer s.Close()
	w := &capped{}
	s.Stdout = w
	e = s.Run(cmd)
	return clean(string(w.b)), e
}

type capped struct{ b []byte }

func (w *capped) Write(p []byte) (int, error) {
	if len(w.b)+len(p) > maxOutput {
		return 0, ErrShell
	}
	w.b = append(w.b, p...)
	return len(p), nil
}

// shell — диалог с устройством: команда, вывод, снова приглашение.
type shell struct {
	in     interface{ Write([]byte) (int, error) }
	chunks chan []byte
	prompt string
}

var (
	ansi       = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]|\x1b[=>78]`)
	promptLine = regexp.MustCompile(`^[<\[]?[A-Za-z0-9_][A-Za-z0-9_.\-/:@()]{0,127}[#>\]]$`)
	pager      = regexp.MustCompile(`(?i)-+ ?more ?-+|more: ?<space>`)
	question   = regexp.MustCompile(`(?i)\[y/n\] ?:?$`)
)

func openShell(ctx context.Context, c *ssh.Client) (*shell, error) {
	s, e := c.NewSession()
	if e != nil {
		return nil, e
	}
	if e = s.RequestPty("vt100", 1000, 511, ssh.TerminalModes{ssh.ECHO: 0}); e != nil {
		return nil, e
	}
	in, e := s.StdinPipe()
	if e != nil {
		return nil, e
	}
	out, e := s.StdoutPipe()
	if e != nil {
		return nil, e
	}
	if e = s.Shell(); e != nil {
		return nil, e
	}
	sh := &shell{in: in, chunks: make(chan []byte, 64)}
	go func() { // завершается с закрытием соединения вызывающим
		defer close(sh.chunks)
		for {
			b := make([]byte, 32<<10)
			n, e := out.Read(b)
			if n > 0 {
				select {
				case sh.chunks <- b[:n]:
				case <-ctx.Done():
					return
				}
			}
			if e != nil {
				return
			}
		}
	}()
	text, e := sh.read(ctx, loginWait, func(last string) bool { return promptLine.MatchString(last) })
	if e != nil {
		return nil, e
	}
	sh.prompt = lastLine(text)
	return sh, nil
}

func (s *shell) run(ctx context.Context, cmd string) (string, error) {
	if _, e := s.in.Write([]byte(cmd + "\n")); e != nil {
		return "", ErrShell
	}
	out, e := s.read(ctx, commandWait, func(last string) bool { return last == s.prompt })
	if e != nil {
		return "", e
	}
	if first, rest, ok := strings.Cut(out, "\n"); ok && strings.HasSuffix(strings.TrimSpace(first), cmd) { // эхо команды
		out = rest
	}
	return out, nil
}

// read — вывод до приглашения; постраничный вывод листается, на вопрос о смене пароля ответ «нет».
func (s *shell) read(ctx context.Context, wait time.Duration, done func(last string) bool) (string, error) {
	ctx, stop := context.WithTimeout(ctx, wait)
	defer stop()
	raw, seen := []byte{}, 0
	quiet := time.NewTimer(wait)
	defer quiet.Stop()
	for {
		select {
		case b, ok := <-s.chunks:
			if !ok || len(raw)+len(b) > maxOutput {
				return "", ErrShell
			}
			raw = append(raw, b...)
			quiet.Reset(150 * time.Millisecond) // приглашение — последнее, что печатает устройство
		case <-quiet.C:
			text := clean(string(raw))
			last := lastLine(text)
			if done(last) {
				return text, nil
			}
			if seen < len(raw) && pager.MatchString(last) {
				seen = len(raw)
				_, _ = s.in.Write([]byte(" "))
			} else if seen < len(raw) && question.MatchString(last) {
				seen = len(raw)
				_, _ = s.in.Write([]byte("n\n"))
			}
		case <-ctx.Done():
			return "", ErrShell
		}
	}
}

func lastLine(s string) string { return strings.TrimSpace(s[strings.LastIndexByte(s, '\n')+1:]) }

// clean — без управляющих последовательностей терминала; возврат каретки и забой стирают напечатанное, как на экране.
func clean(s string) string {
	s = strings.ReplaceAll(ansi.ReplaceAllString(s, ""), "\r\n", "\n")
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		if !strings.ContainsAny(l, "\r\b") {
			if i < len(lines)-1 { // Huawei стирает приглашение листания движением курсора
				lines[i] = pager.ReplaceAllString(l, "")
			}
			continue
		}
		if l = strings.TrimRight(l, "\r"); strings.Contains(l, "\r") {
			l = l[strings.LastIndexByte(l, '\r')+1:]
		}
		out := []rune{}
		for _, c := range l {
			if c != '\b' {
				out = append(out, c)
			} else if len(out) > 0 {
				out = out[:len(out)-1]
			}
		}
		lines[i] = string(out)
	}
	return strings.Join(lines, "\n")
}
