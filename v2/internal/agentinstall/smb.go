package agentinstall

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/QgMixtate/surveyscan/v2/internal/remote/winrpc"
)

// Установка по SMB (№212): Windows, где WinRM закрыт, а 445/tcp и общие папки администратора открыты. MSI и сценарий
// кладутся в ADMIN$\Temp, сценарий запускает временная служба, код msiexec читается из файла. Код регистрации — только
// в сценарии (его удаляем), а не в команде службы: команда остаётся в журнале событий узла.

// WindowsFiles — ADMIN$ и диспетчер служб узла (winrpc.Windows; в тестах — подмена).
type WindowsFiles interface {
	Put(name string, body []byte) error
	Get(name string) ([]byte, error)
	Remove(name string) error
	Exists(name string) (bool, error)
	Service(ctx context.Context, name string) (exists, running bool, e error)
	Start(ctx context.Context, name, command string) error
	Close()
}

// SMBDial — вход NTLMv2 с обязательной подписью SMB.
func SMBDial(ctx context.Context, host string, port int, user string, s Secret) (WindowsFiles, error) {
	if s.Password == "" {
		return nil, errors.New("smb: password required")
	}
	w, e := winrpc.Connect(ctx, host, port, user, s.Password)
	if e != nil {
		return nil, e
	}
	return w, nil
}

func smbProblem(e error) string {
	switch {
	case errors.Is(e, winrpc.ErrAuth):
		return "auth_failed"
	case errors.Is(e, winrpc.ErrAccess):
		return "not_admin"
	case errors.Is(e, winrpc.ErrNet), errors.Is(e, context.DeadlineExceeded):
		return "host_unreachable"
	}
	return "smb_failed"
}

// smbScript — сценарий установки: рядом с ним лежит base.msi, код msiexec — в base.code. №312: в кавычках только
// значение; строку "ИМЯ=значение" msiexec не разбирает и, несмотря на /qn, ждёт закрытия окна справки.
func smbScript(base string, props ...string) []byte {
	s := "@echo off\r\nstart \"\" /wait msiexec.exe /i \"%~dp0" + base + ".msi\" /qn"
	for _, p := range props {
		name, value, _ := strings.Cut(p, "=")
		s += " " + name + `="` + value + `"`
	}
	return []byte(s + "\r\n>\"%~dp0" + base + ".code\" echo %errorlevel%\r\n")
}

// stopHung завершает на узле msiexec и cmd этой установки (имя base — только её), чтобы они не остались висеть.
func (m *Manager) stopHung(ctx context.Context, w WindowsFiles, base, path string) {
	ctx, stop := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer stop()
	_ = w.Start(ctx, base+"-stop", `%COMSPEC% /c start "" /b powershell.exe -NoProfile -NonInteractive -Command "Get-CimInstance Win32_Process | Where-Object { ($_.Name -eq 'msiexec.exe' -or $_.Name -eq 'cmd.exe') -and $_.CommandLine -like '*`+base+`*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }"`)
	_ = m.waitUntil(ctx, 30*time.Second, func() bool { return w.Remove(path+".msi") == nil }) // удалился — msiexec его отпустил
}

func (m *Manager) smb(ctx context.Context, j Job, c claim, sp spec, registerURL string, r *Report) error {
	m.progress("connect")
	if m.DialSMB == nil {
		return fail{"connect", "smb_failed"}
	}
	w, e := m.DialSMB(ctx, j.IP, j.Port, j.Username, c.Secret)
	if e != nil {
		return fail{"connect", smbProblem(e)}
	}
	defer w.Close()
	if x64, e := w.Exists("SysWOW64"); e != nil {
		return fail{"check", smbProblem(e)}
	} else if !x64 {
		return fail{"check", "unsupported_platform"}
	}
	if c.checkOnly || c.refuseDC {
		dc, _, e := w.Service(ctx, "NTDS") // №276: служба каталога есть только у контроллера домена
		if e != nil {
			return fail{"check", smbProblem(e)}
		}
		if r.DomainController = dc; dc && c.refuseDC {
			return fail{"check", "domain_controller"}
		}
	}
	if e = m.checkCenter(ctx, sp, registerURL, c.Fingerprint, true, nil); e != nil {
		return e
	}
	if c.checkOnly { // права администратора проверил сам вход: ADMIN$ и создание служб
		return nil
	}
	m.progress("upload")
	_, body, e := m.fetchPackage(ctx, nil2(c.Packages), "windows", "msi")
	if e != nil {
		return e
	}
	for _, v := range []string{registerURL, c.Fingerprint, j.Code, j.ID} {
		if !clean(v) || strings.ContainsAny(v, "%^! ") {
			return fail{"prepare", "invalid_job"}
		}
	}
	base := sp.name + "-" + j.ID
	path := `Temp\` + base
	defer func() {
		for _, ext := range []string{".cmd", ".msi", ".code"} {
			_ = w.Remove(path + ext)
		}
	}()
	// целость пакета в пути держит подпись SMB, поэтому файл не перечитывается
	if w.Put(path+".msi", body) != nil || w.Put(path+".cmd", smbScript(base, sp.urlKey+"="+registerURL, "CENTER_FINGERPRINT="+c.Fingerprint, "REG_CODE="+j.Code)) != nil {
		return fail{"upload", "upload_failed"}
	}
	m.progress("install")
	if e = w.Start(ctx, base, `%COMSPEC% /c start "" /b %COMSPEC% /c "%SystemRoot%\`+path+`.cmd"`); e != nil {
		return fail{"install", "install_failed"}
	}
	code := ""
	if m.waitUntil(ctx, max(m.Wait, 10*time.Minute), func() bool {
		raw, e := w.Get(path + ".code")
		code = strings.TrimSpace(string(raw))
		return e == nil && code != ""
	}) != nil {
		m.stopHung(ctx, w, base, path)
		return fail{"install", "install_failed"}
	}
	if code != "0" && code != "3010" {
		if msiCode.MatchString(code) {
			return fail{"install", "msi_" + code}
		}
		return fail{"install", "install_failed"}
	}
	r.Step = "installed"
	m.progress("verify")
	return m.waitFor(ctx, func() bool {
		_, running, e := w.Service(ctx, sp.winService)
		return e == nil && running
	})
}
