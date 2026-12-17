package agentinstall

import (
	"bytes"
	"context"
	"errors"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/QgMixtate/surveyscan/v2/internal/remote/sshlinux"
	"github.com/QgMixtate/surveyscan/v2/internal/remote/winrminv"
)

// Реальные подключения: SSH (ключ хоста — закреплённый или при первом подключении) и WinRM HTTPS (закреплённый
// отпечаток сертификата). Секрет держится только в памяти на время установки.

type sshShell struct{ c *ssh.Client }

func (s sshShell) Close() { s.c.Close() }

func (s sshShell) Run(ctx context.Context, cmd string, stdin []byte) (string, error) {
	sess, e := s.c.NewSession()
	if e != nil {
		return "", e
	}
	defer sess.Close()
	if stdin != nil {
		sess.Stdin = bytes.NewReader(stdin)
	}
	var out bytes.Buffer
	sess.Stdout = &limitWriter{w: &out, left: 1 << 20}
	done := make(chan error, 1)
	go func() { done <- sess.Run(cmd) }()
	select {
	case e = <-done:
	case <-ctx.Done():
		_ = sess.Signal(ssh.SIGKILL)
		return "", ctx.Err()
	case <-time.After(10 * time.Minute):
		return "", errors.New("command timeout")
	}
	return out.String(), e
}

type limitWriter struct {
	w    *bytes.Buffer
	left int
}

func (l *limitWriter) Write(p []byte) (int, error) {
	n := len(p)
	if n > l.left {
		p = p[:l.left]
	}
	l.left -= len(p)
	l.w.Write(p)
	return n, nil
}

// SSHDial — подключение с проверкой ключа хоста.
func SSHDial(ctx context.Context, addr, user, hostKey string, s Secret) (Shell, error) {
	c, e := sshlinux.Connect(ctx, sshlinux.Target{Addr: addr, User: user, HostKeySHA256: hostKey},
		sshlinux.Secret{Password: s.Password, PrivateKeyPEM: []byte(s.PrivateKey), Passphrase: s.Passphrase}, sshlinux.Policy{CommandTimeout: 10 * time.Minute, TotalDeadline: 20 * time.Minute})
	if e != nil {
		return nil, e
	}
	return sshShell{c: c}, nil
}

// SSHFetchKey — отпечаток ключа хоста при первом подключении (центр запоминает его по отчёту).
func SSHFetchKey(ctx context.Context, addr string) (string, error) {
	return sshlinux.FetchHostKey(ctx, addr, 10*time.Second)
}

type memorySecret struct{ v string }

func (m memorySecret) Read(context.Context, string) ([]byte, error) { return []byte(m.v), nil }

// WinRMDial — NTLM поверх HTTPS 5986 (закреплённый отпечаток или CA и имя ПК) либо Kerberos по HTTP — как у цели сбора (№189).
func WinRMDial(ctx context.Context, t WinRMTarget, s Secret) (PowerShell, error) {
	if s.Password == "" {
		return nil, errors.New("winrm: password required")
	}
	return winrminv.Connect(ctx, memorySecret{s.Password}, winrminv.Target{Host: t.Host, Port: t.Port, User: t.User, PasswordAlias: "install", CertSHA256: t.CertSHA256,
		TLSServerName: t.ServerName, CAPEM: t.CAPEM, Kerberos: t.Kerberos}, winrminv.Policy{})
}

// WinRMFetchCert — отпечаток сертификата WinRM HTTPS при первом подключении.
func WinRMFetchCert(host string, port int) (string, error) {
	return winrminv.FetchCert(host, port, "", 10*time.Second)
}
