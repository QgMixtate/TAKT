// Package winrpc — Windows без WinRM: файлы по SMB (445/tcp) и диспетчер служб (svcctl) — для установки агента
// (№212). Вход — только NTLMv2, подпись SMB обязательна, шифрование — если узел умеет (SMB 3).
package winrpc

import (
	"context"
	"errors"
	"net"
	"os"
	"strconv"
	"time"

	"github.com/oiweiwei/go-msrpc/dcerpc"
	"github.com/oiweiwei/go-msrpc/msrpc/scmr/svcctl/v2"
	rpcsmb "github.com/oiweiwei/go-msrpc/smb2"
	"github.com/oiweiwei/go-msrpc/ssp"
	"github.com/oiweiwei/go-msrpc/ssp/credential"
	"github.com/oiweiwei/go-msrpc/ssp/gssapi"
	"github.com/oiweiwei/go-smb2.fork"
)

var (
	ErrNet    = errors.New("winrpc: host unreachable")
	ErrAuth   = errors.New("winrpc: authentication rejected")
	ErrAccess = errors.New("winrpc: access denied")
	ErrFailed = errors.New("winrpc: request failed")
)

const dialTimeout = 10 * time.Second

func security(user, password string) []gssapi.ContextOption {
	return []gssapi.ContextOption{gssapi.WithCredential(credential.NewFromPassword(user, password)),
		gssapi.WithMechanismFactory(ssp.SPNEGO), gssapi.WithMechanismFactory(ssp.NTLM)}
}

func dialer(user, password string) *smb2.Dialer {
	return rpcsmb.NewDialer(rpcsmb.WithSign(), rpcsmb.WithSeal(), rpcsmb.WithSecurity(security(user, password)...))
}

// smbError — код отказа без текста узла.
func smbError(e error) error {
	var r *smb2.ResponseError
	var n net.Error
	switch {
	case e == nil:
		return nil
	case errors.As(e, &r):
		switch r.Code {
		case 0xC000006D, 0xC000006E, 0xC0000234, 0xC0000072, 0xC0000071, 0xC0000064, 0xC000006A, 0xC0000193, 0xC0000224: // вход: пароль, ограничение, блокировка, отключена, срок
			return ErrAuth
		case 0xC0000022, 0xC00000CC: // ACCESS_DENIED, BAD_NETWORK_NAME (общие папки администратора закрыты)
			return ErrAccess
		}
		return ErrFailed
	case errors.Is(e, context.DeadlineExceeded), errors.As(e, &n):
		return ErrNet
	}
	return ErrFailed
}

// Windows — сеанс с узлом: ADMIN$ и диспетчер служб.
type Windows struct {
	conn    net.Conn
	session *smb2.Session
	share   *smb2.Share
	rpc     dcerpc.Conn
	svc     svcctl.SvcctlClient
	scm     *svcctl.Handle
}

// Connect — вход, ADMIN$ и диспетчер служб с правом создавать службы (то есть права администратора).
func Connect(ctx context.Context, host string, port int, user, password string) (*Windows, error) {
	d := net.Dialer{Timeout: dialTimeout}
	c, e := d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if e != nil {
		return nil, ErrNet
	}
	w := &Windows{conn: c}
	hctx, stop := context.WithTimeout(ctx, 2*dialTimeout)
	defer stop()
	if w.session, e = dialer(user, password).DialContext(hctx, c); e != nil {
		w.Close()
		return nil, smbError(e)
	}
	share, e := w.session.WithContext(hctx).Mount("ADMIN$")
	if e != nil {
		w.Close()
		return nil, smbError(e)
	}
	w.share = share.WithContext(ctx)
	// соединение RPC живёт, пока жив его контекст, поэтому здесь ctx всей работы, а не hctx
	if w.rpc, e = dcerpc.Dial(ctx, host, dcerpc.WithEndpoint("ncacn_np:[svcctl]"), dcerpc.WithSMBPort(port), dcerpc.WithSMBDialer(dialer(user, password)), dcerpc.WithTimeout(dialTimeout)); e != nil {
		w.Close()
		return nil, smbError(e)
	}
	if w.svc, e = svcctl.NewSvcctlClient(ctx, w.rpc, dcerpc.WithInsecure()); e != nil { // защищает сам SMB: подпись и шифрование
		w.Close()
		return nil, smbError(e)
	}
	r, e := w.svc.OpenSCMW(hctx, &svcctl.OpenSCMWRequest{DesiredAccess: 0x0001 | 0x0002}) // CONNECT | CREATE_SERVICE
	if r != nil && r.Return == 5 {
		w.Close()
		return nil, ErrAccess
	}
	if e != nil || r.Return != 0 {
		w.Close()
		return nil, smbErrorOr(e)
	}
	w.scm = r.SCM
	return w, nil
}

func smbErrorOr(e error) error {
	if e == nil {
		return ErrFailed
	}
	return smbError(e)
}

func (w *Windows) Close() {
	ctx, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	if w.scm != nil {
		w.closeHandle(ctx, w.scm)
	}
	if w.rpc != nil {
		_ = w.rpc.Close(ctx)
	}
	if w.session != nil {
		_ = w.session.WithContext(ctx).Logoff()
	}
	_ = w.conn.Close()
}

func (w *Windows) closeHandle(ctx context.Context, h *svcctl.Handle) {
	_, _ = w.svc.CloseService(ctx, &svcctl.CloseServiceRequest{ServiceObject: h})
}

// Put, Get, Remove, Exists — файлы внутри ADMIN$ (каталог Windows).
func (w *Windows) Put(name string, body []byte) error {
	return smbError(w.share.WriteFile(name, body, 0o600))
}

func (w *Windows) Get(name string) ([]byte, error) { return w.share.ReadFile(name) }

func (w *Windows) Remove(name string) error { return w.share.Remove(name) }

func (w *Windows) Exists(name string) (bool, error) {
	_, e := w.share.Stat(name)
	if os.IsNotExist(e) {
		return false, nil
	}
	return e == nil, smbError(e)
}

// Service — есть ли служба и работает ли она.
func (w *Windows) Service(ctx context.Context, name string) (exists, running bool, e error) {
	o, e := w.svc.OpenServiceW(ctx, &svcctl.OpenServiceWRequest{ServiceManager: w.scm, ServiceName: name, DesiredAccess: 0x0004}) // QUERY_STATUS
	if o != nil && o.Return == 1060 {
		return false, false, nil
	}
	if e != nil || o.Return != 0 {
		return false, false, smbErrorOr(e)
	}
	defer w.closeHandle(ctx, o.Service)
	s, e := w.svc.QueryServiceStatus(ctx, &svcctl.QueryServiceStatusRequest{Service: o.Service})
	if e != nil || s.Return != 0 || s.ServiceStatus == nil {
		return true, false, smbErrorOr(e)
	}
	return true, s.ServiceStatus.CurrentState == 4, nil
}

// Start — запустить команду от имени системы: временная служба создаётся, запускается и сразу удаляется.
// Команда службой не является, поэтому «служба не ответила» (1053) — обычный исход; итог команды читают из файла.
func (w *Windows) Start(ctx context.Context, name, command string) error {
	c, e := w.svc.CreateServiceW(ctx, &svcctl.CreateServiceWRequest{ServiceManager: w.scm, ServiceName: name, DisplayName: name,
		DesiredAccess: 0x0010 | 0x00010000, ServiceType: 0x10, StartType: 3, ErrorControl: 0, BinaryPathName: command}) // START | DELETE; OWN_PROCESS; по запросу
	if c != nil && c.Return == 5 {
		return ErrAccess
	}
	if e != nil || c.Return != 0 {
		return smbErrorOr(e)
	}
	defer w.closeHandle(ctx, c.Service)
	defer func() { _, _ = w.svc.DeleteService(ctx, &svcctl.DeleteServiceRequest{Service: c.Service}) }()
	s, e := w.svc.StartServiceW(ctx, &svcctl.StartServiceWRequest{Service: c.Service})
	if s != nil && (s.Return == 0 || s.Return == 1053) {
		return nil
	}
	return smbErrorOr(e)
}
