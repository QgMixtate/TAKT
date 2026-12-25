package winrpc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"
	"time"

	"github.com/oiweiwei/go-msrpc/dcerpc"
	"github.com/oiweiwei/go-msrpc/msrpc/dcom"
	"github.com/oiweiwei/go-msrpc/msrpc/dcom/iactivation/v0"
	"github.com/oiweiwei/go-msrpc/msrpc/dcom/iobjectexporter/v0"
	"github.com/oiweiwei/go-msrpc/msrpc/dcom/iremunknown2/v0"
	"github.com/oiweiwei/go-msrpc/msrpc/dcom/oaut"
	"github.com/oiweiwei/go-msrpc/msrpc/dcom/wmi"
	wmiclient "github.com/oiweiwei/go-msrpc/msrpc/dcom/wmi/client"
	"github.com/oiweiwei/go-msrpc/msrpc/dcom/wmi/iwbemfetchsmartenum/v0"
	"github.com/oiweiwei/go-msrpc/msrpc/dcom/wmi/iwbemlevel1login/v0"
	"github.com/oiweiwei/go-msrpc/msrpc/dcom/wmi/iwbemservices/v0"
	"github.com/oiweiwei/go-msrpc/msrpc/dcom/wmi/iwbemwcosmartenum/v0"
	"github.com/oiweiwei/go-msrpc/msrpc/dcom/wmio"
	"github.com/oiweiwei/go-msrpc/msrpc/dcom/wmio/query"
	"github.com/oiweiwei/go-msrpc/ssp/gssapi"
)

// Инвентаризация Windows по WMI (DCOM: 135/tcp и динамический порт) — ПК, где WinRM закрыт. Только чтение: запросы
// WQL к root\cimv2 и чтение реестра провайдером StdRegProv. Вход NTLMv2, весь обмен подписан и зашифрован.

type row = map[string]any

// source — чтение данных узла; в тестах подменяется.
type source interface {
	query(ctx context.Context, wql string) ([]row, error)
	registry(ctx context.Context, method, key, value string) (any, error)
}

// Inventory — тот же JSON, что даёт сценарий WinRM (winrminv.Parse): разделы, кандидаты и правила общие.
func Inventory(ctx context.Context, host string, port int, user, password string) ([]byte, error) {
	ctx, stop := context.WithTimeout(ctx, 5*time.Minute)
	defer stop()
	s, e := connectWMI(ctx, host, port, user, password)
	if e != nil {
		return nil, e
	}
	defer s.close()
	p, e := payload(ctx, s)
	if e != nil {
		return nil, e
	}
	return json.Marshal(p)
}

func text(v any) string {
	if v == nil {
		return ""
	}
	return fmt.Sprint(v)
}

func number(v any) uint64 {
	var n uint64
	_, _ = fmt.Sscan(text(v), &n)
	return n
}

func list(v any) []string { s, _ := v.([]string); return append([]string{}, s...) }

// cimTime — 20261224093000.500000+180 → 2026-12-24T06:30:00Z.
func cimTime(s string) string {
	if len(s) != 25 {
		return ""
	}
	t, e := time.Parse("20060102150405", s[:14])
	var minutes int
	if _, e2 := fmt.Sscanf(s[21:], "%d", &minutes); e != nil || e2 != nil {
		return ""
	}
	return t.Add(-time.Duration(minutes) * time.Minute).Format(time.RFC3339)
}

const uninstall = `Microsoft\Windows\CurrentVersion\Uninstall`

func payload(ctx context.Context, s source) (row, error) {
	errs := []string{}
	safe := func(name string, e error) {
		if errors.Is(e, ErrAccess) {
			errs = append(errs, name+":PermissionDenied")
		} else if e != nil {
			errs = append(errs, name+":Failed")
		}
	}
	get := func(name, wql string) []row {
		r, e := s.query(ctx, wql)
		safe(name, e)
		return r
	}
	reg := func(method, key, value string) string {
		v, _ := s.registry(ctx, method, key, value)
		return text(v)
	}
	p := row{}
	for _, r := range get("cs", "SELECT Name,Domain FROM Win32_ComputerSystem") {
		p["hostname"], p["domain"] = text(r["Name"]), text(r["Domain"])
	}
	for _, r := range get("prod", "SELECT UUID FROM Win32_ComputerSystemProduct") {
		p["uuid"] = text(r["UUID"])
	}
	p["machine_guid"] = reg("GetStringValue", `SOFTWARE\Microsoft\Cryptography`, "MachineGuid")
	for _, r := range get("os", "SELECT Caption,Version,BuildNumber,OSArchitecture,LastBootUpTime,TotalVisibleMemorySize FROM Win32_OperatingSystem") {
		p["os"] = row{"caption": text(r["Caption"]), "version": text(r["Version"]), "build": text(r["BuildNumber"]), "arch": text(r["OSArchitecture"]),
			"boot": cimTime(text(r["LastBootUpTime"])), "memory_kb": number(r["TotalVisibleMemorySize"])}
	}
	for _, r := range get("bios", "SELECT Manufacturer,SMBIOSBIOSVersion,SerialNumber FROM Win32_BIOS") {
		p["bios"] = row{"vendor": text(r["Manufacturer"]), "version": text(r["SMBIOSBIOSVersion"]), "serial": text(r["SerialNumber"])}
	}
	cpus := uint64(0)
	for _, r := range get("cpu", "SELECT Name,NumberOfLogicalProcessors FROM Win32_Processor") {
		cpus += number(r["NumberOfLogicalProcessors"])
		p["cpu_name"] = strings.TrimSpace(text(r["Name"]))
	}
	p["cpu_logical"] = cpus
	nics := []row{}
	for _, r := range get("nics", "SELECT InterfaceIndex,Description,MACAddress,IPAddress,IPSubnet,DNSServerSearchOrder,DefaultIPGateway,DHCPEnabled,MTU FROM Win32_NetworkAdapterConfiguration WHERE IPEnabled=TRUE") {
		dhcp, _ := r["DHCPEnabled"].(bool)
		nics = append(nics, row{"index": number(r["InterfaceIndex"]), "name": text(r["Description"]), "mac": text(r["MACAddress"]), "ips": list(r["IPAddress"]), "masks": list(r["IPSubnet"]),
			"dns": list(r["DNSServerSearchOrder"]), "gateways": list(r["DefaultIPGateway"]), "dhcp": dhcp, "mtu": number(r["MTU"])})
	}
	services := []row{}
	for _, r := range get("svcs", "SELECT Name,DisplayName,State,StartMode,StartName,PathName FROM Win32_Service") {
		services = append(services, row{"name": text(r["Name"]), "display": text(r["DisplayName"]), "state": text(r["State"]), "mode": text(r["StartMode"]), "account": text(r["StartName"]), "path": text(r["PathName"])})
	}
	software := []row{}
	for _, view := range [][2]string{{"64", `SOFTWARE\` + uninstall}, {"32", `SOFTWARE\WOW6432Node\` + uninstall}} {
		keys, e := s.registry(ctx, "EnumKey", view[1], "")
		safe("sw"+view[0], e)
		for _, k := range list(keys) {
			at := view[1] + `\` + k
			if name := reg("GetStringValue", at, "DisplayName"); name != "" {
				software = append(software, row{"view": view[0], "key": k, "name": name, "version": reg("GetStringValue", at, "DisplayVersion"), "vendor": reg("GetStringValue", at, "Publisher")})
			}
		}
	}
	p["nics"], p["services"], p["software"], p["errors"] = nics, services, software, errs
	if ctx.Err() != nil {
		return nil, ErrNet // неполный перечень ПО или служб не выдаём за полный
	}
	return p, nil
}

type wmiSession struct {
	conns    []dcerpc.Conn
	version  *dcom.COMVersion
	cli      wmiclient.Client
	unknown  *dcom.IPID
	services iwbemservices.ServicesClient
	ctx      context.Context
	methods  map[string]func(wmio.Values) (*wmio.Object, error)
}

func (s *wmiSession) close() {
	ctx, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	for _, c := range s.conns {
		_ = c.Close(ctx)
	}
}

func (s *wmiSession) this() *dcom.ORPCThis { return &dcom.ORPCThis{Version: s.version} }

// WMIFailure — отказ не из-за сети, входа или прав: этап и код DCOM/WMI без текста узла (№311).
type WMIFailure struct{ Stage, Code string }

func (f WMIFailure) Error() string { return strings.Trim(f.Stage+":"+f.Code, ":") }
func (WMIFailure) Is(e error) bool { return e == ErrFailed }

var hresult = regexp.MustCompile(`0x[0-9a-f]{8}\b`)

func stage(name string, e error) error {
	if e = wmiError(e); errors.Is(e, ErrFailed) {
		var f WMIFailure
		errors.As(e, &f)
		return WMIFailure{name, f.Code}
	}
	return e
}

// wmiError — код отказа без текста узла: коды DCOM (5, 0x80070005) и WMI (0x80041003).
func wmiError(e error) error {
	var n net.Error
	t := strings.ToLower(fmt.Sprint(e))
	switch {
	case e == nil, errors.Is(e, ErrAccess), errors.Is(e, ErrFailed):
		return e
	case errors.Is(e, context.DeadlineExceeded), errors.As(e, &n):
		return ErrNet
	case strings.Contains(t, "0x80070005"), strings.Contains(t, "0x80041003"), strings.Contains(t, "0x00000005"), strings.Contains(t, "access denied"), strings.Contains(t, "access_denied"):
		return ErrAccess
	}
	return WMIFailure{Code: hresult.FindString(t)}
}

func connectWMI(ctx context.Context, host string, port int, user, password string) (*wmiSession, error) {
	s := &wmiSession{methods: map[string]func(wmio.Values) (*wmio.Object, error){}}
	ok := false
	defer func() {
		if !ok {
			s.close()
		}
	}()
	epm := gssapi.NewSecurityContext(ctx, security(user, password)...)
	cc, e := dcerpc.Dial(epm, net.JoinHostPort(host, fmt.Sprint(port)), dcerpc.WithTimeout(dialTimeout))
	if e != nil {
		return nil, ErrNet
	}
	s.conns = append(s.conns, cc)
	resolver, e := iobjectexporter.NewObjectExporterClient(epm, cc, dcerpc.WithSeal(), dcerpc.WithTargetName("host/"+host))
	if e != nil {
		return nil, loginError(stage("endpoint", e))
	}
	alive, e := resolver.ServerAlive2(epm, &iobjectexporter.ServerAlive2Request{})
	if e != nil {
		return nil, loginError(stage("endpoint", e))
	}
	s.version = alive.COMVersion
	// №311: без опций безопасности — на том же соединении действует уже установленный защищённый вход; с ними библиотека
	// начинает новый вход без учётных данных и рвёт соединение
	activation, e := iactivation.NewActivationClient(epm, cc)
	if e != nil {
		return nil, loginError(stage("activation", e))
	}
	act, e := activation.RemoteActivation(epm, &iactivation.RemoteActivationRequest{ORPCThis: s.this(), ClassID: wmi.Level1LoginClassID.GUID(),
		IIDs: []*dcom.IID{iwbemlevel1login.Level1LoginIID}, RequestedProtocolSequences: []uint16{7}}) // 7 — TCP
	if e != nil {
		return nil, stage("activation", e)
	}
	if act.HResult != 0 || len(act.InterfaceData) == 0 || act.OXIDBindings == nil {
		if uint32(act.HResult) == 0x80070005 {
			return nil, ErrAccess
		}
		return nil, WMIFailure{"activation", fmt.Sprintf("0x%08x", uint32(act.HResult))}
	}
	s.unknown = act.RemoteUnknown
	// адрес узла — тот, что задан в цели; из ответа берётся только динамический порт
	wc, e := dcerpc.Dial(ctx, host, append(act.OXIDBindings.EndpointsByProtocol("ncacn_ip_tcp"), dcerpc.WithTimeout(dialTimeout))...)
	if e != nil {
		return nil, ErrNet
	}
	s.conns = append(s.conns, wc)
	s.ctx = gssapi.NewSecurityContext(ctx, security(user, password)...)
	if s.cli, e = wmiclient.NewClient(s.ctx, wc, dcerpc.WithSeal(), dcerpc.WithTargetName("host/"+host)); e != nil {
		return nil, stage("bind", e)
	}
	login, e := s.cli.Level1Login().NTLMLogin(s.ctx, &iwbemlevel1login.NTLMLoginRequest{This: s.this(), NetworkResource: "//./root/cimv2"}, dcom.WithIPID(act.InterfaceData[0].IPID()))
	if e != nil {
		return nil, stage("login", e)
	}
	s.services = s.cli.Services().IPID(s.ctx, login.Namespace.InterfacePointer().IPID())
	ok = true
	return s, nil
}

// loginError — на первом обращении отказ в доступе означает отклонённый вход: права ещё не проверялись.
func loginError(e error) error {
	if e = wmiError(e); errors.Is(e, ErrAccess) {
		return ErrAuth
	}
	return e
}

func (s *wmiSession) query(_ context.Context, wql string) ([]row, error) { // контекст входа — общий для всех вызовов соединения
	ctx := s.ctx
	enum, e := s.services.ExecQuery(ctx, &iwbemservices.ExecQueryRequest{This: s.this(), QueryLanguage: &oaut.String{Data: "WQL"}, Query: &oaut.String{Data: wql},
		Flags: int32(wmi.GenericFlagTypeForwardOnly)})
	if e != nil {
		return nil, stage("query", e)
	}
	fetch, e := s.cli.RemoteUnknown2().RemoteQueryInterface2(ctx, &iremunknown2.RemoteQueryInterface2Request{This: s.this(), IPID: enum.Enum.InterfacePointer().IPID().GUID(),
		IIDs: []*dcom.IID{iwbemfetchsmartenum.FetchSmartEnumIID}}, dcom.WithIPID(s.unknown))
	if e != nil {
		return nil, stage("query", e)
	}
	if len(fetch.Interface) == 0 {
		return nil, WMIFailure{Stage: "query"}
	}
	smart, e := s.cli.FetchSmartEnum().GetSmartEnum(ctx, &iwbemfetchsmartenum.GetSmartEnumRequest{This: s.this()}, dcom.WithIPID(fetch.Interface[0].IPID()))
	if e != nil {
		return nil, stage("query", e)
	}
	classes := map[string]*wmio.Class{}
	out := []row{}
	for len(out) < 20000 {
		next, e := s.cli.WCOSmartEnum().Next(ctx, &iwbemwcosmartenum.NextRequest{This: s.this(), Timeout: 60000, Count: 100}, dcom.WithIPID(smart.SmartEnum.InterfacePointer().IPID()))
		if e != nil {
			return nil, stage("query", e)
		}
		if len(next.Buffer) == 0 {
			break
		}
		objects, e := wmi.UnmarshalObjectArrayWithClasses(next.Buffer, classes)
		if e != nil {
			return nil, WMIFailure{Stage: "query"}
		}
		for _, o := range objects.Objects {
			if o.Object != nil && o.Object.Instance != nil {
				out = append(out, row(o.Object.Values()))
			}
		}
	}
	return out, nil
}

// registry — EnumKey (имена подразделов) или GetStringValue из HKLM; разрешены только эти два метода чтения.
func (s *wmiSession) registry(_ context.Context, method, key, value string) (any, error) {
	in, field := wmio.Values{"hDefKey": uint32(0x80000002), "sSubKeyName": key}, "sNames"
	if method == "GetStringValue" {
		in["sValueName"], field = value, "sValue"
	} else if method != "EnumKey" {
		return nil, ErrFailed
	}
	call := s.methods[method] // описание метода читается один раз: вызовов — по три на каждую программу
	if call == nil {
		class := query.NewBuilder(s.ctx, s.services, s.version).Spawn("StdRegProv")
		if _, e := class.Object(); e != nil {
			return nil, wmiError(e)
		}
		m := class.Method(method)
		if _, e := m.Object(); e != nil {
			return nil, wmiError(e)
		}
		call = func(v wmio.Values) (*wmio.Object, error) { return m.Values(v).Exec().Object() }
		s.methods[method] = call
	}
	out, e := call(in)
	if e != nil {
		return nil, wmiError(e)
	}
	if out == nil || out.Instance == nil {
		return nil, ErrFailed
	}
	v := out.Values()
	switch number(v["ReturnValue"]) {
	case 0:
		return v[field], nil
	case 5:
		return nil, ErrAccess
	}
	return nil, ErrFailed
}
