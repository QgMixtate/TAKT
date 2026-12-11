package app

import (
	"context"
	"encoding/json"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"
)

// Итоговый макет 08 «Карточка хоста»: обзор — ПО (первые строки), пользователи и группы (администраторы, удалённый
// рабочий стол, пользователи, локальные учётки, последний вход), сеть (интерфейсы, шлюз/DNS, открытые порты),
// ресурсы (логические CPU, память) и стойка. Только из профиля 1.2 (inventory.record_facts12).

type HostSoftwareItem struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type HostLastLogon struct {
	Name string `json:"name"`
	At   string `json:"at"`
}

type HostUsersDigest struct {
	Admins    []string       `json:"admins"`
	RDP       []string       `json:"rdp"`
	Users     []string       `json:"users"`
	Local     []string       `json:"local"`
	LastLogon *HostLastLogon `json:"last_logon"`
}

type HostInterface struct {
	Name      string   `json:"name"`
	Addresses []string `json:"addresses"`
	MAC       string   `json:"mac"`
	Gateways  []string `json:"gateways"`
	DNS       []string `json:"dns"`
}

type HostDigest struct {
	SoftwareTop []HostSoftwareItem `json:"software_top"`
	Users       HostUsersDigest    `json:"users"`
	Interfaces  []HostInterface    `json:"interfaces"`
	Ports       []int              `json:"open_ports"`
	CPUs        int                `json:"cpus"`
	MemoryMB    int                `json:"memory_mb"`
	Rack        string             `json:"rack"`
}

var adminGroups = map[string]bool{"administrators": true, "администраторы": true, "sudo": true, "wheel": true, "admin": true}
var rdpGroups = map[string]bool{"remote desktop users": true, "пользователи удаленного рабочего стола": true, "пользователи удалённого рабочего стола": true}
var userGroups = map[string]bool{"users": true, "пользователи": true}

// sectionRows — строки раздела профиля 1.2 (record_key → поле → значение), до 5000 полей.
func sectionRows(ctx context.Context, tx pgx.Tx, tenant, uid, section string) ([]map[string]json.RawMessage, error) {
	rows, e := tx.Query(ctx, `SELECT record_key,field_name,value FROM inventory.record_facts12 WHERE tenant_id=$1 AND asset_uid=$2 AND section_name=$3 ORDER BY record_key LIMIT 5000`, tenant, uid, section)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	idx := map[string]int{}
	out := []map[string]json.RawMessage{}
	for rows.Next() {
		var key, field string
		var v []byte
		if e = rows.Scan(&key, &field, &v); e != nil {
			return nil, e
		}
		i, ok := idx[key]
		if !ok {
			i = len(out)
			idx[key] = i
			out = append(out, map[string]json.RawMessage{})
		}
		out[i][field] = v
	}
	return out, rows.Err()
}

func rawString(r map[string]json.RawMessage, k string) string {
	var s string
	if json.Unmarshal(r[k], &s) == nil {
		return s
	}
	var n json.Number
	if json.Unmarshal(r[k], &n) == nil {
		return n.String()
	}
	return ""
}

func rawInt(r map[string]json.RawMessage, k string) int {
	var f float64
	if json.Unmarshal(r[k], &f) == nil {
		return int(f)
	}
	return 0
}

func rawStrings(r map[string]json.RawMessage, k string) []string {
	var l []string
	if json.Unmarshal(r[k], &l) == nil {
		return l
	}
	return nil
}

func addUnique(l []string, v string) []string {
	for _, x := range l {
		if x == v {
			return l
		}
	}
	return append(l, v)
}

func hostDigest(ctx context.Context, tx pgx.Tx, tenant, uid string) (HostDigest, error) {
	out := HostDigest{SoftwareTop: []HostSoftwareItem{}, Users: HostUsersDigest{Admins: []string{}, RDP: []string{}, Users: []string{}, Local: []string{}}, Interfaces: []HostInterface{}, Ports: []int{}}
	sw, e := sectionRows(ctx, tx, tenant, uid, "software")
	if e != nil {
		return out, e
	}
	for _, r := range sw {
		if n := rawString(r, "name"); n != "" {
			out.SoftwareTop = append(out.SoftwareTop, HostSoftwareItem{Name: n, Version: rawString(r, "version")})
		}
	}
	sort.Slice(out.SoftwareTop, func(i, j int) bool {
		return strings.ToLower(out.SoftwareTop[i].Name) < strings.ToLower(out.SoftwareTop[j].Name)
	})
	if len(out.SoftwareTop) > 6 {
		out.SoftwareTop = out.SoftwareTop[:6]
	}
	ug, e := sectionRows(ctx, tx, tenant, uid, "users_groups")
	if e != nil {
		return out, e
	}
	for _, r := range ug {
		name := rawString(r, "name")
		switch rawString(r, "kind") {
		case "membership":
			g := strings.ToLower(rawString(r, "group"))
			if adminGroups[g] {
				out.Users.Admins = addUnique(out.Users.Admins, name)
			} else if rdpGroups[g] {
				out.Users.RDP = addUnique(out.Users.RDP, name)
			} else if userGroups[g] {
				out.Users.Users = addUnique(out.Users.Users, name)
			}
		case "user":
			if rawInt(r, "uid") >= 1000 || rawString(r, "uid") == "" || strings.Contains(strings.ToLower(rawString(r, "sid")), "s-1-5-21") {
				label := name
				if string(r["disabled"]) == "true" || string(r["enabled"]) == "false" {
					label += " (отключена)"
				}
				out.Users.Local = addUnique(out.Users.Local, label)
			}
		case "logon":
			at := rawString(r, "last")
			if out.Users.LastLogon == nil || at > out.Users.LastLogon.At {
				out.Users.LastLogon = &HostLastLogon{Name: name, At: at}
			}
		}
	}
	nw, e := sectionRows(ctx, tx, tenant, uid, "network")
	if e != nil {
		return out, e
	}
	for _, r := range nw {
		var addrs []struct {
			IP     string `json:"ip"`
			Prefix int    `json:"prefix"`
		}
		_ = json.Unmarshal(r["addresses"], &addrs)
		x := HostInterface{Name: rawString(r, "name"), MAC: rawString(r, "mac"), Addresses: []string{}, Gateways: rawStrings(r, "gateways"), DNS: rawStrings(r, "dns_servers")}
		for _, a := range addrs {
			if strings.HasPrefix(a.IP, "127.") || a.IP == "::1" || strings.HasPrefix(strings.ToLower(a.IP), "fe80") {
				continue
			}
			s := a.IP
			if a.Prefix > 0 {
				s += "/" + itoa(a.Prefix)
			}
			x.Addresses = append(x.Addresses, s)
		}
		if len(x.Addresses) == 0 || x.Name == "lo" {
			continue
		}
		if x.Gateways == nil {
			x.Gateways = []string{}
		}
		if x.DNS == nil {
			x.DNS = []string{}
		}
		out.Interfaces = append(out.Interfaces, x)
	}
	rp, e := sectionRows(ctx, tx, tenant, uid, "routes_ports")
	if e != nil {
		return out, e
	}
	ports := map[int]bool{}
	for _, r := range rp {
		k := rawString(r, "kind")
		if k == "route" {
			if d := rawString(r, "destination"); d == "0.0.0.0/0" {
				gw, ifc := rawString(r, "gateway"), rawString(r, "interface")
				for i := range out.Interfaces {
					if out.Interfaces[i].Name == ifc || len(out.Interfaces) == 1 {
						out.Interfaces[i].Gateways = addUnique(out.Interfaces[i].Gateways, gw)
					}
				}
			}
			continue
		}
		if (k == "tcp" || k == "tcp6") && (strings.EqualFold(rawString(r, "state"), "listen") || rawInt(r, "remote_port") == 0) {
			if p := rawInt(r, "local_port"); p > 0 {
				ports[p] = true
			}
		}
	}
	for p := range ports {
		out.Ports = append(out.Ports, p)
	}
	sort.Ints(out.Ports)
	if len(out.Ports) > 30 {
		out.Ports = out.Ports[:30]
	}
	hw, e := sectionRows(ctx, tx, tenant, uid, "hardware")
	if e != nil {
		return out, e
	}
	for _, r := range hw {
		switch rawString(r, "kind") {
		case "cpu":
			out.CPUs += rawInt(r, "logical_processors")
		case "memory":
			out.MemoryMB += rawInt(r, "bytes") >> 20
		}
	}
	e = tx.QueryRow(ctx, `SELECT COALESCE((SELECT r.name||' · '||p.unit_from||CASE WHEN p.unit_to>p.unit_from THEN '–'||p.unit_to ELSE '' END||' U' FROM infra.placements p JOIN infra.objects r ON r.tenant_id=p.tenant_id AND r.object_id=p.rack_id
WHERE p.tenant_id=$1 AND p.item_kind='host' AND p.item_id=$2 AND p.valid_to IS NULL LIMIT 1),'')`, tenant, uid).Scan(&out.Rack)
	return out, e
}
