package cmdb

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
)

// C58.13 (итоговый макет 37): карточка кластера Kubernetes — сводка из последнего снимка платформы. Пространство имён
// привязано к системе меткой (takt.ru/system, иначе app.kubernetes.io/part-of: имя системы или её UID); среда и
// владелец — тоже из меток. Состояние пространства имён: «поды не готовы» → «перезапуски» → «нет владельца» (ни
// системы, ни владельца) → «норма».

type K8sNodePods struct {
	Node string `json:"node"`
	Pods int    `json:"pods"`
}

type K8sNamespace struct {
	Name        string        `json:"name"`
	SystemUID   *string       `json:"system_uid"`
	SystemName  string        `json:"system_name"`
	SystemLabel string        `json:"system_label"`
	Environment string        `json:"environment"`
	Owner       string        `json:"owner"`
	State       string        `json:"state"` // ok | not_ready | restarts | no_owner
	Restarts    int           `json:"restarts"`
	NotReady    int           `json:"not_ready"`
	Pods        int           `json:"pods"`
	Workloads   int           `json:"workloads"`
	Images      []string      `json:"images"`
	ImageCount  int           `json:"image_count"`
	Nodes       []K8sNodePods `json:"nodes"`
	Created     string        `json:"created"`
}

type K8sNode struct {
	Name     string  `json:"name"`
	AssetUID *string `json:"asset_uid"`
	Ready    bool    `json:"ready"`
	Roles    string  `json:"roles"`
	Kubelet  string  `json:"kubelet"`
	OSImage  string  `json:"os_image"`
	IP       string  `json:"ip"`
	Pods     int     `json:"pods"`
}

type K8sImage struct {
	Image      string   `json:"image"`
	Pods       int      `json:"pods"`
	Namespaces []string `json:"namespaces"`
}

type K8sChange struct {
	Kind   string    `json:"kind"` // host | namespace | image
	Name   string    `json:"name"`
	Change string    `json:"change"` // added | removed
	At     time.Time `json:"at"`
}

type K8sView struct {
	InstanceID      string         `json:"instance_id"`
	Name            string         `json:"name"`
	Version         string         `json:"version"`
	ServiceUID      *string        `json:"system_uid"`
	Criticality     string         `json:"criticality"`
	LastSnapshot    *time.Time     `json:"last_snapshot_at"`
	Complete        bool           `json:"complete"`
	Errors          []string       `json:"errors"`
	NodeCount       int            `json:"node_count"`
	NodesInRegistry int            `json:"nodes_in_registry"`
	NamespaceCount  int            `json:"namespace_count"`
	PodCount        int            `json:"pod_count"`
	ImageCount      int            `json:"image_count"`
	Namespaces      []K8sNamespace `json:"namespaces"`
	Nodes           []K8sNode      `json:"nodes"`
	Images          []K8sImage     `json:"images"`
	History         []K8sChange    `json:"history"`
}

func attrInt(a map[string]any, k string) int {
	switch v := a[k].(type) {
	case float64:
		return int(v)
	case json.Number:
		n, _ := v.Int64()
		return int(n)
	}
	return 0
}

func attrStr(a map[string]any, k string) string {
	if v, ok := a[k].(string); ok {
		return v
	}
	return ""
}

func splitList(s string) []string {
	out := []string{}
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

// KubernetesView — сводка кластера по экземпляру платформы «kubernetes».
func (Store) KubernetesView(ctx context.Context, tx pgx.Tx, tenant, instance string) (K8sView, error) {
	var v K8sView
	if !identifier.Valid(instance) {
		return v, domain.NotFound
	}
	var platform string
	var errs []string
	e := tx.QueryRow(ctx, `SELECT p.instance_id::text,COALESCE(NULLIF(p.name,''),p.instance_key),p.platform,p.service_uid::text,COALESCE(s.criticality,'unknown'),p.last_snapshot_at,
 p.last_complete_at IS NOT NULL AND p.last_complete_at=p.last_snapshot_at,p.errors
FROM cmdb.platform_instances p LEFT JOIN cmdb.services s ON s.tenant_id=p.tenant_id AND s.service_uid=p.service_uid
WHERE p.tenant_id=$1 AND p.instance_id=$2`, tenant, instance).Scan(&v.InstanceID, &v.Name, &platform, &v.ServiceUID, &v.Criticality, &v.LastSnapshot, &v.Complete, &errs)
	if errors.Is(e, pgx.ErrNoRows) || e == nil && platform != "kubernetes" {
		return v, domain.NotFound
	}
	if e != nil {
		return v, e
	}
	if errs == nil {
		errs = []string{}
	}
	v.Errors = errs
	rows, e := tx.Query(ctx, `SELECT kind,name,asset_uid::text,attrs,first_seen,removed_at FROM cmdb.platform_objects WHERE tenant_id=$1 AND instance_id=$2 ORDER BY kind,lower(name),ref`, tenant, instance)
	if e != nil {
		return v, e
	}
	type obj struct {
		kind, name string
		asset      *string
		attrs      map[string]any
		first      time.Time
		removed    *time.Time
	}
	objs := []obj{}
	for rows.Next() {
		var o obj
		var raw []byte
		if e = rows.Scan(&o.kind, &o.name, &o.asset, &raw, &o.first, &o.removed); e != nil {
			rows.Close()
			return v, e
		}
		o.attrs = map[string]any{}
		d := json.NewDecoder(strings.NewReader(string(raw)))
		d.UseNumber()
		_ = d.Decode(&o.attrs)
		objs = append(objs, o)
	}
	rows.Close()
	if e = rows.Err(); e != nil {
		return v, e
	}
	labels := []string{}
	for _, o := range objs {
		if o.kind == "namespace" && o.removed == nil {
			if l := strings.TrimSpace(attrStr(o.attrs, "system")); l != "" {
				labels = append(labels, strings.ToLower(l))
			}
		}
	}
	type svc struct{ uid, name string }
	byLabel := map[string]svc{}
	if len(labels) > 0 {
		rows, e = tx.Query(ctx, `SELECT service_uid::text,name FROM cmdb.services WHERE tenant_id=$1 AND retired_at IS NULL AND (lower(name)=ANY($2::text[]) OR service_uid::text=ANY($2::text[])) ORDER BY service_uid`, tenant, labels)
		if e != nil {
			return v, e
		}
		for rows.Next() {
			var s svc
			if e = rows.Scan(&s.uid, &s.name); e != nil {
				rows.Close()
				return v, e
			}
			for _, k := range []string{strings.ToLower(s.name), s.uid} {
				if _, dup := byLabel[k]; !dup {
					byLabel[k] = s
				}
			}
		}
		rows.Close()
		if e = rows.Err(); e != nil {
			return v, e
		}
	}
	v.Namespaces, v.Nodes, v.Images, v.History = []K8sNamespace{}, []K8sNode{}, []K8sImage{}, []K8sChange{}
	// «История»: появившиеся после первого снимка кластера (за 30 дн) и удалённые из кластера
	recent := time.Now().Add(-30 * 24 * time.Hour)
	var start time.Time
	for _, o := range objs {
		if start.IsZero() || o.first.Before(start) {
			start = o.first
		}
	}
	for _, o := range objs {
		if (o.kind == "host" || o.kind == "namespace" || o.kind == "image") && len(v.History) < 1000 {
			if o.removed != nil {
				v.History = append(v.History, K8sChange{Kind: o.kind, Name: o.name, Change: "removed", At: *o.removed})
			} else if o.first.After(start) && o.first.After(recent) {
				v.History = append(v.History, K8sChange{Kind: o.kind, Name: o.name, Change: "added", At: o.first})
			}
		}
		if o.removed != nil {
			continue
		}
		switch o.kind {
		case "cluster":
			v.Version = attrStr(o.attrs, "version")
			v.PodCount = attrInt(o.attrs, "pods")
		case "host":
			n := K8sNode{Name: o.name, AssetUID: o.asset, Ready: o.attrs["ready"] == true, Roles: attrStr(o.attrs, "roles"), Kubelet: attrStr(o.attrs, "kubelet"),
				OSImage: attrStr(o.attrs, "os_image"), IP: attrStr(o.attrs, "ip"), Pods: attrInt(o.attrs, "pods")}
			v.Nodes = append(v.Nodes, n)
			if o.asset != nil {
				v.NodesInRegistry++
			}
		case "namespace":
			ns := K8sNamespace{Name: o.name, SystemLabel: attrStr(o.attrs, "system"), Environment: attrStr(o.attrs, "environment"), Owner: attrStr(o.attrs, "owner"),
				Restarts: attrInt(o.attrs, "restarts"), NotReady: attrInt(o.attrs, "not_ready"), Pods: attrInt(o.attrs, "pods"), Workloads: attrInt(o.attrs, "workloads"),
				Images: splitList(attrStr(o.attrs, "images")), ImageCount: attrInt(o.attrs, "image_count"), Nodes: []K8sNodePods{}, Created: attrStr(o.attrs, "created")}
			if s, ok := byLabel[strings.ToLower(strings.TrimSpace(ns.SystemLabel))]; ok && ns.SystemLabel != "" {
				uid := s.uid
				ns.SystemUID, ns.SystemName = &uid, s.name
			}
			for _, x := range splitList(attrStr(o.attrs, "nodes")) {
				if name, n, ok := strings.Cut(x, "="); ok {
					c, _ := strconv.Atoi(n)
					ns.Nodes = append(ns.Nodes, K8sNodePods{Node: name, Pods: c})
				}
			}
			switch {
			case ns.NotReady > 0:
				ns.State = "not_ready"
			case ns.Restarts > 0:
				ns.State = "restarts"
			case ns.SystemUID == nil && ns.Owner == "":
				ns.State = "no_owner"
			default:
				ns.State = "ok"
			}
			v.Namespaces = append(v.Namespaces, ns)
		case "image":
			v.Images = append(v.Images, K8sImage{Image: o.name, Pods: attrInt(o.attrs, "pods"), Namespaces: splitList(attrStr(o.attrs, "namespaces"))})
		}
	}
	v.NodeCount, v.NamespaceCount, v.ImageCount = len(v.Nodes), len(v.Namespaces), len(v.Images)
	sort.SliceStable(v.History, func(i, j int) bool { return v.History[i].At.After(v.History[j].At) })
	return v, nil
}
