// Package kubernetes — C58.13 (итоговый макет 37): коннектор API-сервера Kubernetes только на чтение. Вход — токен
// служебной учётной записи (`Authorization: Bearer`), достаточно ClusterRole с get/list на nodes, namespaces, pods и
// apps/deployments, statefulsets, daemonsets. Читаются версия, узлы (systemUUID — для сопоставления с хостом реестра),
// пространства имён (метки системы, среды и владельца), поды (число, перезапуски, образы, узлы) и рабочие нагрузки.
// Итог — снимок платформы C57 «kubernetes». Только GET; HTTP-прокси окружения не используется; секреты кластера
// (Secret, ConfigMap) не читаются.
package kubernetes

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/QgMixtate/surveyscan/v2/contracts"
	"github.com/QgMixtate/surveyscan/v2/internal/remote/tlspin"
)

type Target struct {
	Host       string
	Port       int    // 0 — 6443
	Cluster    string // имя кластера для отображения (логин учётки)
	Token      []byte
	CAPEM      []byte
	ServerName string
	CertSHA256 string
	Timeout    time.Duration
}

var (
	ErrPolicy        = tlspin.ErrPolicy
	ErrCertChanged   = tlspin.ErrCertChanged
	ErrAuth          = errors.New("kubernetes: token rejected (auth_failed)")
	ErrNotKubernetes = errors.New("kubernetes: no Kubernetes API at address (not_kubernetes)")
)

const (
	DefaultPort = 6443
	maxPods     = 100000
	pageSize    = 500
)

// Метки пространства имён для привязки к системе, среде и владельцу (первая найденная).
var (
	SystemLabels      = []string{"takt.ru/system", "app.kubernetes.io/part-of"}
	EnvironmentLabels = []string{"takt.ru/environment", "environment", "env"}
	OwnerLabels       = []string{"takt.ru/owner", "owner", "team"}
)

type meta struct {
	Name              string            `json:"name"`
	Namespace         string            `json:"namespace"`
	Labels            map[string]string `json:"labels"`
	CreationTimestamp time.Time         `json:"creationTimestamp"`
}

type Node struct {
	Meta   meta `json:"metadata"`
	Status struct {
		NodeInfo struct {
			SystemUUID       string `json:"systemUUID"`
			KubeletVersion   string `json:"kubeletVersion"`
			OSImage          string `json:"osImage"`
			KernelVersion    string `json:"kernelVersion"`
			ContainerRuntime string `json:"containerRuntimeVersion"`
		} `json:"nodeInfo"`
		Addresses []struct {
			Type    string `json:"type"`
			Address string `json:"address"`
		} `json:"addresses"`
		Capacity   map[string]string `json:"capacity"`
		Conditions []struct {
			Type   string `json:"type"`
			Status string `json:"status"`
		} `json:"conditions"`
	} `json:"status"`
}

type Namespace struct {
	Meta   meta `json:"metadata"`
	Status struct {
		Phase string `json:"phase"`
	} `json:"status"`
}

type Pod struct {
	Meta meta `json:"metadata"`
	Spec struct {
		NodeName   string `json:"nodeName"`
		Containers []struct {
			Image string `json:"image"`
		} `json:"containers"`
	} `json:"spec"`
	Status struct {
		Phase             string `json:"phase"`
		ContainerStatuses []struct {
			Ready        bool `json:"ready"`
			RestartCount int  `json:"restartCount"`
		} `json:"containerStatuses"`
	} `json:"status"`
}

type Inventory struct {
	Version    string
	Nodes      []Node
	Namespaces []Namespace
	Pods       []Pod
	Workloads  map[string]int // пространство имён → развёртываний (Deployment + StatefulSet + DaemonSet)
	Errors     []string
}

type client struct {
	http  *http.Client
	base  string
	token string
}

func (c *client) get(ctx context.Context, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		if errors.Is(err, tlspin.ErrCertChanged) || strings.Contains(err.Error(), "cert_changed") {
			return ErrCertChanged
		}
		return err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == 401:
		return ErrAuth
	case resp.StatusCode == 403:
		return errForbidden
	case resp.StatusCode == 404:
		return ErrNotKubernetes
	case resp.StatusCode != 200:
		return fmt.Errorf("kubernetes: http %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return err
	}
	if json.Unmarshal(b, out) != nil {
		return ErrNotKubernetes
	}
	return nil
}

var errForbidden = errors.New("kubernetes: forbidden")

type list[T any] struct {
	Items    []T `json:"items"`
	Metadata struct {
		Continue string `json:"continue"`
	} `json:"metadata"`
}

// all — постраничное чтение списка (limit/continue) не больше max элементов.
func all[T any](ctx context.Context, c *client, path string, max int) ([]T, error) {
	out := []T{}
	cont := ""
	for {
		q := url.Values{"limit": {strconv.Itoa(pageSize)}}
		if cont != "" {
			q.Set("continue", cont)
		}
		var page list[T]
		if err := c.get(ctx, path+"?"+q.Encode(), &page); err != nil {
			return out, err
		}
		out = append(out, page.Items...)
		if page.Metadata.Continue == "" || len(out) >= max {
			return out, nil
		}
		cont = page.Metadata.Continue
	}
}

// Collect читает кластер. Ошибка версии (адрес, токен, сертификат) — ошибка; запрет на отдельный список — код в Errors.
func Collect(ctx context.Context, t Target) (*Inventory, error) {
	timeout := t.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if len(t.Token) == 0 || len(t.Token) > 8192 || strings.ContainsAny(string(t.Token), "\r\n ") {
		return nil, ErrAuth
	}
	cfg, err := tlspin.Config(t.CAPEM, t.ServerName, t.Host, t.CertSHA256)
	if err != nil {
		return nil, err
	}
	port := t.Port
	if port == 0 {
		port = DefaultPort
	}
	tr := &http.Transport{Proxy: nil, TLSClientConfig: cfg, DialContext: (&net.Dialer{Timeout: 15 * time.Second}).DialContext, TLSHandshakeTimeout: 15 * time.Second, ResponseHeaderTimeout: time.Minute, MaxIdleConnsPerHost: 4}
	defer tr.CloseIdleConnections()
	c := &client{http: &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		base: (&url.URL{Scheme: "https", Host: net.JoinHostPort(t.Host, strconv.Itoa(port))}).String(), token: string(t.Token)}
	inv := &Inventory{Workloads: map[string]int{}, Errors: []string{}}
	var ver struct {
		GitVersion string `json:"gitVersion"`
	}
	if err = c.get(ctx, "/version", &ver); err != nil {
		if errors.Is(err, errForbidden) {
			return nil, ErrAuth
		}
		return nil, err
	}
	if ver.GitVersion == "" {
		return nil, ErrNotKubernetes
	}
	inv.Version = ver.GitVersion
	problem := func(what string, err error) {
		if errors.Is(err, errForbidden) {
			inv.Errors = append(inv.Errors, what+":forbidden")
		} else {
			inv.Errors = append(inv.Errors, what+":unavailable")
		}
	}
	if inv.Nodes, err = all[Node](ctx, c, "/api/v1/nodes", 5000); err != nil {
		problem("nodes", err)
	}
	if inv.Namespaces, err = all[Namespace](ctx, c, "/api/v1/namespaces", 5000); err != nil {
		problem("namespaces", err)
	}
	if inv.Pods, err = all[Pod](ctx, c, "/api/v1/pods", maxPods); err != nil {
		problem("pods", err)
	}
	for _, kind := range []string{"deployments", "statefulsets", "daemonsets"} {
		items, err := all[struct {
			Meta meta `json:"metadata"`
		}](ctx, c, "/apis/apps/v1/"+kind, 50000)
		if err != nil {
			problem(kind, err)
			continue
		}
		for _, w := range items {
			inv.Workloads[w.Meta.Namespace]++
		}
	}
	return inv, nil
}

func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func label(labels map[string]string, keys []string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(labels[k]); v != "" {
			return cut(v, 256)
		}
	}
	return ""
}

// joinCut — список через запятую не длиннее limit (атрибут снимка — строка до 1024).
func joinCut(items []string, limit int) string {
	out := ""
	for _, s := range items {
		next := s
		if out != "" {
			next = out + "," + s
		}
		if len(next) > limit {
			break
		}
		out = next
	}
	return out
}

// Snapshot — снимок платформы C57 «kubernetes»: кластер, узлы (host), пространства имён (namespace), образы (image).
func Snapshot(inv *Inventory, address, cluster string, target *string, at time.Time) contracts.PlatformSnapshot {
	name := strings.TrimSpace(cluster)
	if name == "" {
		name = address
	}
	s := contracts.PlatformSnapshot{Major: 1, Target: target, Platform: "kubernetes", Instance: cut("kubernetes:"+address, 256), InstanceName: cut(name, 256), CollectedAt: at.UTC(),
		Complete: len(inv.Errors) == 0, Objects: []contracts.PlatformObject{}, Relations: []contracts.PlatformRelation{}, Errors: append([]string{}, inv.Errors...)}
	add := func(o contracts.PlatformObject) {
		if o.MACs == nil {
			o.MACs = []string{}
		}
		if o.Attrs == nil {
			o.Attrs = map[string]any{}
		}
		if len(s.Objects) < 20000 {
			s.Objects = append(s.Objects, o)
		}
	}
	has := map[string]bool{}
	rel := func(from, typ, to string) {
		if has[from] && has[to] && len(s.Relations) < 50000 {
			s.Relations = append(s.Relations, contracts.PlatformRelation{From: from, Type: typ, To: to})
		}
	}
	// поды: по пространству имён и узлу; образы — по пространствам имён
	type nsAgg struct {
		pods, notReady, restarts int
		nodes                    map[string]int
		images                   map[string]int
	}
	byNS := map[string]*nsAgg{}
	nodePods := map[string]int{}
	imagePods := map[string]int{}
	imageNS := map[string]map[string]bool{}
	for _, p := range inv.Pods {
		if p.Status.Phase == "Succeeded" || p.Status.Phase == "Failed" {
			continue
		}
		a := byNS[p.Meta.Namespace]
		if a == nil {
			a = &nsAgg{nodes: map[string]int{}, images: map[string]int{}}
			byNS[p.Meta.Namespace] = a
		}
		a.pods++
		ready := p.Status.Phase == "Running" && len(p.Status.ContainerStatuses) > 0
		for _, cs := range p.Status.ContainerStatuses {
			a.restarts += cs.RestartCount
			ready = ready && cs.Ready
		}
		if !ready {
			a.notReady++
		}
		if p.Spec.NodeName != "" {
			a.nodes[p.Spec.NodeName]++
			nodePods[p.Spec.NodeName]++
		}
		for _, c := range p.Spec.Containers {
			img := cut(strings.TrimSpace(c.Image), 256)
			if img == "" {
				continue
			}
			a.images[img]++
			imagePods[img]++
			if imageNS[img] == nil {
				imageNS[img] = map[string]bool{}
			}
			imageNS[img][p.Meta.Namespace] = true
		}
	}
	total := 0
	for _, a := range byNS {
		total += a.pods
	}
	add(contracts.PlatformObject{Ref: "cluster", Kind: "cluster", Name: cut(name, 256), Attrs: map[string]any{"platform": "kubernetes", "version": cut(inv.Version, 64),
		"nodes": len(inv.Nodes), "namespaces": len(inv.Namespaces), "pods": total, "images": len(imagePods)}})
	has["cluster"] = true
	for _, n := range inv.Nodes {
		ref := cut("node:"+n.Meta.Name, 256)
		ready := false
		for _, c := range n.Status.Conditions {
			if c.Type == "Ready" {
				ready = c.Status == "True"
			}
		}
		roles := []string{}
		for k := range n.Meta.Labels {
			if r, ok := strings.CutPrefix(k, "node-role.kubernetes.io/"); ok && r != "" {
				roles = append(roles, r)
			}
		}
		sort.Strings(roles)
		ip := ""
		for _, a := range n.Status.Addresses {
			if a.Type == "InternalIP" && ip == "" {
				ip = a.Address
			}
		}
		o := contracts.PlatformObject{Ref: ref, Kind: "host", Name: cut(n.Meta.Name, 256), Hostname: ptr(cut(n.Meta.Name, 256)),
			Attrs: map[string]any{"ready": ready, "roles": joinCut(roles, 256), "kubelet": cut(n.Status.NodeInfo.KubeletVersion, 64), "os_image": cut(n.Status.NodeInfo.OSImage, 256),
				"kernel": cut(n.Status.NodeInfo.KernelVersion, 128), "runtime": cut(n.Status.NodeInfo.ContainerRuntime, 128), "ip": cut(ip, 64), "pods": nodePods[n.Meta.Name],
				"cpu": cut(n.Status.Capacity["cpu"], 32), "memory": cut(n.Status.Capacity["memory"], 32)}}
		if u := strings.ToLower(strings.TrimSpace(n.Status.NodeInfo.SystemUUID)); u != "" {
			o.BiosUUID = &u
		}
		add(o)
		has[o.Ref] = true
		rel(o.Ref, "member_of", "cluster")
	}
	for _, ns := range inv.Namespaces {
		a := byNS[ns.Meta.Name]
		if a == nil {
			a = &nsAgg{nodes: map[string]int{}, images: map[string]int{}}
		}
		images := make([]string, 0, len(a.images))
		for img := range a.images {
			images = append(images, img)
		}
		sort.Strings(images)
		nodes := make([]string, 0, len(a.nodes))
		for nd := range a.nodes {
			nodes = append(nodes, nd)
		}
		sort.Slice(nodes, func(i, j int) bool {
			if a.nodes[nodes[i]] != a.nodes[nodes[j]] {
				return a.nodes[nodes[i]] > a.nodes[nodes[j]]
			}
			return nodes[i] < nodes[j]
		})
		perNode := make([]string, 0, len(nodes))
		for _, nd := range nodes {
			perNode = append(perNode, nd+"="+strconv.Itoa(a.nodes[nd]))
		}
		ref := cut("ns:"+ns.Meta.Name, 256)
		created := ""
		if !ns.Meta.CreationTimestamp.IsZero() {
			created = ns.Meta.CreationTimestamp.UTC().Format(time.RFC3339)
		}
		add(contracts.PlatformObject{Ref: ref, Kind: "namespace", Name: cut(ns.Meta.Name, 256), Attrs: map[string]any{
			"phase": cut(ns.Status.Phase, 32), "pods": a.pods, "not_ready": a.notReady, "restarts": a.restarts, "workloads": inv.Workloads[ns.Meta.Name],
			"images": joinCut(images, 1024), "image_count": len(images), "nodes": joinCut(perNode, 1024),
			"system": label(ns.Meta.Labels, SystemLabels), "environment": label(ns.Meta.Labels, EnvironmentLabels), "owner": label(ns.Meta.Labels, OwnerLabels), "created": created}})
		has[ref] = true
		rel(ref, "member_of", "cluster")
		for _, nd := range nodes {
			rel(ref, "runs_on", cut("node:"+nd, 256))
		}
	}
	imgs := make([]string, 0, len(imagePods))
	for img := range imagePods {
		imgs = append(imgs, img)
	}
	sort.Strings(imgs)
	for _, img := range imgs {
		ref := cut("image:"+img, 256)
		nss := make([]string, 0, len(imageNS[img]))
		for ns := range imageNS[img] {
			nss = append(nss, ns)
		}
		sort.Strings(nss)
		add(contracts.PlatformObject{Ref: ref, Kind: "image", Name: cut(img, 256), Attrs: map[string]any{"pods": imagePods[img], "namespaces": joinCut(nss, 1024)}})
		has[ref] = true
		for _, ns := range nss {
			rel(ref, "member_of", cut("ns:"+ns, 256))
		}
	}
	return s
}

func ptr(s string) *string { return &s }
