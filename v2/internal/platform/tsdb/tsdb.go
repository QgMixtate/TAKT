// Package tsdb — C55.01: хранение метрик в VictoriaMetrics (single-node, решение пользователя 02.12). Пишет и читает
// только центр: запись — /api/v1/import/prometheus (текстовый формат, метки tenant и asset), чтение — /api/v1/query_range.
// В открытой версии VictoriaMetrics нет прореживания: 5-минутные точки хранятся весь срок (-retentionPeriod=395d, 13 мес.; суффикс «M» VictoriaMetrics не понимает и не запускается).
package tsdb

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Client — адрес VictoriaMetrics (http://127.0.0.1:8428); пустой — мониторинг не настроен.
type Client struct {
	URL  string
	HTTP *http.Client
}

var ErrNotConfigured = errors.New("tsdb: not configured")

// Sample — одна точка ряда: имя метрики (takt_<...>), метки (значения — без кавычек и переводов строк), время, значение.
type Sample struct {
	Name   string
	Labels map[string]string
	At     time.Time
	Value  float64
}

var nameRe = regexp.MustCompile(`^takt_[a-z0-9_]{1,64}$`)
var labelRe = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,31}$`)

func (c *Client) Configured() bool { return c != nil && c.URL != "" }

func (c *Client) client() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: 30 * time.Second}
}

func escape(v string) string {
	v = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(v)
	if len(v) > 256 {
		v = v[:256]
	}
	return v
}

// Write — запись точек одним запросом (не больше 50 000).
func (c *Client) Write(ctx context.Context, samples []Sample) error {
	if !c.Configured() {
		return ErrNotConfigured
	}
	if len(samples) == 0 {
		return nil
	}
	if len(samples) > 50000 {
		return errors.New("tsdb: too many samples")
	}
	var b bytes.Buffer
	for _, s := range samples {
		if !nameRe.MatchString(s.Name) || math.IsNaN(s.Value) || math.IsInf(s.Value, 0) {
			return errors.New("tsdb: invalid sample")
		}
		keys := make([]string, 0, len(s.Labels))
		for k := range s.Labels {
			if !labelRe.MatchString(k) {
				return errors.New("tsdb: invalid label")
			}
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteString(s.Name)
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(k + `="` + escape(s.Labels[k]) + `"`)
		}
		b.WriteString("} ")
		b.WriteString(strconv.FormatFloat(s.Value, 'f', -1, 64))
		b.WriteByte(' ')
		b.WriteString(strconv.FormatInt(s.At.UnixMilli(), 10))
		b.WriteByte('\n')
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.URL, "/")+"/api/v1/import/prometheus", &b)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "text/plain")
	resp, err := c.client().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("tsdb: import http %d", resp.StatusCode)
	}
	return nil
}

// Series — результат query_range: метки и точки [unix секунды, значение].
type Series struct {
	Labels map[string]string
	Points [][2]float64
}

// Selector — выражение «метрика{метки}» с точным совпадением значений (значения экранируются).
func Selector(name string, labels map[string]string) (string, error) {
	if !nameRe.MatchString(name) {
		return "", errors.New("tsdb: invalid name")
	}
	keys := make([]string, 0, len(labels))
	for k := range labels {
		if !labelRe.MatchString(k) {
			return "", errors.New("tsdb: invalid label")
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = k + `="` + escape(labels[k]) + `"`
	}
	return name + "{" + strings.Join(parts, ",") + "}", nil
}

// QueryRange — ряды выражения за [start,end] с шагом step.
func (c *Client) QueryRange(ctx context.Context, query string, start, end time.Time, step time.Duration) ([]Series, error) {
	if !c.Configured() {
		return nil, ErrNotConfigured
	}
	q := url.Values{"query": {query}, "start": {strconv.FormatInt(start.Unix(), 10)}, "end": {strconv.FormatInt(end.Unix(), 10)}, "step": {strconv.Itoa(int(step.Seconds())) + "s"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(c.URL, "/")+"/api/v1/query_range?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.client().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("tsdb: query http %d", resp.StatusCode)
	}
	var body struct {
		Status string `json:"status"`
		Data   struct {
			Result []struct {
				Metric map[string]string `json:"metric"`
				Values [][2]any          `json:"values"`
			} `json:"result"`
		} `json:"data"`
	}
	if err = json.Unmarshal(raw, &body); err != nil || body.Status != "success" {
		return nil, errors.New("tsdb: bad query response")
	}
	out := make([]Series, 0, len(body.Data.Result))
	for _, r := range body.Data.Result {
		s := Series{Labels: r.Metric, Points: make([][2]float64, 0, len(r.Values))}
		for _, v := range r.Values {
			t, ok1 := v[0].(float64)
			str, ok2 := v[1].(string)
			if !ok1 || !ok2 {
				continue
			}
			f, err := strconv.ParseFloat(str, 64)
			if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
				continue
			}
			s.Points = append(s.Points, [2]float64{t, f})
		}
		out = append(out, s)
	}
	return out, nil
}

// Match — выражение «{__name__=~"<re>",метки}»: re — литерал из кода (не ввод пользователя), значения меток экранируются.
func Match(nameRe string, labels map[string]string) (string, error) {
	keys := make([]string, 0, len(labels))
	for k := range labels {
		if !labelRe.MatchString(k) {
			return "", errors.New("tsdb: invalid label")
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := []string{`__name__=~"` + escape(nameRe) + `"`}
	for _, k := range keys {
		parts = append(parts, k+`="`+escape(labels[k])+`"`)
	}
	return "{" + strings.Join(parts, ",") + "}", nil
}

// Query — мгновенный запрос на момент at: у каждого ряда одна точка.
func (c *Client) Query(ctx context.Context, query string, at time.Time) ([]Series, error) {
	if !c.Configured() {
		return nil, ErrNotConfigured
	}
	q := url.Values{"query": {query}, "time": {strconv.FormatInt(at.Unix(), 10)}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(c.URL, "/")+"/api/v1/query?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.client().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("tsdb: query http %d", resp.StatusCode)
	}
	var body struct {
		Status string `json:"status"`
		Data   struct {
			Result []struct {
				Metric map[string]string `json:"metric"`
				Value  [2]any            `json:"value"`
			} `json:"result"`
		} `json:"data"`
	}
	if err = json.Unmarshal(raw, &body); err != nil || body.Status != "success" {
		return nil, errors.New("tsdb: bad query response")
	}
	out := []Series{}
	for _, r := range body.Data.Result {
		t, ok1 := r.Value[0].(float64)
		str, ok2 := r.Value[1].(string)
		f, err := strconv.ParseFloat(str, 64)
		if !ok1 || !ok2 || err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			continue
		}
		out = append(out, Series{Labels: r.Metric, Points: [][2]float64{{t, f}}})
	}
	return out, nil
}

// Storage — макет 58: занятое место и срок хранения из собственных метрик VictoriaMetrics (/metrics:
// vm_data_size_bytes и flag{name="retentionPeriod"}). Пустой срок — флаг не найден.
type Storage struct {
	SizeBytes int64
	Retention string
}

var retentionRe = regexp.MustCompile(`^flag\{[^}]*name="retentionPeriod"[^}]*value="([0-9a-zA-Z.]{1,16})"`)

func (c *Client) Storage(ctx context.Context) (Storage, error) {
	var out Storage
	if !c.Configured() {
		return out, ErrNotConfigured
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(c.URL, "/")+"/metrics", nil)
	if err != nil {
		return out, err
	}
	resp, err := c.client().Do(req)
	if err != nil {
		return out, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return out, fmt.Errorf("tsdb: metrics http %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return out, err
	}
	var size float64
	for _, line := range strings.Split(string(raw), "\n") {
		switch {
		case strings.HasPrefix(line, "vm_data_size_bytes{") || strings.HasPrefix(line, "vm_data_size_bytes "):
			if i := strings.LastIndexByte(line, ' '); i > 0 {
				if v, e := strconv.ParseFloat(line[i+1:], 64); e == nil && v >= 0 && !math.IsInf(v, 0) {
					size += v
				}
			}
		case strings.HasPrefix(line, "flag{"):
			if m := retentionRe.FindStringSubmatch(line); m != nil {
				out.Retention = m[1]
			}
		}
	}
	out.SizeBytes = int64(size)
	return out, nil
}
