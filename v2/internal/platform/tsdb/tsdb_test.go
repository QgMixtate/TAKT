package tsdb

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestWriteAndQuery(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/import/prometheus":
			b, _ := io.ReadAll(r.Body)
			got = string(b)
			w.WriteHeader(204)
		case "/api/v1/query_range":
			if r.URL.Query().Get("query") != `takt_cpu_pct_avg{asset="a-1",tenant="t-1"}` || r.URL.Query().Get("step") != "300s" {
				http.Error(w, "bad query "+r.URL.RawQuery, 400)
				return
			}
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"matrix","result":[{"metric":{"__name__":"takt_cpu_pct_avg","asset":"a-1"},"values":[[1700000000,"37.5"],[1700000300,"NaN"],[1700000600,"41"]]}]}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	c := &Client{URL: srv.URL}
	at := time.UnixMilli(1700000000123)
	if err := c.Write(context.Background(), []Sample{{Name: "takt_cpu_pct_avg", Labels: map[string]string{"tenant": "t-1", "asset": "a-1"}, At: at, Value: 37.5},
		{Name: "takt_disk_used_pct", Labels: map[string]string{"tenant": "t-1", "asset": "a-1", "mount": `C:\ "x"`}, At: at, Value: 93}}); err != nil {
		t.Fatal(err)
	}
	want := "takt_cpu_pct_avg{asset=\"a-1\",tenant=\"t-1\"} 37.5 1700000000123\ntakt_disk_used_pct{asset=\"a-1\",mount=\"C:\\\\ \\\"x\\\"\",tenant=\"t-1\"} 93 1700000000123\n"
	if got != want {
		t.Fatalf("import body:\n%q\nwant\n%q", got, want)
	}
	if err := c.Write(context.Background(), []Sample{{Name: "evil{x}", At: at}}); err == nil {
		t.Fatal("invalid metric name accepted")
	}
	sel, _ := Selector("takt_cpu_pct_avg", map[string]string{"tenant": "t-1", "asset": "a-1"})
	s, err := c.QueryRange(context.Background(), sel, time.Unix(1700000000, 0), time.Unix(1700000600, 0), 5*time.Minute)
	if err != nil || len(s) != 1 || len(s[0].Points) != 2 || s[0].Points[1][1] != 41 {
		t.Fatalf("query: %+v %v", s, err)
	}
	if _, err = (&Client{}).QueryRange(context.Background(), sel, time.Now(), time.Now(), time.Minute); err != ErrNotConfigured {
		t.Fatal("unconfigured client", err)
	}
	if !strings.Contains(sel, `asset="a-1"`) {
		t.Fatal(sel)
	}
}

func TestStorage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/metrics" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte("# HELP x\nvm_data_size_bytes{type=\"storage/big\"} 1000\nvm_data_size_bytes{type=\"indexdb/file\"} 24\nflag{name=\"retentionPeriod\", value=\"395d\", is_set=\"true\"} 1\nflag{name=\"httpListenAddr\", value=\":8428\"} 1\n"))
	}))
	defer srv.Close()
	s, err := (&Client{URL: srv.URL}).Storage(context.Background())
	if err != nil || s.SizeBytes != 1024 || s.Retention != "395d" {
		t.Fatalf("%+v %v", s, err)
	}
	if _, err = (&Client{}).Storage(context.Background()); err != ErrNotConfigured {
		t.Fatal(err)
	}
}
