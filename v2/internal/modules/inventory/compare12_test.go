package inventory

import (
	"encoding/json"
	"testing"
)

// №182: соединения TCP (кроме LISTEN) не попадают в сравнение дат; прослушиваемые порты, UDP и маршруты — попадают.
func TestTransient12(t *testing.T) {
	row := func(v map[string]any) map[string]json.RawMessage {
		out := map[string]json.RawMessage{}
		for k, x := range v {
			out[k], _ = json.Marshal(x)
		}
		return out
	}
	cases := []struct {
		section string
		fields  map[string]any
		want    bool
	}{
		{"routes_ports", map[string]any{"kind": "tcp", "state": "ESTABLISHED", "local_port": 51234, "remote_port": 18443}, true},
		{"routes_ports", map[string]any{"kind": "tcp", "state": "TIME_WAIT"}, true},
		{"routes_ports", map[string]any{"kind": "tcp", "state": "Established"}, true},
		{"routes_ports", map[string]any{"kind": "tcp", "state": "LISTEN", "local_port": 22}, false},
		{"routes_ports", map[string]any{"kind": "tcp", "state": "Listen"}, false},
		{"routes_ports", map[string]any{"kind": "tcp", "state": "LISTEN", "local_port": 38121}, true},
		{"routes_ports", map[string]any{"kind": "tcp", "state": "LISTEN", "local_port": 18443}, false},
		{"routes_ports", map[string]any{"kind": "udp", "local_port": 53}, false},
		{"routes_ports", map[string]any{"kind": "route", "destination": "0.0.0.0/0"}, false},
		{"services", map[string]any{"name": "sshd", "state": "running"}, false},
	}
	for _, c := range cases {
		if got := transient12(c.section, row(c.fields)); got != c.want {
			t.Fatalf("%s %v: got %v", c.section, c.fields, got)
		}
	}
}
