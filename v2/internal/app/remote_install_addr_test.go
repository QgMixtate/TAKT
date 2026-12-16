package app

import (
	"reflect"
	"testing"
)

func TestExpandRemoteAddresses(t *testing.T) {
	got, ok := expandRemoteAddresses([]string{"10.10.4.60-62\n10.10.4.61, 10.10.4.9", "10.10.5.254-10.10.6.1"})
	want := []string{"10.10.4.60", "10.10.4.61", "10.10.4.62", "10.10.4.9", "10.10.5.254", "10.10.5.255", "10.10.6.0", "10.10.6.1"}
	if !ok || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v %v", got, ok)
	}
	for _, bad := range [][]string{{}, {"host"}, {"10.0.0.9-3"}, {"::1"}, {"10.0.0.1-10.0.1.0"}, {"10.0.0.1-x"}} {
		if _, ok := expandRemoteAddresses(bad); ok {
			t.Fatalf("accepted %v", bad)
		}
	}
	if got, ok := expandRemoteAddresses([]string{"10.0.0.1-64"}); !ok || len(got) != 64 {
		t.Fatalf("64: %d %v", len(got), ok)
	}
}
