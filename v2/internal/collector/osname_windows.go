//go:build windows

package collector

import "golang.org/x/sys/windows/registry"

func osNameWindows() string {
	k, e := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE)
	if e != nil {
		return ""
	}
	defer k.Close()
	v, _, e := k.GetStringValue("ProductName")
	if e != nil {
		return ""
	}
	return v
}
