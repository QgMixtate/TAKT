//go:build linux

package agent

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/QgMixtate/surveyscan/v2/contracts"
)

// linuxSampler — /proc/stat, /proc/meminfo, /proc/uptime, /proc/net/dev, statfs точек монтирования из /proc/mounts.
func linuxSampler(root string) sampler {
	var prevBusy, prevTotal uint64
	return func() metricSample {
		s := metricSample{At: time.Now()}
		if busy, total, ok := procCPU(root); ok {
			if prevTotal > 0 && total > prevTotal && busy >= prevBusy {
				v := float64(busy-prevBusy) * 100 / float64(total-prevTotal)
				s.CPU = &v
			}
			prevBusy, prevTotal = busy, total
		}
		if totalKB, availKB, ok := procMem(root); ok && totalKB > 0 {
			used := float64(totalKB-availKB) * 100 / float64(totalKB)
			mb := float64(totalKB) / 1024
			s.Memory, s.MemoryMB = &used, &mb
		}
		if b, e := os.ReadFile(root + "/proc/uptime"); e == nil {
			if f := strings.Fields(string(b)); len(f) > 0 {
				if v, e := strconv.ParseFloat(f[0], 64); e == nil {
					u := int64(v)
					s.Uptime = &u
				}
			}
		}
		if rx, tx, ok := procNet(root); ok {
			s.NetRx, s.NetTx = &rx, &tx
		}
		s.Disks = linuxDisks(root)
		return s
	}
}

func procCPU(root string) (busy, total uint64, ok bool) {
	f, e := os.Open(root + "/proc/stat")
	if e != nil {
		return 0, 0, false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	if !sc.Scan() {
		return 0, 0, false
	}
	fields := strings.Fields(sc.Text())
	if len(fields) < 5 || fields[0] != "cpu" {
		return 0, 0, false
	}
	for i, x := range fields[1:] {
		if i >= 8 { // guest/guest_nice уже входят в user/nice
			break
		}
		v, e := strconv.ParseUint(x, 10, 64)
		if e != nil {
			return 0, 0, false
		}
		total += v
		if i != 3 && i != 4 { // idle, iowait
			busy += v
		}
	}
	return busy, total, true
}

func procMem(root string) (total, avail uint64, ok bool) {
	b, e := os.ReadFile(root + "/proc/meminfo")
	if e != nil {
		return 0, 0, false
	}
	var haveT, haveA bool
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		v, e := strconv.ParseUint(f[1], 10, 64)
		if e != nil {
			continue
		}
		switch f[0] {
		case "MemTotal:":
			total, haveT = v, true
		case "MemAvailable:":
			avail, haveA = v, true
		}
	}
	return total, avail, haveT && haveA && avail <= total
}

func procNet(root string) (rx, tx uint64, ok bool) {
	b, e := os.ReadFile(root + "/proc/net/dev")
	if e != nil {
		return 0, 0, false
	}
	for _, line := range strings.Split(string(b), "\n") {
		name, rest, found := strings.Cut(line, ":")
		name = strings.TrimSpace(name)
		if !found || name == "lo" || name == "" {
			continue
		}
		f := strings.Fields(rest)
		if len(f) < 9 {
			continue
		}
		r, e1 := strconv.ParseUint(f[0], 10, 64)
		t, e2 := strconv.ParseUint(f[8], 10, 64)
		if e1 == nil && e2 == nil {
			rx, tx, ok = rx+r, tx+t, true
		}
	}
	return rx, tx, ok
}

// диски — локальные файловые системы; одно устройство учитывается один раз (bind-монтирования)
var diskFS = map[string]bool{"ext2": true, "ext3": true, "ext4": true, "xfs": true, "btrfs": true, "zfs": true, "vfat": true, "f2fs": true, "jfs": true, "reiserfs": true, "ntfs": true, "ntfs3": true, "exfat": true}

func linuxDisks(root string) []contracts.DiskUsage {
	out := []contracts.DiskUsage{}
	b, e := os.ReadFile(root + "/proc/mounts")
	if e != nil {
		return out
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) < 3 || !diskFS[f[2]] || seen[f[0]] || len(out) >= 32 {
			continue
		}
		mount := strings.ReplaceAll(f[1], `\040`, " ")
		var st syscall.Statfs_t
		if syscall.Statfs(root+mount, &st) != nil || st.Blocks == 0 {
			continue
		}
		seen[f[0]] = true
		total := float64(st.Blocks) * float64(st.Bsize)
		used := float64(st.Blocks-st.Bfree) * float64(st.Bsize)
		// как df: доля от доступного непривилегированным (used + avail)
		denom := used + float64(st.Bavail)*float64(st.Bsize)
		pct := 0.0
		if denom > 0 {
			pct = clampPct(used * 100 / denom)
		}
		if len(mount) > 256 {
			mount = mount[:256]
		}
		out = append(out, contracts.DiskUsage{Mount: mount, UsedPct: pct, TotalGB: total / (1 << 30)})
	}
	return out
}

func hostSampler() sampler { return linuxSampler("") }
