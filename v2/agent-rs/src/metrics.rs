//! C55.01 — метрики хоста (contracts/c55-metrics.schema.json): замер раз в минуту, окно 5 мин (мин/сред/макс ЦП и
//! памяти, последние значения дисков, скорость сети по счётчикам за окно). Пакет подписывается ключом агента с
//! префиксом SURVEYSCAN-METRICS-V1 и уходит тем же путём, что heartbeat (collector площадки). При недоступности
//! копится не больше 24 окон (2 ч) в памяти; отказ по содержимому (4xx) — окна отбрасываются; центр без
//! VictoriaMetrics («not_configured») — 5 мин не слать (№214: было 1 ч — после включения metrics_url агенты молчали до часа). Выключение — SURVEYSCAN_AGENT_METRICS=0.

use crate::{canonical, client::Client, sign, state};
use serde_json::{json, Value};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

/// №214: пауза после ответа «хранилище не настроено» — центр могут включить в любой момент; запрос раз в 5 мин дёшев.
pub const NOT_CONFIGURED_PAUSE: i64 = 300;

pub const METRICS_DOMAIN: &[u8] = b"SURVEYSCAN-METRICS-V1\n";

#[derive(Clone, Debug, PartialEq)]
pub struct Disk {
    pub mount: String,
    pub used_pct: f64,
    pub total_gb: f64,
}

/// Один замер; None — показатель на этой ОС недоступен.
#[derive(Clone, Debug, Default)]
pub struct Sample {
    pub at: i64, // unix секунды
    pub cpu: Option<f64>,
    pub memory: Option<f64>,
    pub memory_mb: Option<f64>,
    pub disks: Option<Vec<Disk>>,
    pub net_rx: Option<u64>,
    pub net_tx: Option<u64>,
    pub uptime: Option<i64>,
}

fn clamp_pct(v: f64) -> f64 {
    v.clamp(0.0, 100.0)
}

fn stats(values: &[f64]) -> Value {
    if values.is_empty() {
        return Value::Null;
    }
    let (mut lo, mut hi, mut sum) = (values[0], values[0], 0.0);
    for v in values {
        lo = lo.min(*v);
        hi = hi.max(*v);
        sum += v;
    }
    json!({"min": lo, "avg": sum / values.len() as f64, "max": hi})
}

fn rfc3339(unix: i64) -> String {
    OffsetDateTime::from_unix_timestamp(unix).ok().and_then(|t| t.format(&Rfc3339).ok()).unwrap_or_default()
}

fn opt(v: Option<f64>) -> Value {
    v.filter(|x| x.is_finite()).map(Value::from).unwrap_or(Value::Null)
}

/// Окно замеров и очередь закрытых окон.
#[derive(Default)]
pub struct Window {
    samples: Vec<Sample>,
    carry: Option<Sample>, // последний замер прошлого окна — начало отсчёта счётчиков сети
    pub pending: Vec<Value>,
}

impl Window {
    pub fn push(&mut self, s: Sample) {
        self.samples.push(s);
    }

    /// Точка окна по накопленным замерам (end — граница окна, unix секунды).
    pub fn close(&mut self, end: i64, seconds: i64) -> Option<Value> {
        let s = std::mem::take(&mut self.samples);
        let last = s.last()?.clone();
        let cpu: Vec<f64> = s.iter().filter_map(|x| x.cpu).filter(|v| v.is_finite()).map(clamp_pct).collect();
        let mem: Vec<f64> = s.iter().filter_map(|x| x.memory).filter(|v| v.is_finite()).map(clamp_pct).collect();
        let first = self.carry.take().unwrap_or_else(|| s[0].clone());
        let dt = (last.at - first.at) as f64;
        let rate = |a: Option<u64>, b: Option<u64>| -> Value {
            match (a, b) {
                (Some(a), Some(b)) if dt > 0.0 && b >= a => Value::from((b - a) as f64 * 8.0 / dt),
                _ => Value::Null,
            }
        };
        let disks: Vec<Value> = last.disks.clone().unwrap_or_default().into_iter().take(32)
            .map(|d| json!({"mount": d.mount, "used_pct": clamp_pct(d.used_pct), "total_gb": d.total_gb.max(0.0)})).collect();
        let p = json!({
            "window_end": rfc3339(end), "window_seconds": seconds,
            "cpu_pct": stats(&cpu), "memory_pct": stats(&mem), "memory_total_mb": opt(last.memory_mb),
            "disks": disks, "net_in_bps": rate(first.net_rx, last.net_rx), "net_out_bps": rate(first.net_tx, last.net_tx),
            "uptime_seconds": last.uptime.filter(|u| *u >= 0).map(Value::from).unwrap_or(Value::Null), "services": []
        });
        self.carry = Some(last);
        Some(p)
    }

    pub fn queue(&mut self, p: Value) {
        self.pending.push(p);
        if self.pending.len() > 24 {
            let cut = self.pending.len() - 24;
            self.pending.drain(..cut);
        }
    }
}

/// Итог отправки — коды журнала как у Go-агента прежде.
#[derive(Debug, PartialEq)]
pub enum Sent {
    Stored,
    NoAsset,
    NotConfigured,
    Rejected,
}

/// Подписанный пакет: {payload, payload_sha256, key_id, signature} по канонической форме RFC 8785.
pub fn signed_batch(client: &Client, points: &[Value]) -> Result<(String, Value), String> {
    let id = state::new_id();
    let b = json!({"major": 1, "batch_id": id, "tenant_id": client.claims.tenant,
        "origin": {"source_id": client.claims.source, "source_kind": "agent", "generation_id": client.claims.generation},
        "sent_at": crate::client::now_rfc3339(), "points": points});
    let c = canonical::canonical_value(&b)?;
    Ok((id, json!({"payload": b, "payload_sha256": sign::digest_hex(&c), "key_id": client.claims.key_id, "signature": sign::sign(&client.key, METRICS_DOMAIN, &c)})))
}

pub fn send(client: &Client, points: &[Value]) -> Result<Sent, String> {
    let (id, body) = signed_batch(client, points)?;
    let (code, raw) = client.post_raw("/api/v1/machine/metrics", &body)?;
    if (400..500).contains(&code) {
        return Ok(Sent::Rejected);
    }
    let r: Value = serde_json::from_slice(&raw).map_err(|_| "metrics not accepted")?;
    if code != 200 || r["batch_id"].as_str() != Some(id.as_str()) {
        return Err("metrics not accepted".into());
    }
    Ok(match (r["stored"].as_bool(), r["reason"].as_str()) {
        (Some(true), _) => Sent::Stored,
        (_, Some("not_configured")) => Sent::NotConfigured,
        _ => Sent::NoAsset,
    })
}

/// Состояние цикла метрик внутри Agent::run (замер раз в минуту, отправка по закрытию окна).
pub struct Metrics {
    sampler: Box<dyn FnMut() -> Sample>,
    window: Window,
    window_seconds: i64,
    next_sample: i64,
    next_close: i64,
    quiet_until: i64,
}

pub fn now_unix() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

impl Metrics {
    /// None — метрики выключены (SURVEYSCAN_AGENT_METRICS=0) или ОС не поддерживается.
    pub fn new() -> Option<Metrics> {
        if std::env::var("SURVEYSCAN_AGENT_METRICS").as_deref() == Ok("0") {
            return None;
        }
        // окно короче 5 мин — только для smoke (не меньше 60 с: так требует контракт)
        let w = std::env::var("SURVEYSCAN_AGENT_METRICS_WINDOW").ok().and_then(|v| v.parse::<i64>().ok()).unwrap_or(300).clamp(60, 3600);
        Some(Metrics::with(host_sampler()?, w, now_unix()))
    }

    pub fn with(sampler: Box<dyn FnMut() -> Sample>, window_seconds: i64, now: i64) -> Metrics {
        Metrics { sampler, window: Window::default(), window_seconds, next_sample: now, next_close: (now / window_seconds + 1) * window_seconds, quiet_until: 0 }
    }

    /// Один шаг цикла: замер, если пора; при закрытии окна — отправка через send. Возвращает код журнала.
    pub fn tick(&mut self, now: i64, send: &mut dyn FnMut(&[Value]) -> Result<Sent, String>) -> Option<&'static str> {
        let step = (self.window_seconds / 5).clamp(10, 60);
        if now >= self.next_sample {
            let mut s = (self.sampler)();
            s.at = now;
            self.window.push(s);
            self.next_sample = now + step;
        }
        if now < self.next_close {
            return None;
        }
        if let Some(p) = self.window.close(self.next_close, self.window_seconds) {
            self.window.queue(p);
        }
        self.next_close = (now / self.window_seconds + 1) * self.window_seconds;
        if now < self.quiet_until {
            self.window.pending.clear();
            return None;
        }
        if self.window.pending.is_empty() {
            return None;
        }
        Some(match send(&self.window.pending) {
            Err(_) => "metrics_pending",
            Ok(r) => {
                self.window.pending.clear();
                match r {
                    Sent::Stored => "metrics_sent",
                    Sent::NoAsset => "metrics_no_asset",
                    Sent::Rejected => "metrics_rejected",
                    Sent::NotConfigured => {
                        self.quiet_until = now + NOT_CONFIGURED_PAUSE;
                        "metrics_not_configured"
                    }
                }
            }
        })
    }
}

/// Разовая отправка (команда metrics): два замера с паузой 2 с, точка окна 60 с, оканчивающегося сейчас.
pub fn once(client: &Client) -> Result<&'static str, String> {
    let mut sample = host_sampler().ok_or("metrics are not supported on this OS")?;
    let mut w = Window::default();
    let mut a = sample();
    a.at = now_unix();
    w.push(a);
    std::thread::sleep(std::time::Duration::from_secs(2));
    let mut b = sample();
    let end = now_unix();
    b.at = end;
    w.push(b);
    let p = w.close(end, 60).ok_or("no samples")?;
    Ok(match send(client, &[p])? {
        Sent::Stored => "metrics_sent",
        Sent::NoAsset => "metrics_no_asset",
        Sent::NotConfigured => "metrics_not_configured",
        Sent::Rejected => "metrics_rejected",
    })
}

// ---------- Linux: /proc/stat, /proc/meminfo, /proc/uptime, /proc/net/dev, statvfs точек из /proc/mounts ----------

pub fn proc_cpu(stat: &str) -> Option<(u64, u64)> {
    let line = stat.lines().next()?;
    let f: Vec<&str> = line.split_whitespace().collect();
    if f.len() < 5 || f[0] != "cpu" {
        return None;
    }
    let (mut busy, mut total) = (0u64, 0u64);
    for (i, x) in f[1..].iter().take(8).enumerate() {
        let v: u64 = x.parse().ok()?;
        total += v;
        if i != 3 && i != 4 {
            busy += v; // кроме idle и iowait; guest уже входит в user
        }
    }
    Some((busy, total))
}

pub fn proc_mem(meminfo: &str) -> Option<(u64, u64)> {
    let (mut total, mut avail) = (None, None);
    for line in meminfo.lines() {
        let mut f = line.split_whitespace();
        match (f.next(), f.next().and_then(|v| v.parse::<u64>().ok())) {
            (Some("MemTotal:"), Some(v)) => total = Some(v),
            (Some("MemAvailable:"), Some(v)) => avail = Some(v),
            _ => {}
        }
    }
    let (t, a) = (total?, avail?);
    (a <= t && t > 0).then_some((t, a))
}

pub fn proc_net(dev: &str) -> Option<(u64, u64)> {
    let (mut rx, mut tx, mut ok) = (0u64, 0u64, false);
    for line in dev.lines() {
        let Some((name, rest)) = line.split_once(':') else { continue };
        let name = name.trim();
        if name.is_empty() || name == "lo" {
            continue;
        }
        let f: Vec<&str> = rest.split_whitespace().collect();
        if f.len() < 9 {
            continue;
        }
        if let (Ok(r), Ok(t)) = (f[0].parse::<u64>(), f[8].parse::<u64>()) {
            rx = rx.wrapping_add(r);
            tx = tx.wrapping_add(t);
            ok = true;
        }
    }
    ok.then_some((rx, tx))
}

/// Локальные ФС из /proc/mounts (одно устройство — один раз; bind-монтирования не дублируются).
pub fn mount_points(mounts: &str) -> Vec<String> {
    const FS: [&str; 13] = ["ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "vfat", "f2fs", "jfs", "reiserfs", "ntfs", "ntfs3", "exfat"];
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for line in mounts.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 3 || !FS.contains(&f[2]) || !seen.insert(f[0].to_string()) || out.len() >= 32 {
            continue;
        }
        out.push(f[1].replace("\\040", " "));
    }
    out
}

/// Доля занятого как у df: used / (used + доступно непривилегированным).
pub fn used_pct(blocks: u64, bfree: u64, bavail: u64, bsize: u64) -> Option<(f64, f64)> {
    if blocks == 0 || bfree > blocks {
        return None;
    }
    let total = blocks as f64 * bsize as f64;
    let used = (blocks - bfree) as f64 * bsize as f64;
    let denom = used + bavail as f64 * bsize as f64;
    let pct = if denom > 0.0 { clamp_pct(used * 100.0 / denom) } else { 0.0 };
    Some((pct, total / (1u64 << 30) as f64))
}

#[cfg(target_os = "linux")]
fn statvfs(path: &str) -> Option<(f64, f64)> {
    let c = std::ffi::CString::new(path).ok()?;
    // SAFETY: c — нуль-терминированная строка; st заполняется системным вызовом
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
        return None;
    }
    used_pct(st.f_blocks as u64, st.f_bfree as u64, st.f_bavail as u64, st.f_frsize as u64)
}

#[cfg(target_os = "linux")]
pub fn host_sampler() -> Option<Box<dyn FnMut() -> Sample>> {
    let mut prev: Option<(u64, u64)> = None;
    Some(Box::new(move || {
        let read = |p: &str| std::fs::read_to_string(p).unwrap_or_default();
        let mut s = Sample::default();
        if let Some((busy, total)) = proc_cpu(&read("/proc/stat")) {
            if let Some((pb, pt)) = prev {
                if total > pt && busy >= pb {
                    s.cpu = Some((busy - pb) as f64 * 100.0 / (total - pt) as f64);
                }
            }
            prev = Some((busy, total));
        }
        if let Some((t, a)) = proc_mem(&read("/proc/meminfo")) {
            s.memory = Some((t - a) as f64 * 100.0 / t as f64);
            s.memory_mb = Some(t as f64 / 1024.0);
        }
        s.uptime = read("/proc/uptime").split_whitespace().next().and_then(|v| v.parse::<f64>().ok()).map(|v| v as i64);
        if let Some((rx, tx)) = proc_net(&read("/proc/net/dev")) {
            s.net_rx = Some(rx);
            s.net_tx = Some(tx);
        }
        let mut disks = Vec::new();
        for m in mount_points(&read("/proc/mounts")) {
            if let Some((pct, gb)) = statvfs(&m) {
                let mount: String = m.chars().take(256).collect();
                disks.push(Disk { mount, used_pct: pct, total_gb: gb });
            }
        }
        s.disks = Some(disks);
        s
    }))
}

// ---------- Windows: GetSystemTimes, GlobalMemoryStatusEx, GetTickCount64, фиксированные диски, GetIfTable2 ----------

#[cfg(windows)]
pub fn host_sampler() -> Option<Box<dyn FnMut() -> Sample>> {
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::NetworkManagement::IpHelper::{FreeMibTable, GetIfTable2, MIB_IF_TABLE2};
    use windows_sys::Win32::Storage::FileSystem::{GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDriveStringsW};
    use windows_sys::Win32::System::SystemInformation::{GetTickCount64, GlobalMemoryStatusEx, MEMORYSTATUSEX};
    use windows_sys::Win32::System::Threading::GetSystemTimes;
    const DRIVE_FIXED: u32 = 3;
    const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
    let ft = |f: &FILETIME| ((f.dwHighDateTime as u64) << 32) | f.dwLowDateTime as u64;
    let mut prev: Option<(u64, u64)> = None;
    Some(Box::new(move || {
        let mut s = Sample::default();
        // SAFETY: все вызовы WinAPI получают указатели на локальные структуры нужного размера
        unsafe {
            let (mut idle, mut kernel, mut user) = (std::mem::zeroed::<FILETIME>(), std::mem::zeroed::<FILETIME>(), std::mem::zeroed::<FILETIME>());
            if GetSystemTimes(&mut idle, &mut kernel, &mut user) != 0 {
                let total = ft(&kernel) + ft(&user); // kernel включает idle
                let busy = total.saturating_sub(ft(&idle));
                if let Some((pb, pt)) = prev {
                    if total > pt && busy >= pb {
                        s.cpu = Some((busy - pb) as f64 * 100.0 / (total - pt) as f64);
                    }
                }
                prev = Some((busy, total));
            }
            let mut m: MEMORYSTATUSEX = std::mem::zeroed();
            m.dwLength = std::mem::size_of::<MEMORYSTATUSEX>() as u32;
            if GlobalMemoryStatusEx(&mut m) != 0 && m.ullTotalPhys > 0 {
                s.memory = Some((m.ullTotalPhys - m.ullAvailPhys.min(m.ullTotalPhys)) as f64 * 100.0 / m.ullTotalPhys as f64);
                s.memory_mb = Some(m.ullTotalPhys as f64 / (1u64 << 20) as f64);
            }
            s.uptime = Some((GetTickCount64() / 1000) as i64);
            let mut buf = [0u16; 512];
            let n = GetLogicalDriveStringsW(buf.len() as u32, buf.as_mut_ptr()) as usize;
            let mut disks = Vec::new();
            if n > 0 && n < buf.len() {
                for root in buf[..n].split(|c| *c == 0).filter(|r| !r.is_empty()) {
                    let mut z: Vec<u16> = root.to_vec();
                    z.push(0);
                    if GetDriveTypeW(z.as_ptr()) != DRIVE_FIXED {
                        continue;
                    }
                    let (mut avail, mut total, mut free) = (0u64, 0u64, 0u64);
                    if GetDiskFreeSpaceExW(z.as_ptr(), &mut avail, &mut total, &mut free) == 0 || total == 0 {
                        continue;
                    }
                    let used = total.saturating_sub(free);
                    let denom = used + avail;
                    let pct = if denom > 0 { clamp_pct(used as f64 * 100.0 / denom as f64) } else { 0.0 };
                    let mount = String::from_utf16_lossy(root).trim_end_matches('\\').to_string();
                    disks.push(Disk { mount, used_pct: pct, total_gb: total as f64 / (1u64 << 30) as f64 });
                    if disks.len() >= 32 {
                        break;
                    }
                }
            }
            s.disks = Some(disks);
            let mut table: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
            if GetIfTable2(&mut table) == 0 && !table.is_null() {
                let t = &*table;
                let rows = std::slice::from_raw_parts(t.Table.as_ptr(), t.NumEntries as usize);
                let (mut rx, mut tx) = (0u64, 0u64);
                for r in rows {
                    // только физические интерфейсы с подключением, без петли и фильтров NDIS
                    if r.Type == IF_TYPE_SOFTWARE_LOOPBACK || r.InterfaceAndOperStatusFlags._bitfield & 1 == 0 {
                        continue;
                    }
                    rx = rx.wrapping_add(r.InOctets);
                    tx = tx.wrapping_add(r.OutOctets);
                }
                FreeMibTable(table as *const _);
                s.net_rx = Some(rx);
                s.net_tx = Some(tx);
            }
        }
        s
    }))
}

#[cfg(not(any(target_os = "linux", windows)))]
pub fn host_sampler() -> Option<Box<dyn FnMut() -> Sample>> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_stats_and_rates() {
        let mut w = Window::default();
        for (i, (cpu, rx)) in [(10.0, 1000u64), (30.0, 2000), (20.0, 4000)].iter().enumerate() {
            w.push(Sample { at: 1000 + 60 * i as i64, cpu: Some(*cpu), memory: Some(50.0), memory_mb: Some(2048.0), net_rx: Some(*rx), net_tx: Some(0), uptime: Some(5), disks: Some(vec![Disk { mount: "/".into(), used_pct: 120.0, total_gb: 10.0 }]) });
        }
        let p = w.close(1200, 300).unwrap();
        assert_eq!(p["window_end"], "1970-01-01T00:20:00Z");
        assert_eq!(p["cpu_pct"], json!({"min": 10.0, "avg": 20.0, "max": 30.0}));
        assert_eq!(p["net_in_bps"], json!(3000.0 * 8.0 / 120.0));
        assert_eq!(p["disks"][0]["used_pct"], json!(100.0));
        assert_eq!(p["services"], json!([]));
        // следующее окно считает сеть от последнего замера прошлого
        w.push(Sample { at: 1240, net_rx: Some(4400), net_tx: Some(0), ..Default::default() });
        let p = w.close(1500, 300).unwrap();
        assert_eq!(p["net_in_bps"], json!(400.0 * 8.0 / 120.0));
        assert_eq!(p["cpu_pct"], Value::Null);
        assert!(w.close(1800, 300).is_none());
    }

    #[test]
    fn queue_keeps_24_and_quiet_pause() {
        let mut m = Metrics::with(Box::new(|| Sample { cpu: Some(1.0), ..Default::default() }), 60, 0);
        let mut calls = 0;
        let mut fail = |_: &[Value]| -> Result<Sent, String> { Err("down".into()) };
        for t in (0..=60 * 30).step_by(10) {
            m.tick(t, &mut fail);
        }
        assert_eq!(m.window.pending.len(), 24);
        let mut nc = |p: &[Value]| -> Result<Sent, String> {
            calls += 1;
            assert_eq!(p.len(), 24);
            Ok(Sent::NotConfigured)
        };
        let mut code = None;
        for t in (60 * 30 + 10..=60 * 31).step_by(10) {
            code = m.tick(t, &mut nc).or(code);
        }
        assert_eq!(code, Some("metrics_not_configured"));
        let mut never = |_: &[Value]| -> Result<Sent, String> { panic!("quiet pause") };
        for t in (60 * 31 + 10..60 * 31 + NOT_CONFIGURED_PAUSE).step_by(10) {
            m.tick(t, &mut never);
        }
        assert_eq!(calls, 1);
        // №214: после паузы 5 мин агент снова пробует — центр мог получить metrics_url
        let mut stored = 0;
        let mut ok = |_: &[Value]| -> Result<Sent, String> { stored += 1; Ok(Sent::Stored) };
        for t in (60 * 31 + NOT_CONFIGURED_PAUSE..=60 * 31 + NOT_CONFIGURED_PAUSE + 120).step_by(10) {
            m.tick(t, &mut ok);
        }
        assert!(stored >= 1);
    }

    #[test]
    fn linux_parsers() {
        assert_eq!(proc_cpu("cpu  100 0 50 800 50 0 0 0 0 0\ncpu0 1"), Some((150, 1000)));
        assert_eq!(proc_mem("MemTotal: 1000 kB\nMemFree: 1 kB\nMemAvailable: 250 kB\n"), Some((1000, 250)));
        assert_eq!(proc_net("Inter-|\n face |\n    lo: 9 0 0 0 0 0 0 0 9 0\n  eth0: 100 1 0 0 0 0 0 0 200 2 0 0\n"), Some((100, 200)));
        assert_eq!(mount_points("/dev/sda1 / ext4 rw 0 0\nproc /proc proc rw 0 0\n/dev/sda1 /mnt/b ext4 rw 0 0\n/dev/sdb1 /data\\040x xfs rw 0 0\n"), vec!["/", "/data x"]);
        assert_eq!(used_pct(100, 40, 30, 4096).map(|x| x.0.round() as i64), Some(67));
    }
}
