//! C58.12 (итоговый макет 31 «Основной пользователь»): входы на Windows из журнала Security — события 4624 типов 2
//! (интерактивный), 10 (удалённый, RDP) и 11 (кэшированный) за 30 дней. Модуль без вызовов Windows: разбор XML
//! события (EvtRender) и свёртка по учётной записи — число разных дней со входом (дата UTC) и последний вход.
//! Служебные (SYSTEM, LOCAL/NETWORK SERVICE, DWM-*, UMFD-*) и машинные (…$) учётные записи не учитываются.

use serde_json::json;
use std::collections::{BTreeSet, HashMap};
use time::{format_description::well_known::Rfc3339, macros::format_description, OffsetDateTime};

use crate::linuxparse::Row;

/// Запрос к журналу Security (EvtQuery / Get-WinEvent -FilterXPath): 4624 нужных типов за 30 дней.
pub const QUERY: &str = "*[System[(EventID=4624) and TimeCreated[timediff(@SystemTime) <= 2592000000]]] and *[EventData[Data[@Name='LogonType']='2' or Data[@Name='LogonType']='10' or Data[@Name='LogonType']='11']]";

/// Не больше событий за один сбор (журнал может быть большим).
pub const MAX_EVENTS: usize = 50_000;
const MAX_LOGONS: usize = 256;
const WINDOW: i64 = 30 * 24 * 3600;

#[derive(Debug, Clone, PartialEq)]
pub struct LogonEvent {
    pub at: i64,
    pub date: String,
    pub name: String,
    pub sid: String,
}

fn attr_or_text<'a>(xml: &'a str, key: &str) -> Option<&'a str> {
    // <Data Name='key'>value</Data> или <Data Name="key">value</Data>
    for q in ['\'', '"'] {
        let open = format!("Name={q}{key}{q}>");
        if let Some(i) = xml.find(&open) {
            let rest = &xml[i + open.len()..];
            return rest.find("</Data>").map(|j| &rest[..j]);
        }
    }
    None
}

fn unescape(s: &str) -> String {
    s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&amp;", "&")
}

fn clean(s: &str, limit: usize) -> Option<String> {
    let s = unescape(s.trim());
    if s.is_empty() || s.len() > limit || s.chars().any(|c| (c as u32) < 0x20) {
        return None;
    }
    Some(s)
}

/// Разбор XML события 4624; None — событие не о входе пользователя (служебная/машинная учётная запись, нет полей).
pub fn parse_event(xml: &str) -> Option<LogonEvent> {
    let created = ["SystemTime='", "SystemTime=\""].iter().find_map(|k| {
        let i = xml.find(k)? + k.len();
        let rest = &xml[i..];
        rest.find(['\'', '"']).map(|j| &rest[..j])
    })?;
    let t = OffsetDateTime::parse(created, &Rfc3339).ok()?;
    let logon_type = attr_or_text(xml, "LogonType")?.trim();
    if !["2", "10", "11"].contains(&logon_type) {
        return None;
    }
    let user = clean(attr_or_text(xml, "TargetUserName")?, 256)?;
    let domain = attr_or_text(xml, "TargetDomainName").and_then(|d| clean(d, 256)).unwrap_or_default();
    let sid = attr_or_text(xml, "TargetUserSid").and_then(|s| clean(s, 184)).unwrap_or_default();
    let up = domain.to_uppercase();
    if user.ends_with('$') || ["S-1-5-18", "S-1-5-19", "S-1-5-20"].contains(&sid.as_str()) || up == "NT AUTHORITY" || up == "WINDOW MANAGER" || up == "FONT DRIVER HOST" || user.starts_with("DWM-") || user.starts_with("UMFD-") {
        return None;
    }
    let name = if domain.is_empty() || domain == "." { user } else { format!("{domain}\\{user}") };
    if name.len() > 256 {
        return None;
    }
    let date = format!("{:04}-{:02}-{:02}", t.year(), t.month() as u8, t.day());
    Some(LogonEvent { at: t.unix_timestamp(), date, name, sid })
}

/// Свёртка событий за 30 дней до `now` в строки users_groups kind=logon (по убыванию дней, последнего входа, имени).
pub fn logons(events: &[LogonEvent], now: i64) -> Vec<Row> {
    let mut by: HashMap<String, (BTreeSet<String>, i64, String)> = HashMap::new();
    for e in events {
        if e.at > now + 3600 || e.at <= now - WINDOW {
            continue;
        }
        let key = e.name.to_lowercase();
        let a = by.entry(key).or_insert_with(|| (BTreeSet::new(), i64::MIN, String::new()));
        a.0.insert(e.date.clone());
        if e.at > a.1 {
            a.1 = e.at;
            a.2 = e.name.clone();
        }
    }
    let sid_of: HashMap<String, String> = events.iter().filter(|e| !e.sid.is_empty()).map(|e| (e.name.to_lowercase(), e.sid.clone())).collect();
    let mut keys: Vec<&String> = by.keys().collect();
    keys.sort_by(|x, y| {
        let (a, b) = (&by[*x], &by[*y]);
        b.0.len().cmp(&a.0.len()).then(b.1.cmp(&a.1)).then(a.2.cmp(&b.2))
    });
    let fmt = format_description!("[year]-[month]-[day]T[hour]:[minute]:[second]Z");
    keys.into_iter()
        .take(MAX_LOGONS)
        .map(|k| {
            let a = &by[k];
            let last = OffsetDateTime::from_unix_timestamp(a.1).ok().and_then(|t| t.format(&fmt).ok()).unwrap_or_default();
            let mut r = match json!({"kind": "logon", "name": a.2, "days": a.0.len().min(30), "last": last}) {
                serde_json::Value::Object(m) => m,
                _ => Row::new(),
            };
            if let Some(sid) = sid_of.get(k) {
                r.insert("sid".into(), sid.clone().into());
            }
            r
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(time: &str, ty: &str, domain: &str, user: &str, sid: &str) -> String {
        format!("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>4624</EventID><TimeCreated SystemTime='{time}'/></System><EventData><Data Name='SubjectUserSid'>S-1-5-18</Data><Data Name='TargetUserSid'>{sid}</Data><Data Name='TargetUserName'>{user}</Data><Data Name='TargetDomainName'>{domain}</Data><Data Name='LogonType'>{ty}</Data></EventData></Event>")
    }

    #[test]
    fn folds_logons_by_account() {
        let now = 1_796_904_000; // 2026-12-10T12:00:00Z
        let xml = [
            ev("2026-12-10T06:55:01.1234567Z", "2", "CORP", "o.smirnova", "S-1-5-21-1-1104"),
            ev("2026-12-09T07:00:00.0000000Z", "11", "CORP", "o.smirnova", "S-1-5-21-1-1104"),
            ev("2026-12-09T15:00:00.0000000Z", "2", "corp", "O.Smirnova", "S-1-5-21-1-1104"),
            ev("2026-12-03T10:00:00.0000000Z", "10", "CORP", "it.support", "S-1-5-21-1-500"),
            ev("2026-12-08T10:00:00.0000000Z", "2", "Window Manager", "DWM-1", "S-1-5-90-0-1"),
            ev("2026-12-08T10:00:00.0000000Z", "2", "CORP", "PC-1187$", "S-1-5-21-1-3000"),
            ev("2026-12-08T10:00:00.0000000Z", "3", "CORP", "a.petrov", "S-1-5-21-1-1200"),
            ev("2026-10-01T10:00:00.0000000Z", "2", "CORP", "a.petrov", "S-1-5-21-1-1200"),
            ev("2026-12-08T10:00:00.0000000Z", "5", "NT AUTHORITY", "SYSTEM", "S-1-5-18"),
            "<Event><System><TimeCreated SystemTime=\"2026-12-07T10:00:00Z\"/></System><EventData><Data Name=\"TargetUserName\">ivanov&amp;co</Data><Data Name=\"TargetDomainName\">.</Data><Data Name=\"LogonType\">10</Data></EventData></Event>".to_string(),
        ];
        let events: Vec<LogonEvent> = xml.iter().filter_map(|x| parse_event(x)).collect();
        assert_eq!(events.len(), 6, "{events:?}");
        let rows = serde_json::to_value(logons(&events, now)).unwrap();
        assert_eq!(
            rows,
            serde_json::json!([
                {"kind": "logon", "name": "CORP\\o.smirnova", "sid": "S-1-5-21-1-1104", "days": 2, "last": "2026-12-10T06:55:01Z"},
                {"kind": "logon", "name": "ivanov&co", "days": 1, "last": "2026-12-07T10:00:00Z"},
                {"kind": "logon", "name": "CORP\\it.support", "sid": "S-1-5-21-1-500", "days": 1, "last": "2026-12-03T10:00:00Z"}
            ])
        );
    }
}
