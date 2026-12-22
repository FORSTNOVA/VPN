//! Common validation, pagination, retention schedule and maintenance lock.
use super::traffic_archive::Ledger;
use chrono::{Days, Local, NaiveDateTime};
use serde_json::{json, Value};
use std::{path::Path, sync::Mutex};

static MAINTENANCE: Mutex<()> = Mutex::new(());
type Result<T> = std::result::Result<T, String>;
fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

/// The connection monitor needs rows. The home page and tray only need counters.
pub fn summary_requested(view: Option<&str>) -> Result<bool> {
    match view {
        None => Ok(false),
        Some("summary") => Ok(true),
        Some(_) => Err("invalid traffic view".into()),
    }
}

fn sweep(ledger: &mut Ledger, days: i64, save: bool) -> Result<u64> {
    if !(0..=3650).contains(&days) {
        return Err("invalid retention".into());
    }
    let today = Local::now().date_naive();
    let cutoff = today
        .checked_sub_days(Days::new(days.saturating_sub(1).max(0) as u64))
        .ok_or("invalid cutoff")?;
    ledger
        .archive(days, &cutoff.to_string(), &today.to_string(), save)
        .map_err(err)
}
pub fn maintain(home: &Path, mobile: bool) -> Result<()> {
    let Ok(_busy) = MAINTENANCE.try_lock() else {
        return Ok(());
    };
    let mut ledger = Ledger::open(home, mobile).map_err(err)?;
    let (days, last) = ledger.settings().map_err(err)?;
    if days > 0 && last != Local::now().date_naive().to_string() {
        sweep(&mut ledger, days, false)?;
    }
    Ok(())
}
pub fn request(
    home: &Path,
    mobile: bool,
    op: &str,
    q: impl Fn(&str) -> Option<String>,
    write: Option<&Value>,
) -> Result<Value> {
    let mut ledger = Ledger::open(home, mobile).map_err(err)?;
    if op == "storage" {
        let mut removed = 0;
        if let Some(input) = write {
            let _busy = MAINTENANCE.try_lock().map_err(|_| "历史整理正在进行")?;
            if input["confirm"] != true {
                return Err("需要确认历史整理操作".into());
            }
            if input["compact"] == true {
                ledger.compact().map_err(err)?;
            } else {
                let days = input["days"].as_i64().ok_or("invalid retention")?;
                removed = sweep(&mut ledger, days, input["once"] != true)?;
            }
        }
        let mut result = ledger.storage().map_err(err)?;
        result["removed"] = json!(removed);
        return Ok(result);
    }
    if write.is_some() {
        return Err("invalid operation".into());
    }
    let period = q("granularity")
        .or_else(|| q("period"))
        .unwrap_or_else(|| "day".into());
    let (fmt, suffix) = match period.as_str() {
        "hour" => ("%Y-%m-%dT%H", ":00"),
        "day" => ("%Y-%m-%d", "T00:00"),
        "month" => ("%Y-%m", "-01T00:00"),
        "year" => ("%Y", "-01-01T00:00"),
        _ => return Err("invalid period".into()),
    };
    let date = q("date").unwrap_or_else(|| Local::now().format(fmt).to_string());
    if NaiveDateTime::parse_from_str(&format!("{date}{suffix}"), "%Y-%m-%dT%H:%M")
        .map_err(err)?
        .format(fmt)
        .to_string()
        != date
    {
        return Err("invalid date".into());
    }
    if op == "usage" {
        return ledger.usage(&date).map_err(err);
    }
    let group = q("group").unwrap_or_else(|| {
        if mobile {
            "app".into()
        } else {
            "connection".into()
        }
    });
    let offset = q("offset").as_deref().unwrap_or("0").parse().map_err(err)?;
    let limit = q("limit")
        .as_deref()
        .unwrap_or("100")
        .parse()
        .map_err(err)?;
    if mobile && limit > 200 {
        return Err("invalid limit".into());
    }
    let app = q("app")
        .or_else(|| q("appKey"))
        .filter(|a| !mobile || !a.is_empty());
    ledger
        .report(
            &period,
            &date,
            &group,
            app.as_deref(),
            offset,
            limit,
            &Local::now().date_naive().to_string(),
        )
        .map_err(err)
}
