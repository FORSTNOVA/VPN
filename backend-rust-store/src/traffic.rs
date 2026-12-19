//! Transactional traffic persistence. Callers supply Go-compatible SHA256 keys,
//! normalized metadata and calendar bucket/timezone strings; no clock or kernel access.
use crate::{Error, Result, Store};
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TrafficSample {
    /// False skips connections with an empty original ID, matching Go.
    pub has_id: bool,
    pub connection_key: String,
    pub app_key: String,
    pub app: String,
    pub target: String,
    pub network: String,
    pub chain: String,
    pub upload: i64,
    pub download: i64,
}
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficHistoryRow {
    pub id: String,
    pub app: String,
    pub app_key: String,
    pub target: String,
    pub network: String,
    pub chain: String,
    pub upload: i64,
    pub download: i64,
    pub connections: i64,
    pub first_seen: i64,
    pub last_seen: i64,
}
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficHistoryReport {
    pub period: String,
    pub date: String,
    pub group: String,
    pub timezone: String,
    pub upload_total: i64,
    pub download_total: i64,
    pub connection_count: i64,
    pub row_count: i64,
    pub offset: i64,
    pub limit: i64,
    pub has_more: bool,
    pub rows: Vec<TrafficHistoryRow>,
    pub sampling_error: String,
}
/// Mirrors signed Go int64 arithmetic, including wrap for externally malformed baselines.
pub fn counter_delta(current: i64, previous: i64) -> i64 {
    if current < 0 {
        0
    } else if current < previous {
        current
    } else {
        current.wrapping_sub(previous)
    }
}
/// Preserves Go's partially populated report even when a transaction/query fails.
#[derive(Debug)]
pub struct TrafficHistoryOutcome {
    pub report: TrafficHistoryReport,
    pub error: Option<Error>,
}
impl Store {
    /// Atomically writes increments and cumulative checkpoints. Same snapshot retries
    /// contribute zero bytes. An empty snapshot still clears other sessions' baselines.
    pub fn record_traffic(
        &self,
        session: &str,
        samples: &[TrafficSample],
        bucket: &str,
        now: i64,
    ) -> Result<()> {
        self.record_traffic_snapshot(session, samples, bucket, now, &[])
    }
    /// Retire the cumulative baselines of completed flows in the same commit.
    /// The meter must acknowledge these flows only after this succeeds.
    pub fn record_traffic_snapshot(
        &self,
        session: &str,
        samples: &[TrafficSample],
        bucket: &str,
        now: i64,
        completed: &[String],
    ) -> Result<()> {
        self.with(|c| {
            let tx = c.transaction()?;
            tx.execute("DELETE FROM traffic_checkpoints WHERE session <> ?", [session])?;
            for sample in samples.iter().filter(|s| s.has_id) {
                let (previous_up, previous_down) = tx.query_row(
                    "SELECT upload,download FROM traffic_checkpoints WHERE connection_key=?",
                    [&sample.connection_key], |r| Ok((r.get::<_,i64>(0)?,r.get::<_,i64>(1)?))
                ).optional()?.unwrap_or((0,0));
                let up=counter_delta(sample.upload,previous_up);
                let down=counter_delta(sample.download,previous_down);
                tx.execute("INSERT INTO traffic_hours VALUES(?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(bucket,connection_key) DO UPDATE SET upload=traffic_hours.upload+excluded.upload,download=traffic_hours.download+excluded.download,last_seen=MAX(traffic_hours.last_seen,excluded.last_seen),app_key=excluded.app_key,app=excluded.app,target=excluded.target,chain=excluded.chain",
                    params![bucket,sample.connection_key,sample.app_key,sample.app,sample.target,sample.network,sample.chain,up,down,now,now])?;
                tx.execute("INSERT INTO traffic_checkpoints VALUES(?,?,?,?) ON CONFLICT(connection_key) DO UPDATE SET upload=excluded.upload,download=excluded.download",params![sample.connection_key,session,sample.upload.max(0),sample.download.max(0)])?;
            }
            if !completed.is_empty() {
                let mut remove=tx.prepare("DELETE FROM traffic_checkpoints WHERE connection_key=?1 AND session=?2")?;
                for id in completed {remove.execute(params![id,session])?;}
            }
            tx.commit()?; Ok(())
        })
    }
    /// Storage-level semantics match Go, including SQLite LIKE and LIMIT/OFFSET.
    /// HTTP validation (date format, group, offset >=0, limit 1..200) remains upstream.
    pub fn read_traffic_history_partial(
        &self,
        mut report: TrafficHistoryReport,
        app_key: &str,
    ) -> TrafficHistoryOutcome {
        report.rows.clear();
        let result = self.with(|c| {
            let tx=c.transaction()?;
            let group=if report.group=="connection" {"connection_key"} else {"app_key"};
            let (condition,date)=if report.date.bytes().all(|b|b.is_ascii_digit()||b==b'-'||b==b'T') {
                (" WHERE bucket>=?1 AND bucket<(?1 || '~') AND (?2 = '' OR app_key = ?2)",report.date.clone())
            }else{
                (" WHERE bucket LIKE ?1 AND (?2 = '' OR app_key = ?2)",format!("{}%",report.date))
            };
            tx.query_row(
                &format!("SELECT COALESCE(SUM(upload),0),COALESCE(SUM(download),0),COUNT(DISTINCT connection_key),COUNT(DISTINCT {group}) FROM traffic_hours{condition}"),
                params![date,app_key], |r| {report.upload_total=r.get(0)?;report.download_total=r.get(1)?;report.connection_count=r.get(2)?;report.row_count=r.get(3)?;Ok(())})?;
            {
                let mut stmt=tx.prepare(&format!("SELECT {group},MAX(app),MAX(app_key),MAX(target),MAX(network),MAX(chain),SUM(upload),SUM(download),COUNT(DISTINCT connection_key),MIN(first_seen),MAX(last_seen) FROM traffic_hours{condition} GROUP BY {group} ORDER BY SUM(upload)+SUM(download) DESC,{group} LIMIT ?3 OFFSET ?4"))?;
                let rows=stmt.query_map(params![date,app_key,report.limit,report.offset], |r| Ok(TrafficHistoryRow {
                    id:r.get(0)?,app:r.get(1)?,app_key:r.get(2)?,target:r.get(3)?,network:r.get(4)?,chain:r.get(5)?,upload:r.get(6)?,download:r.get(7)?,connections:r.get(8)?,first_seen:r.get(9)?,last_seen:r.get(10)?,
                }))?;
                for row in rows {
                    let mut row=row?;
                    if report.group=="app" {row.target.clear();row.network.clear();row.chain.clear();}
                    report.rows.push(row);
                }
            }
            report.has_more=report.offset.wrapping_add(report.rows.len() as i64)<report.row_count;
            tx.commit()?; Ok(())
        });
        TrafficHistoryOutcome {
            report,
            error: result.err(),
        }
    }
    /// Compatibility convenience wrapper; use partial API at the Go/FFI boundary.
    pub fn read_traffic_history(
        &self,
        report: TrafficHistoryReport,
        app_key: &str,
    ) -> Result<TrafficHistoryReport> {
        let outcome = self.read_traffic_history_partial(report, app_key);
        match outcome.error {
            Some(e) => Err(e),
            None => Ok(outcome.report),
        }
    }
}
