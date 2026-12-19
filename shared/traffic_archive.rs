//! Local traffic history shared by the Android store and the Windows host.
//! All expensive operations use a separate WAL connection. Timestamps are
//! canonical local calendar buckets (YYYY-MM-DDTHH), ordered as binary text.
use rusqlite::{params, Connection, Result};
use serde_json::{json, Value};
use std::{path::Path, time::Duration};

const TABLES:&str="
CREATE TABLE IF NOT EXISTS svpn_archive(
 bucket TEXT NOT NULL, app_key TEXT NOT NULL, app TEXT NOT NULL, chain TEXT NOT NULL,
 up INTEGER NOT NULL, down INTEGER NOT NULL, sessions INTEGER NOT NULL,
 first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
 PRIMARY KEY(bucket,app_key,chain)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS svpn_rollups(
 period TEXT NOT NULL,app_key TEXT NOT NULL,app TEXT NOT NULL,
 up INTEGER NOT NULL,down INTEGER NOT NULL,sessions INTEGER NOT NULL,first_seen INTEGER NOT NULL,last_seen INTEGER NOT NULL,
 PRIMARY KEY(period,app_key)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS svpn_retention(id INTEGER PRIMARY KEY CHECK(id=1),days INTEGER NOT NULL DEFAULT 0,last_sweep TEXT NOT NULL DEFAULT '');
INSERT OR IGNORE INTO svpn_retention(id) VALUES(1);";

pub struct Ledger {
    db: Connection,
    table: &'static str,
    bucket: &'static str,
    key: &'static str,
    id: &'static str,
}
impl Ledger {
    pub fn open(home: &Path, mobile: bool) -> Result<Self> {
        let (file, table, bucket, key, id) = if mobile {
            (
                "rust_traffic.db",
                "traffic_hours",
                "bucket",
                "app_key",
                "connection_key",
            )
        } else {
            ("smartvpn.db", "traffic_history", "hour", "app", "id")
        };
        let db = Connection::open_with_flags(
            home.join(file),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE,
        )?;
        db.busy_timeout(Duration::from_secs(4))?;
        let ready: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='trigger' AND name='svpn_dirty_UPDATE')",
            [],
            |r| r.get(0),
        )?;
        if !ready {
            // Never leave a half-installed retention schema after an interruption.
            let tx = db.unchecked_transaction()?;
            tx.execute_batch(TABLES)?;
            for action in ["INSERT", "UPDATE"] {
                tx.execute_batch(&format!(
                    "CREATE TRIGGER IF NOT EXISTS svpn_dirty_{action} AFTER {action} ON {table}
                     WHEN EXISTS(SELECT 1 FROM svpn_rollups)
                     BEGIN DELETE FROM svpn_rollups WHERE period IN(
                         substr(new.{bucket},1,10), substr(new.{bucket},1,7), substr(new.{bucket},1,4)
                     ); END;"
                ))?;
            }
            tx.commit()?;
        }
        Ok(Self {
            db,
            table,
            bucket,
            key,
            id,
        })
    }
    pub fn settings(&self) -> Result<(i64, String)> {
        self.db.query_row(
            "SELECT days,last_sweep FROM svpn_retention WHERE id=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
    }
    pub fn storage(&self) -> Result<Value> {
        let (days, last) = self.settings()?;
        let size: i64 = self.db.query_row("PRAGMA page_size", [], |r| r.get(0))?;
        let count: i64 = self.db.query_row("PRAGMA page_count", [], |r| r.get(0))?;
        let free: i64 = self
            .db
            .query_row("PRAGMA freelist_count", [], |r| r.get(0))?;
        let (rows, oldest) = self.db.query_row(
            &format!("SELECT count(*),min({}) FROM {}", self.bucket, self.table),
            [],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Option<String>>(1)?)),
        )?;
        let archived: i64 = self.db.query_row(
            "SELECT coalesce(sum(sessions),0) FROM svpn_archive",
            [],
            |r| r.get(0),
        )?;
        Ok(
            json!({"bytes":size*count,"reusableBytes":size*free,"rows":rows,"oldest":oldest,
    "days":days,"lastSweep":last,"archived":archived}),
        )
    }
    /// Aggregate and delete in the same transaction. Never remove the current day.
    /// Work in hourly batches so a large initial cleanup cannot starve the sampler.
    pub fn archive(&mut self, days: i64, cutoff: &str, today: &str, save: bool) -> Result<u64> {
        if !(0..=3650).contains(&days)
            || today.len() != 10
            || (days != 0 && (cutoff.len() != 10 || cutoff > today))
        {
            return Err(rusqlite::Error::InvalidQuery);
        }
        if save {
            self.db.execute(
                "UPDATE svpn_retention SET days=?1,last_sweep='' WHERE id=1",
                [days],
            )?;
        }
        if days == 0 {
            return Ok(0);
        }
        let mut removed = 0;
        let (bucket, table, key) = (self.bucket, self.table, self.key);
        loop {
            let tx = self
                .db
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let Some(period) = tx.query_row(
                &format!("SELECT min({bucket}) FROM {table} WHERE {bucket} < ?1"),
                [cutoff],
                |r| r.get::<_, Option<String>>(0),
            )?
            else {
                // A one-off sweep with a different cutoff must not mark the
                // configured daily policy as already completed.
                tx.execute(
                    "UPDATE svpn_retention SET last_sweep=?1 WHERE id=1 AND days=?2",
                    params![today, days],
                )?;
                tx.commit()?;
                break;
            };
            tx.execute(&format!("INSERT INTO svpn_archive
     SELECT {bucket},{key},max(app),chain,sum(upload),sum(download),count(*),min(first_seen),max(last_seen)
     FROM {table} WHERE {bucket}=?1 GROUP BY {bucket},{key},chain
     ON CONFLICT(bucket,app_key,chain) DO UPDATE SET up=up+excluded.up,down=down+excluded.down,
       sessions=sessions+excluded.sessions,first_seen=min(first_seen,excluded.first_seen),last_seen=max(last_seen,excluded.last_seen)"),[&period])?;
            removed +=
                tx.execute(&format!("DELETE FROM {table} WHERE {bucket}=?1"), [&period])? as u64;
            tx.execute("DELETE FROM svpn_rollups WHERE period IN(substr(?1,1,10),substr(?1,1,7),substr(?1,1,4))",[&period])?;
            tx.commit()?;
        }
        Ok(removed)
    }
    pub fn compact(&self) -> Result<()> {
        self.db
            .execute_batch("PRAGMA wal_checkpoint(PASSIVE); VACUUM; PRAGMA optimize;")
    }
    pub fn usage(&self, period: &str) -> Result<Value> {
        let (b, t) = (self.bucket, self.table);
        let sql=format!("SELECT chain,sum(u),sum(d) FROM (
    SELECT chain,sum(upload) u,sum(download) d FROM {t} WHERE {b}>=?1 AND {b}<?2 GROUP BY chain
    UNION ALL SELECT chain,sum(up),sum(down) FROM svpn_archive WHERE bucket>=?1 AND bucket<?2 GROUP BY chain)
    GROUP BY chain ORDER BY sum(u)+sum(d) DESC");
        let mut st = self.db.prepare(&sql)?;
        let rows=st.query_map(params![period,format!("{period}~")],|r|Ok(json!({
    "chain":r.get::<_,String>(0)?,"upload":r.get::<_,i64>(1)?,"download":r.get::<_,i64>(2)?
  })))?.collect::<Result<Vec<_>>>()?;
        Ok(json!({"period":period,"rows":rows}))
    }
    /// Completed day and month buckets are immutable except for late local-clock
    /// writes and archival. Both paths invalidate the corresponding summaries.
    pub fn report(
        &mut self,
        period: &str,
        date: &str,
        group: &str,
        filter: Option<&str>,
        offset: i64,
        limit: i64,
        today: &str,
    ) -> Result<Value> {
        if offset < 0 || !(1..=1000).contains(&limit) || !matches!(group, "app" | "connection") {
            return Err(rusqlite::Error::InvalidQuery);
        }
        let high = format!("{date}~");
        let (b, t, k, id) = (self.bucket, self.table, self.key, self.id);
        let closed = matches!(period, "day" | "month" | "year")
            && date < today.get(..date.len()).unwrap_or("");
        let is_app = group == "app";
        let mut tx = self.db.transaction()?;
        let archived: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM svpn_archive WHERE bucket>=?1 AND bucket<?2)",
            params![date, high],
            |r| r.get(0),
        )?;
        let app_sql=format!("SELECT app_key,max(app) app,sum(u) up,sum(d) down,sum(n) sessions,min(f) first_seen,max(l) last_seen FROM (
    SELECT {k} app_key,max(app) app,sum(upload) u,sum(download) d,count(DISTINCT {id}) n,min(first_seen) f,max(last_seen) l
     FROM {t} WHERE {b}>=?1 AND {b}<?2 GROUP BY {k}
    UNION ALL SELECT app_key,app,up,down,sessions,first_seen,last_seen FROM svpn_archive
     WHERE bucket>=?1 AND bucket<?2) GROUP BY app_key");
        let cached = is_app
            && closed
            && tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM svpn_rollups WHERE period=?1)",
                [date],
                |r| r.get::<_, bool>(0),
            )?;
        let (up, down, count, num, rows) = if is_app {
            let sql = if cached {
                "SELECT app_key,app,up,down,sessions,first_seen,last_seen FROM svpn_rollups WHERE period=?1 AND period<?2".to_owned()
            } else {
                app_sql
            };
            let mut all = tx
                .prepare(&sql)?
                .query_map(params![date, high], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, i64>(3)?,
                        r.get::<_, i64>(4)?,
                        r.get::<_, i64>(5)?,
                        r.get::<_, i64>(6)?,
                    ))
                })?
                .collect::<Result<Vec<_>>>()?;
            if closed && !cached && !all.is_empty() {
                // If a checkpoint wins the WAL race we can still serve the read snapshot.
                let mut cache = || -> Result<()> {
                    let save = tx.savepoint()?;
                    {
                        let mut stmt = save
                            .prepare("INSERT INTO svpn_rollups VALUES(?1,?2,?3,?4,?5,?6,?7,?8)")?;
                        for (key, app, u, d, n, f, l) in &all {
                            stmt.execute(params![date, key, app, u, d, n, f, l])?;
                        }
                    }
                    save.commit()
                };
                let _ = cache();
            }
            if let Some(a) = filter {
                all.retain(|row| row.0 == a)
            }
            all.sort_by(|a, b| (b.2 + b.3).cmp(&(a.2 + a.3)).then_with(|| a.0.cmp(&b.0)));
            let sums = all.iter().fold((0i64, 0i64, 0i64), |(u, d, n), r| {
                (u + r.2, d + r.3, n + r.4)
            });
            let len = all.len() as i64;
            let rows=all.into_iter().skip(offset as usize).take(limit as usize).map(|(key,app,u,d,n,f,l)|json!({"id":key,"appKey":key,"app":app,"target":"","network":"","rule":"","chain":"","upload":u,"download":d,"connections":n,"firstSeen":f,"lastSeen":l})).collect::<Vec<_>>();
            (sums.0, sums.1, sums.2, len, rows)
        } else {
            let clause = if filter.is_some() {
                format!(" AND {k}=?3")
            } else {
                " AND ?3 IS NULL".to_owned()
            };
            let scope = format!("FROM {t} WHERE {b}>=?1 AND {b}<?2{clause}");
            let sums=tx.query_row(&format!("SELECT coalesce(sum(upload),0),coalesce(sum(download),0),count(distinct {id}) {scope}"),params![date,high,filter],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,i64>(1)?,r.get::<_,i64>(2)?)))?;
            let rule = if t == "traffic_history" { "rule" } else { "''" };
            let query=format!("SELECT {id},max(app),max({k}),max(target),max(network),max({rule}),max(chain),sum(upload),sum(download),min(first_seen),max(last_seen) {scope} GROUP BY {id} ORDER BY sum(upload)+sum(download) DESC,{id} LIMIT ?4 OFFSET ?5");
            let rows=tx.prepare(&query)?.query_map(params![date,high,filter,limit,offset],|r| Ok(json!({
    "id":r.get::<_,String>(0)?,"app":r.get::<_,String>(1)?,"appKey":r.get::<_,String>(2)?,"target":r.get::<_,String>(3)?,
    "network":r.get::<_,String>(4)?,"rule":r.get::<_,String>(5)?,"chain":r.get::<_,String>(6)?,
    "upload":r.get::<_,i64>(7)?,"download":r.get::<_,i64>(8)?,"firstSeen":r.get::<_,i64>(9)?,"lastSeen":r.get::<_,i64>(10)?,"connections":1
   })))?.collect::<Result<Vec<_>>>()?;
            (sums.0, sums.1, sums.2, sums.2, rows)
        };
        tx.commit()?;
        Ok(
            json!({"period":period,"granularity":period,"date":date,"group":group,"timezone":"local","uploadTotal":up,"downloadTotal":down,"connectionCount":count,"rowCount":num,"offset":offset,"limit":limit,"hasMore":offset.saturating_add(rows.len() as i64)<num,"rows":rows,"archived":archived,"cached":cached}),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn summaries_and_retention_preserve_bytes_and_attribution() -> Result<()> {
        for mobile in [true, false] {
            let db = Connection::open_in_memory()?;
            db.execute_batch(TABLES)?;
            let (table, bucket, key, id) = if mobile {
                ("traffic_hours", "bucket", "app_key", "connection_key")
            } else {
                ("traffic_history", "hour", "app", "id")
            };
            let keys = if mobile {
                "app_key TEXT, app TEXT"
            } else {
                "app TEXT,rule TEXT"
            };
            db.execute_batch(&format!("CREATE TABLE {table}({bucket} TEXT, {id} TEXT,{keys},target TEXT, network TEXT, chain TEXT, upload INTEGER, download INTEGER, first_seen INTEGER, last_seen INTEGER,PRIMARY KEY({bucket},{id}));
   INSERT INTO {table} VALUES ('2026-01-01T08','1','A','A','redacted','tcp','JP → RN2',10,20,1,2),
   ('2026-01-01T09','1','A','A','redacted','tcp','JP → RN2',15,5,3,4),
   ('2026-01-01T09','2','B','B','redacted','udp','TW → RN2',8,10,2,3),
   ('2026-01-02T12','3','A','A','redacted','tcp','TW → RN2',9,1,5,6);"))?;
            let mut l = Ledger {
                db,
                table,
                bucket,
                key,
                id,
            };
            let today = "2026-01-02";
            let daily = |l: &mut Ledger| l.report("day", "2026-01-01", "app", None, 0, 1, today);
            let first = daily(&mut l)?;
            assert_eq!(first["uploadTotal"], 33);
            assert_eq!(first["connectionCount"], 2);
            assert_eq!(first["hasMore"], true);
            assert_eq!(daily(&mut l)?["cached"], true);
            let by_path = l.usage("2026-01")?;
            assert_eq!(l.archive(0, "", today, false)?, 0);
            assert_eq!(l.archive(30, "2025-12-04", today, false)?, 0);
            assert_eq!(l.settings()?, (0, String::new()));
            assert_eq!(l.archive(1, today, today, true)?, 3);
            assert_eq!(l.archive(1, today, today, true)?, 0);
            assert_eq!(l.storage()?["rows"], 1);
            assert_eq!(l.usage("2026-01")?, by_path);
            let archived = daily(&mut l)?;
            assert_eq!(archived["archived"], true);
            assert_eq!(archived["cached"], false);
            for k in ["uploadTotal", "downloadTotal", "rowCount"] {
                assert_eq!(first[k], archived[k]);
            }
            let details = l.report("month", "2026-01", "connection", Some("A"), 0, 20, today)?;
            assert_eq!(details["rowCount"], 1);
            assert_eq!(details["rows"][0]["id"], "3");
            assert_eq!(
                l.report("month", "2026-01", "app", Some("A"), 0, 20, today)?["uploadTotal"],
                34
            );
        }
        Ok(())
    }
}
