//! Evidence of contiguous, lossless destination sampling. Older databases
//! retain their measurements but have no coverage evidence before migration.
use super::*;
use std::ops::Range;

// More than a week of one-minute interruptions. Older retained measurements
// can still be queried when fragmented coverage has reached this row budget.
const MAX_SPANS: i64 = 16_384;

pub(super) fn schema(tx: &Transaction<'_>) -> Result<()> {
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS traffic_destination_sample (
            singleton INTEGER PRIMARY KEY CHECK(singleton=1),
            epoch TEXT NOT NULL, at INTEGER NOT NULL, attached INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS traffic_destination_coverage (
            start_at INTEGER PRIMARY KEY, end_at INTEGER NOT NULL);",
    )?;
    Ok(())
}

pub(super) struct Sample {
    epoch: String,
    at: i64,
    attached: bool,
}

pub(super) fn latest(connection: &Connection) -> Result<Option<Sample>> {
    Ok(connection
        .query_row(
            "SELECT epoch,at,attached FROM traffic_destination_sample WHERE singleton=1",
            [],
            |row| {
                Ok(Sample {
                    epoch: row.get(0)?,
                    at: row.get(1)?,
                    attached: row.get(2)?,
                })
            },
        )
        .optional()?)
}

#[derive(Default)]
pub(super) struct Pending {
    spans: Vec<Range<i64>>,
    discard_from: Option<i64>,
}

impl Pending {
    pub(super) fn observe(&mut self, previous: &mut Option<Sample>, batch: &Batch, lossless: bool) {
        if let Some(last) = previous.as_ref() {
            let elapsed = batch.at - last.at;
            if elapsed < 0
                || (elapsed == 0
                    && (!lossless || !batch.attachments_complete || last.epoch != batch.epoch))
            {
                let cutoff = batch.at;
                self.discard_from = Some(self.discard_from.map_or(cutoff, |old| old.min(cutoff)));
                self.spans.retain_mut(|span| {
                    span.end = span.end.min(cutoff);
                    !span.is_empty()
                });
            }
            // One extra second accounts for wall-clock rounding and timer jitter.
            // An epoch change or a missed collection never bridges the gap.
            if (1..=SAMPLE_SECONDS as i64 + 1).contains(&elapsed)
                && last.epoch == batch.epoch
                && last.attached
                && batch.attachments_complete
                && lossless
            {
                let start = last.at.saturating_add(1);
                let end = batch.at.saturating_add(1);
                if let Some(span) = self.spans.last_mut().filter(|span| span.end == start) {
                    span.end = end;
                } else {
                    self.spans.push(start..end);
                }
            }
        }
        *previous = Some(Sample {
            epoch: batch.epoch.clone(),
            at: batch.at,
            attached: batch.attachments_complete,
        });
    }

    pub(super) fn covers(&self, connection: &Connection, from: i64, to: i64) -> Result<bool> {
        let mut covered_until = connection.query_row(
            "SELECT end_at FROM traffic_destination_coverage WHERE start_at <= ?1 ORDER BY start_at DESC LIMIT 1",
            [from], |row| row.get::<_, i64>(0),
        ).optional()?.unwrap_or(from);
        if let Some(cutoff) = self.discard_from {
            covered_until = covered_until.min(cutoff);
        }
        covered_until = covered_until.max(from);
        for span in &self.spans {
            if span.start > covered_until {
                break;
            }
            covered_until = covered_until.max(span.end);
        }
        Ok(covered_until >= to)
    }
}

pub(super) fn record(tx: &Transaction<'_>, batch: &Batch, lossless: bool) -> Result<()> {
    let mut previous = latest(tx)?;
    let mut observation = Pending::default();
    observation.observe(&mut previous, batch, lossless);
    if let Some(at) = observation.discard_from {
        tx.execute(
            "DELETE FROM traffic_destination_coverage WHERE start_at>=?1",
            [at],
        )?;
        tx.execute(
            "UPDATE traffic_destination_coverage SET end_at=?1 WHERE end_at>?1",
            [at],
        )?;
    }
    if let Some(span) = observation.spans.pop() {
        let merged = tx.execute(
            "UPDATE traffic_destination_coverage SET end_at=?2
             WHERE start_at=(SELECT MAX(start_at) FROM traffic_destination_coverage) AND end_at=?1",
            [span.start, span.end],
        )?;
        if merged == 0 {
            tx.execute(
                "INSERT INTO traffic_destination_coverage VALUES(?1,?2)",
                [span.start, span.end],
            )?;
        }
    }
    tx.execute(
        "INSERT INTO traffic_destination_sample VALUES(1,?1,?2,?3)
         ON CONFLICT(singleton) DO UPDATE SET epoch=excluded.epoch, at=excluded.at, attached=excluded.attached",
        params![batch.epoch, batch.at, batch.attachments_complete],
    )?;
    Ok(())
}

pub(in crate::traffic) fn prune(tx: &Transaction<'_>, cutoff: i64) -> Result<()> {
    tx.execute(
        "DELETE FROM traffic_destination_coverage WHERE start_at <= COALESCE((
             SELECT start_at FROM traffic_destination_coverage ORDER BY start_at DESC LIMIT 1 OFFSET ?2
         ),-1) OR (start_at < ?1 AND end_at <= ?1)",
        [cutoff, MAX_SPANS],
    )?;
    Ok(())
}
