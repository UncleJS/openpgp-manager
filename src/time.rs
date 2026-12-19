// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS

//! Time helpers. gpg works in UTC epoch seconds; the UI shows local time
//! as `yyyy-MM-dd HH:mm:ss`.

use chrono::{DateTime, Local, LocalResult, NaiveDate, NaiveDateTime, TimeZone, Utc};

pub fn now() -> i64 {
    Utc::now().timestamp()
}

fn local(epoch: i64) -> Option<DateTime<Local>> {
    Local.timestamp_opt(epoch, 0).single()
}

/// `yyyy-MM-dd HH:mm:ss` in local time.
pub fn fmt_datetime(epoch: i64) -> String {
    local(epoch)
        .map(|d| d.format("%Y-%m-%d %H:%M:%S").to_string())
        .unwrap_or_else(|| "?".into())
}

/// `yyyy-MM-dd` in local time.
pub fn fmt_date(epoch: i64) -> String {
    local(epoch)
        .map(|d| d.format("%Y-%m-%d").to_string())
        .unwrap_or_else(|| "?".into())
}

pub fn fmt_expiry(expires: Option<i64>) -> String {
    expires.map(fmt_date).unwrap_or_else(|| "never".into())
}

/// Format a date as `yyyy-MM-dd`.
pub fn fmt_naive_date(d: NaiveDate) -> String {
    d.format("%Y-%m-%d").to_string()
}

/// Parse exactly `yyyy-MM-dd` (four-digit year, two-digit month and day, no
/// whitespace or trailing text). Rejects impossible dates such as 2026-02-30.
pub fn parse_date_strict(s: &str) -> Option<NaiveDate> {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let digits = |r: std::ops::Range<usize>| -> Option<u32> {
        let part = &b[r];
        if part.iter().all(u8::is_ascii_digit) {
            // All ASCII digits, so this is valid UTF-8 and parses.
            std::str::from_utf8(part).ok()?.parse().ok()
        } else {
            None
        }
    };
    let y = digits(0..4)?;
    let m = digits(5..7)?;
    let d = digits(8..10)?;
    NaiveDate::from_ymd_opt(y as i32, m, d)
}

/// Today's date in local time.
pub fn today() -> NaiveDate {
    Local::now().date_naive()
}

/// The local calendar date at `epoch` in `tz`.
fn date_in<Tz: TimeZone>(tz: &Tz, epoch: i64) -> Option<NaiveDate> {
    tz.timestamp_opt(epoch, 0).single().map(|d| d.date_naive())
}

/// The UTC epoch of `23:59:59` local time on `date`; if that local time does
/// not exist (a DST gap), the latest valid local time before it.
pub fn end_of_local_day(date: NaiveDate) -> i64 {
    end_of_day_in(&Local, date)
}

fn end_of_day_in<Tz: TimeZone>(tz: &Tz, date: NaiveDate) -> i64 {
    end_of_day_with(date, |naive| match tz.from_local_datetime(naive) {
        LocalResult::Single(d) => LocalResult::Single(d.timestamp()),
        LocalResult::Ambiguous(a, b) => LocalResult::Ambiguous(a.timestamp(), b.timestamp()),
        LocalResult::None => LocalResult::None,
    })
}

/// Core of [`end_of_local_day`]: `resolve` maps a naive local time to epochs.
/// Ambiguous times take the latest; missing times step back one second at a
/// time (a gap is at most a few hours).
fn end_of_day_with(date: NaiveDate, resolve: impl Fn(&NaiveDateTime) -> LocalResult<i64>) -> i64 {
    let mut naive = date.and_hms_opt(23, 59, 59).expect("valid time");
    for _ in 0..86_400 {
        match resolve(&naive) {
            LocalResult::Single(t) => return t,
            LocalResult::Ambiguous(a, b) => return a.max(b),
            LocalResult::None => naive = naive - chrono::Duration::seconds(1),
        }
    }
    // Unreachable for real zones; keep a defined result.
    date.and_hms_opt(23, 59, 59).expect("valid time").and_utc().timestamp()
}

/// When a key should expire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Expiry {
    Never,
    /// Seconds from now.
    Seconds(u64),
}

impl Expiry {
    /// Expire at the end of `date` (local time). Errors if that is not in the future.
    pub fn on_date(date: NaiveDate, now: i64) -> Result<Self, String> {
        Self::on_date_in(&Local, date, now)
    }

    fn on_date_in<Tz: TimeZone>(tz: &Tz, date: NaiveDate, now: i64) -> Result<Self, String> {
        let at = end_of_day_in(tz, date);
        if at <= now {
            return Err(format!(
                "The expiry date {} is not in the future.",
                date.format("%Y-%m-%d")
            ));
        }
        Ok(Expiry::Seconds((at - now) as u64))
    }

    /// The value for gpg's `expire` arguments.
    pub fn to_gpg(self) -> String {
        match self {
            Expiry::Never => "never".into(),
            Expiry::Seconds(s) => format!("seconds={s}"),
        }
    }
}

/// Preset choices offered in the UI.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ExpiryChoice {
    OneYear,
    TwoYears,
    ThreeYears,
    FiveYears,
    Never,
    Date,
}

impl ExpiryChoice {
    pub const ALL: [ExpiryChoice; 6] = [
        ExpiryChoice::OneYear,
        ExpiryChoice::TwoYears,
        ExpiryChoice::ThreeYears,
        ExpiryChoice::FiveYears,
        ExpiryChoice::Never,
        ExpiryChoice::Date,
    ];

    pub fn label(self) -> &'static str {
        match self {
            ExpiryChoice::OneYear => "1 year",
            ExpiryChoice::TwoYears => "2 years",
            ExpiryChoice::ThreeYears => "3 years",
            ExpiryChoice::FiveYears => "5 years",
            ExpiryChoice::Never => "Never expires",
            ExpiryChoice::Date => "On a date…",
        }
    }

    /// The date this choice means (for display), if any.
    pub fn date(self, custom: NaiveDate) -> Option<NaiveDate> {
        self.date_from(custom, today())
    }

    /// Like [`Self::date`], with the presets counted from `today`.
    fn date_from(self, custom: NaiveDate, today: NaiveDate) -> Option<NaiveDate> {
        let years = match self {
            ExpiryChoice::OneYear => 1,
            ExpiryChoice::TwoYears => 2,
            ExpiryChoice::ThreeYears => 3,
            ExpiryChoice::FiveYears => 5,
            ExpiryChoice::Never => return None,
            ExpiryChoice::Date => return Some(custom),
        };
        today.with_year_offset(years)
    }

    /// Resolve against `now` (UTC epoch seconds): presets count from the local
    /// date at `now`.
    pub fn resolve(self, custom: NaiveDate, now: i64) -> Result<Expiry, String> {
        self.resolve_in(&Local, custom, now)
    }

    fn resolve_in<Tz: TimeZone>(self, tz: &Tz, custom: NaiveDate, now: i64) -> Result<Expiry, String> {
        let today = date_in(tz, now).unwrap_or_else(|| now_date_utc(now));
        match self.date_from(custom, today) {
            None => Ok(Expiry::Never),
            Some(d) => Expiry::on_date_in(tz, d, now),
        }
    }
}

fn now_date_utc(now: i64) -> NaiveDate {
    DateTime::<Utc>::from_timestamp(now, 0)
        .map(|d| d.date_naive())
        .unwrap_or_else(|| Utc::now().date_naive())
}

trait YearOffset {
    fn with_year_offset(self, years: i32) -> Option<NaiveDate>;
}

impl YearOffset for NaiveDate {
    fn with_year_offset(self, years: i32) -> Option<NaiveDate> {
        self.checked_add_months(chrono::Months::new(12 * years as u32))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_dates() {
        let s = fmt_datetime(1_795_270_000);
        assert_eq!(s.len(), 19);
        assert_eq!(&s[4..5], "-");
        assert_eq!(&s[13..14], ":");
        assert_eq!(fmt_expiry(None), "never");
        assert_eq!(fmt_date(1_795_270_000).len(), 10);
    }

    #[test]
    fn expiry_on_date() {
        let now = now();
        let tomorrow = today().succ_opt().unwrap();
        match Expiry::on_date(tomorrow, now).unwrap() {
            Expiry::Seconds(s) => assert!(s > 0 && s <= 2 * 86_400 + 3600),
            Expiry::Never => panic!(),
        }
        let yesterday = today().pred_opt().unwrap();
        assert!(Expiry::on_date(yesterday, now).is_err());
        assert_eq!(Expiry::Never.to_gpg(), "never");
        assert_eq!(Expiry::Seconds(60).to_gpg(), "seconds=60");
    }

    #[test]
    fn presets_resolve() {
        let now = now();
        assert_eq!(
            ExpiryChoice::Never.resolve(today(), now).unwrap(),
            Expiry::Never
        );
        match ExpiryChoice::TwoYears.resolve(today(), now).unwrap() {
            Expiry::Seconds(s) => assert!(s > 700 * 86_400 && s < 740 * 86_400),
            Expiry::Never => panic!(),
        }
    }

    fn plus530() -> chrono::FixedOffset {
        chrono::FixedOffset::east_opt(5 * 3600 + 1800).unwrap()
    }

    fn utc_epoch(y: i32, m: u32, d: u32, h: u32, mi: u32, s: u32) -> i64 {
        Utc.with_ymd_and_hms(y, m, d, h, mi, s).unwrap().timestamp()
    }

    #[test]
    fn strict_date_parser() {
        assert_eq!(parse_date_strict("2026-12-19"), NaiveDate::from_ymd_opt(2026, 12, 19));
        assert_eq!(parse_date_strict("2028-02-29"), NaiveDate::from_ymd_opt(2028, 2, 29));
        for bad in [
            "", "2026-12-19 ", " 2026-12-19", "2026-12-19x", "2026-12-190", "2026-2-03",
            "2026-02-3", "26-12-19", "2026/12/19", "2026-02-30", "2027-02-29", "2026-13-01",
            "2026-00-10", "2026-12-00", "+026-12-19", "2026-1２-19", "20261219", "2026-12-1９",
        ] {
            assert_eq!(parse_date_strict(bad), None, "{bad:?}");
        }
        assert_eq!(fmt_naive_date(NaiveDate::from_ymd_opt(2026, 3, 4).unwrap()), "2026-03-04");
    }

    #[test]
    fn end_of_day_in_fixed_offset() {
        let date = NaiveDate::from_ymd_opt(2026, 3, 10).unwrap();
        // 23:59:59 at +05:30 is 18:29:59 UTC.
        assert_eq!(end_of_day_in(&plus530(), date), utc_epoch(2026, 3, 10, 18, 29, 59));
        assert_eq!(end_of_day_in(&Utc, date), utc_epoch(2026, 3, 10, 23, 59, 59));
    }

    #[test]
    fn end_of_day_handles_dst_gap_and_overlap() {
        let date = NaiveDate::from_ymd_opt(2026, 3, 10).unwrap();
        let base = utc_epoch(2026, 3, 10, 23, 59, 59);
        // Gap: nothing from 23:30:00 on exists; expect 23:29:59.
        let gap = |n: &NaiveDateTime| {
            if n.time() >= chrono::NaiveTime::from_hms_opt(23, 30, 0).unwrap() {
                LocalResult::None
            } else {
                LocalResult::Single(n.and_utc().timestamp())
            }
        };
        assert_eq!(end_of_day_with(date, gap), base - 30 * 60);
        // Overlap: the later of the two instants wins.
        let overlap = |n: &NaiveDateTime| {
            let t = n.and_utc().timestamp();
            LocalResult::Ambiguous(t, t + 3600)
        };
        assert_eq!(end_of_day_with(date, overlap), base + 3600);
    }

    #[test]
    fn presets_use_the_given_now_in_the_given_zone() {
        // 2026-12-19 20:00 UTC is already 2026-12-20 01:30 at +05:30.
        let now = utc_epoch(2026, 12, 19, 20, 0, 0);
        let tz = plus530();
        let custom = NaiveDate::from_ymd_opt(2030, 1, 1).unwrap();
        let want = utc_epoch(2028, 12, 20, 18, 29, 59) - now;
        assert_eq!(
            ExpiryChoice::TwoYears.resolve_in(&tz, custom, now).unwrap(),
            Expiry::Seconds(want as u64)
        );
        // Under UTC the preset counts from 2026-12-19.
        let want_utc = utc_epoch(2028, 12, 19, 23, 59, 59) - now;
        assert_eq!(
            ExpiryChoice::TwoYears.resolve_in(&Utc, custom, now).unwrap(),
            Expiry::Seconds(want_utc as u64)
        );
        assert_eq!(ExpiryChoice::Never.resolve_in(&tz, custom, now).unwrap(), Expiry::Never);
        // A custom date already over (local end of day passed) at `now` is rejected.
        let past = NaiveDate::from_ymd_opt(2026, 12, 19).unwrap();
        let next = NaiveDate::from_ymd_opt(2026, 12, 20).unwrap();
        assert!(ExpiryChoice::Date.resolve_in(&tz, past, now).is_err());
        assert!(ExpiryChoice::Date.resolve_in(&tz, next, now).is_ok());
    }
}
