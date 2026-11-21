// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS

//! Time helpers. gpg works in UTC epoch seconds; the UI shows local time
//! as `yyyy-MM-dd HH:mm:ss`.

use chrono::{DateTime, Local, NaiveDate, TimeZone, Utc};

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

/// Today's date in local time.
pub fn today() -> NaiveDate {
    Local::now().date_naive()
}

/// The UTC epoch of `23:59:59` local time on `date`.
pub fn end_of_local_day(date: NaiveDate) -> i64 {
    let naive = date.and_hms_opt(23, 59, 59).expect("valid time");
    Local
        .from_local_datetime(&naive)
        .earliest()
        .map(|d| d.timestamp())
        // Fallback (no such local time): treat as UTC.
        .unwrap_or_else(|| naive.and_utc().timestamp())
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
        let at = end_of_local_day(date);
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
        let years = match self {
            ExpiryChoice::OneYear => 1,
            ExpiryChoice::TwoYears => 2,
            ExpiryChoice::ThreeYears => 3,
            ExpiryChoice::FiveYears => 5,
            ExpiryChoice::Never => return None,
            ExpiryChoice::Date => return Some(custom),
        };
        let t = today();
        t.with_year_offset(years)
    }

    pub fn resolve(self, custom: NaiveDate, now: i64) -> Result<Expiry, String> {
        match self.date(custom) {
            None => Ok(Expiry::Never),
            Some(d) => Expiry::on_date(d, now),
        }
    }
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
}
