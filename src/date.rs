//! Dates and timestamps, without a date-time dependency.
//!
//! The features `jiff` and `time` add conversions to and from those crates.

use core::fmt;
use core::str::FromStr;

use crate::error::{Error, InvalidInput};

/// A calendar date (proleptic Gregorian), years 1 to 9999.
///
/// ```
/// use ebics_kit::Date;
///
/// let d = Date::new(2026, 12, 4)?;
/// assert_eq!(d.to_string(), "2026-12-04");
/// assert_eq!("2026-12-04".parse::<Date>()?, d);
/// assert!(Date::new(2026, 2, 29).is_err());
/// # Ok::<(), ebics_kit::Error>(())
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(try_from = "String", into = "String"))]
pub struct Date {
    year: u16,
    month: u8,
    day: u8,
}

const fn is_leap(y: u16) -> bool {
    (y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400)
}

const fn days_in_month(y: u16, m: u8) -> u8 {
    match m {
        2 if is_leap(y) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

impl Date {
    /// A validated date.
    ///
    /// # Errors
    /// [`ErrorKind::Invalid`](crate::ErrorKind::Invalid) if the date does not exist.
    pub fn new(year: u16, month: u8, day: u8) -> Result<Self, Error> {
        if (1..=9999).contains(&year)
            && (1..=12).contains(&month)
            && day >= 1
            && day <= days_in_month(year, month)
        {
            Ok(Self { year, month, day })
        } else {
            Err(InvalidInput::new(
                "date",
                &format!("{year:04}-{month:02}-{day:02}"),
                "an existing calendar date in the years 1 to 9999",
            )
            .into())
        }
    }

    /// The year.
    #[must_use]
    pub const fn year(self) -> u16 {
        self.year
    }

    /// The month, 1 to 12.
    #[must_use]
    pub const fn month(self) -> u8 {
        self.month
    }

    /// The day of the month, from 1.
    #[must_use]
    pub const fn day(self) -> u8 {
        self.day
    }

    /// Days since 1970-01-01.
    pub(crate) fn days_since_epoch(self) -> i64 {
        // Howard Hinnant's days_from_civil.
        let y = i64::from(self.year) - i64::from(self.month <= 2);
        let era = y.div_euclid(400);
        let yoe = y - era * 400;
        let m = i64::from(self.month);
        let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(self.day) - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        era * 146_097 + doe - 719_468
    }

    pub(crate) fn from_days_since_epoch(z: i64) -> Option<Self> {
        let z = z + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z - era * 146_097;
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let y = yoe + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        let y = y + i64::from(m <= 2);
        Self::new(u16::try_from(y).ok()?, u8::try_from(m).ok()?, u8::try_from(d).ok()?).ok()
    }
}

impl fmt::Display for Date {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

impl FromStr for Date {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self, Error> {
        let bad = || Error::from(InvalidInput::new("date", s, "YYYY-MM-DD"));
        let b = s.as_bytes();
        if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
            return Err(bad());
        }
        let num = |r: core::ops::Range<usize>| -> Result<u16, Error> {
            let part = &s[r];
            if part.bytes().all(|c| c.is_ascii_digit()) {
                part.parse().map_err(|_| bad())
            } else {
                Err(bad())
            }
        };
        let (y, m, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
        Self::new(y, u8::try_from(m).map_err(|_| bad())?, u8::try_from(d).map_err(|_| bad())?)
    }
}

impl TryFrom<String> for Date {
    type Error = Error;
    fn try_from(s: String) -> Result<Self, Error> {
        s.parse()
    }
}

impl From<Date> for String {
    fn from(d: Date) -> String {
        d.to_string()
    }
}

/// An inclusive range of dates, `start <= end`.
///
/// ```
/// use ebics_kit::{Date, DateRange};
///
/// let range = DateRange::new(Date::new(2026, 12, 1)?, Date::new(2026, 12, 4)?)?;
/// assert_eq!(range.to_string(), "2026-12-01..=2026-12-04");
/// # Ok::<(), ebics_kit::Error>(())
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct DateRange {
    start: Date,
    end: Date,
}

impl DateRange {
    /// A range from `start` to `end`, both included.
    ///
    /// # Errors
    /// [`ErrorKind::Invalid`](crate::ErrorKind::Invalid) if `end` is before `start`.
    pub fn new(start: Date, end: Date) -> Result<Self, Error> {
        if start <= end {
            Ok(Self { start, end })
        } else {
            Err(InvalidInput::new(
                "date range",
                &format!("{start}..={end}"),
                "the start must not be after the end",
            )
            .into())
        }
    }

    /// The last `days` days and today, for example to look an upload up in the customer
    /// protocol ([`Client::hac`](crate::Client::hac)). Days are counted in UTC by the system
    /// clock; around midnight the bank may already be a day ahead.
    #[must_use]
    pub fn last_days(days: u16) -> Self {
        const EPOCH: Date = Date { year: 1970, month: 1, day: 1 };
        let end = Timestamp::now().date().unwrap_or(EPOCH);
        let start = Date::from_days_since_epoch(end.days_since_epoch() - i64::from(days)).unwrap_or(end);
        Self { start, end }
    }

    /// A single day.
    #[must_use]
    pub const fn day(date: Date) -> Self {
        Self { start: date, end: date }
    }

    /// The first day.
    #[must_use]
    pub const fn start(&self) -> Date {
        self.start
    }

    /// The last day.
    #[must_use]
    pub const fn end(&self) -> Date {
        self.end
    }
}

impl fmt::Display for DateRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}..={}", self.start, self.end)
    }
}

impl TryFrom<core::ops::RangeInclusive<Date>> for DateRange {
    type Error = Error;
    fn try_from(r: core::ops::RangeInclusive<Date>) -> Result<Self, Error> {
        Self::new(*r.start(), *r.end())
    }
}

/// A point in time, UTC, with millisecond precision.
///
/// ```
/// use ebics_kit::Timestamp;
///
/// let t = Timestamp::from_unix_millis(1_796_397_600_123);
/// assert_eq!(t.to_string(), "2026-12-04T15:20:00.123Z");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Timestamp {
    unix_millis: i64,
}

impl Timestamp {
    /// From milliseconds since 1970-01-01T00:00:00Z.
    #[must_use]
    pub const fn from_unix_millis(unix_millis: i64) -> Self {
        Self { unix_millis }
    }

    /// Milliseconds since 1970-01-01T00:00:00Z.
    #[must_use]
    pub const fn unix_millis(self) -> i64 {
        self.unix_millis
    }

    /// The system clock.
    #[must_use]
    pub fn now() -> Self {
        let millis = match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
            Ok(d) => i64::try_from(d.as_millis()).unwrap_or(i64::MAX),
            Err(e) => -i64::try_from(e.duration().as_millis()).unwrap_or(i64::MAX),
        };
        Self { unix_millis: millis }
    }

    /// The UTC calendar date.
    #[must_use]
    pub fn date(self) -> Option<Date> {
        Date::from_days_since_epoch(self.unix_millis.div_euclid(86_400_000))
    }

    /// Parses an `xs:dateTime` (`YYYY-MM-DDTHH:MM:SS[.fff][Z|±HH:MM]`). A value without a
    /// zone is read as UTC.
    pub(crate) fn parse_xml(s: &str) -> Option<Self> {
        let s = s.trim();
        let date: Date = s.get(..10)?.parse().ok()?;
        let rest = s.get(10..)?.strip_prefix('T')?;
        let digits = |r: core::ops::Range<usize>| -> Option<i64> {
            let p = rest.get(r)?;
            p.bytes().all(|c| c.is_ascii_digit()).then(|| p.parse().ok())?
        };
        let (h, m, sec) = (digits(0..2)?, digits(3..5)?, digits(6..8)?);
        if rest.get(2..3)? != ":" || rest.get(5..6)? != ":" || h > 23 || m > 59 || sec > 60 {
            return None;
        }
        let mut tail = rest.get(8..)?;
        let mut millis = 0i64;
        if let Some(frac) = tail.strip_prefix('.') {
            let n = frac.bytes().take_while(u8::is_ascii_digit).count();
            if n == 0 {
                return None;
            }
            let mut scale = 100;
            for c in frac[..n].bytes().take(3) {
                millis += i64::from(c - b'0') * scale;
                scale /= 10;
            }
            tail = &frac[n..];
        }
        let offset_min = match tail {
            "" | "Z" => 0,
            _ => {
                let sign = match tail.as_bytes().first()? {
                    b'+' => 1,
                    b'-' => -1,
                    _ => return None,
                };
                let z = tail.get(1..)?;
                if z.len() != 5 || z.get(2..3)? != ":" {
                    return None;
                }
                let (zh, zm): (i64, i64) = (z.get(..2)?.parse().ok()?, z.get(3..)?.parse().ok()?);
                sign * (zh * 60 + zm)
            }
        };
        let secs = date.days_since_epoch() * 86_400 + h * 3600 + m * 60 + sec - offset_min * 60;
        Some(Self { unix_millis: secs * 1000 + millis })
    }
}

impl fmt::Display for Timestamp {
    /// `YYYY-MM-DDTHH:MM:SS.mmmZ`, as EBICS requests carry it.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let days = self.unix_millis.div_euclid(86_400_000);
        let ms = self.unix_millis.rem_euclid(86_400_000);
        let Some(date) = Date::from_days_since_epoch(days) else {
            return write!(f, "@{}ms", self.unix_millis);
        };
        let (h, m, s, frac) = (ms / 3_600_000, ms / 60_000 % 60, ms / 1000 % 60, ms % 1000);
        write!(f, "{date}T{h:02}:{m:02}:{s:02}.{frac:03}Z")
    }
}

#[cfg(feature = "jiff")]
mod jiff_conv {
    use super::{Date, Timestamp};
    use crate::error::{Error, InvalidInput};

    impl From<Timestamp> for jiff::Timestamp {
        fn from(t: Timestamp) -> Self {
            jiff::Timestamp::from_millisecond(t.unix_millis).unwrap_or(jiff::Timestamp::MAX)
        }
    }

    impl From<jiff::Timestamp> for Timestamp {
        fn from(t: jiff::Timestamp) -> Self {
            Timestamp::from_unix_millis(t.as_millisecond())
        }
    }

    impl From<Date> for jiff::civil::Date {
        fn from(d: Date) -> Self {
            // Every `Date` is valid in jiff's range (years -9999..=9999).
            jiff::civil::Date::new(d.year as i16, d.month as i8, d.day as i8).unwrap_or_default()
        }
    }

    impl TryFrom<jiff::civil::Date> for Date {
        type Error = Error;
        fn try_from(d: jiff::civil::Date) -> Result<Self, Error> {
            let year = u16::try_from(d.year())
                .map_err(|_| InvalidInput::new("date", &d.to_string(), "years 1 to 9999"))?;
            Date::new(year, d.month() as u8, d.day() as u8)
        }
    }
}

#[cfg(feature = "time")]
mod time_conv {
    use super::{Date, Timestamp};
    use crate::error::{Error, InvalidInput};

    impl From<Timestamp> for time::OffsetDateTime {
        fn from(t: Timestamp) -> Self {
            time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(t.unix_millis) * 1_000_000)
                .unwrap_or(time::OffsetDateTime::UNIX_EPOCH)
        }
    }

    impl From<time::OffsetDateTime> for Timestamp {
        fn from(t: time::OffsetDateTime) -> Self {
            Timestamp::from_unix_millis(
                i64::try_from(t.unix_timestamp_nanos() / 1_000_000).unwrap_or(i64::MAX),
            )
        }
    }

    impl From<Date> for time::Date {
        fn from(d: Date) -> Self {
            let month = time::Month::try_from(d.month).unwrap_or(time::Month::January);
            time::Date::from_calendar_date(i32::from(d.year), month, d.day).unwrap_or(time::Date::MIN)
        }
    }

    impl TryFrom<time::Date> for Date {
        type Error = Error;
        fn try_from(d: time::Date) -> Result<Self, Error> {
            let year = u16::try_from(d.year())
                .map_err(|_| InvalidInput::new("date", &d.to_string(), "years 1 to 9999"))?;
            Date::new(year, u8::from(d.month()), d.day())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn days_roundtrip() {
        for z in [-719_162, -1, 0, 1, 10_957, 20_000, 2_932_896] {
            let d = Date::from_days_since_epoch(z).unwrap();
            assert_eq!(d.days_since_epoch(), z, "{d}");
        }
        assert_eq!(Date::from_days_since_epoch(0).unwrap().to_string(), "1970-01-01");
    }

    #[test]
    fn parses_xml_timestamps() {
        let t = Timestamp::parse_xml("2026-12-04T15:20:00.123Z").unwrap();
        assert_eq!(t.to_string(), "2026-12-04T15:20:00.123Z");
        let t2 = Timestamp::parse_xml("2026-12-04T16:20:00.123+01:00").unwrap();
        assert_eq!(t, t2);
        assert_eq!(Timestamp::parse_xml("2026-12-04T15:20:00").unwrap().unix_millis() % 1000, 0);
        assert!(Timestamp::parse_xml("2026-12-04 15:20:00").is_none());
        assert!(Timestamp::parse_xml("2026-12-04T25:20:00Z").is_none());
    }

    #[test]
    fn rejects_bad_dates() {
        assert!("2026-13-01".parse::<Date>().is_err());
        assert!("2026-1-01".parse::<Date>().is_err());
        assert!("+026-01-01".parse::<Date>().is_err());
        assert!(Date::new(2024, 2, 29).is_ok());
        assert!(Date::new(1900, 2, 29).is_err());
        assert!(Date::new(0, 1, 1).is_err());
    }

    #[test]
    fn range_order() {
        let a = Date::new(2026, 1, 2).unwrap();
        let b = Date::new(2026, 1, 1).unwrap();
        assert!(DateRange::new(a, b).is_err());
        assert!(DateRange::try_from(b..=a).is_ok());
    }

    proptest::proptest! {
        #[test]
        fn timestamp_display_parses_back(ms in -62_135_596_800_000i64..253_402_300_799_999) {
            let t = Timestamp::from_unix_millis(ms);
            proptest::prop_assert_eq!(Timestamp::parse_xml(&t.to_string()), Some(t));
        }
    }
}
