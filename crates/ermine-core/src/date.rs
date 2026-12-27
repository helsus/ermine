//! Calendar dates and times: RFC 3339 and RFC 3164 text, civil-day arithmetic, local time.
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const ZERO_TIME: &str = "0001-01-01T00:00:00Z";
pub const ZERO_TIME_UNIX: i64 = -62_135_596_800;
const MAX_UNIX: i64 = 253_402_300_799;

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Civil {
    pub year: i64,
    pub month: i64,
    pub day: i64,
    pub hour: i64,
    pub minute: i64,
    pub second: i64,
}

impl Civil {
    fn from_unix(secs: i64) -> Self {
        let (year, month, day) = civil_from_days(secs.div_euclid(86_400));
        let rem = secs.rem_euclid(86_400);
        Self {
            year,
            month,
            day,
            hour: rem / 3600,
            minute: rem / 60 % 60,
            second: rem % 60,
        }
    }

    pub fn to_unix(self) -> Option<i64> {
        let leap = self.year % 4 == 0 && (self.year % 100 != 0 || self.year % 400 == 0);
        let month_days = match self.month {
            2 if leap => 29,
            2 => 28,
            4 | 6 | 9 | 11 => 30,
            1..=12 => 31,
            _ => return None,
        };
        if !(1..=month_days).contains(&self.day)
            || !(0..=23).contains(&self.hour)
            || !(0..=59).contains(&self.minute)
            || !(0..=60).contains(&self.second)
        {
            return None;
        }
        let days = days_from_civil(self.year, self.month, self.day);
        Some(days * 86_400 + self.hour * 3600 + self.minute * 60 + self.second)
    }
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let days = days + 719_468;
    let era = days.div_euclid(146_097);
    let doe = days.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

pub fn digits(b: &[u8]) -> Option<i64> {
    b.iter().try_fold(0_i64, |n, &c| {
        c.is_ascii_digit()
            .then(|| n.checked_mul(10)?.checked_add(i64::from(c - b'0')))
            .flatten()
    })
}

pub fn parse_rfc3339(s: &str) -> Option<(i64, u32)> {
    let b = s.as_bytes();
    let head: &[u8; 19] = b.first_chunk()?;
    if head[4] != b'-' || head[7] != b'-' || head[13] != b':' || head[16] != b':' {
        return None;
    }
    if !matches!(head[10], b'T' | b't' | b' ') {
        return None;
    }
    let civil = Civil {
        year: digits(&head[0..4])?,
        month: digits(&head[5..7])?,
        day: digits(&head[8..10])?,
        hour: digits(&head[11..13])?,
        minute: digits(&head[14..16])?,
        second: digits(&head[17..19])?,
    };
    let local = civil.to_unix()?;
    let mut at = 19;
    let mut nanos = 0_u32;
    if b.get(at) == Some(&b'.') {
        at += 1;
        let start = at;
        let mut scale = 100_000_000_u32;
        while let Some(&d) = b.get(at).filter(|d| d.is_ascii_digit()) {
            nanos += u32::from(d - b'0') * scale;
            scale /= 10;
            at += 1;
        }
        if at == start {
            return None;
        }
    }
    let offset = match b.get(at)? {
        b'Z' | b'z' => {
            at += 1;
            0
        }
        sign @ (b'+' | b'-') => {
            let h = digits(b.get(at + 1..at + 3)?)?;
            let m = digits(b.get(at + 4..at + 6)?)?;
            if b.get(at + 3) != Some(&b':') || h > 23 || m > 59 {
                return None;
            }
            at += 6;
            let total = h * 3600 + m * 60;
            if *sign == b'-' { -total } else { total }
        }
        _ => return None,
    };
    if at != b.len() {
        return None;
    }
    Some((local - offset, nanos))
}

pub fn parse_rfc1123(s: &str) -> Option<i64> {
    let mut parts = s.split_once(", ")?.1.split(' ');
    let day = digits(parts.next()?.as_bytes())?;
    let name = parts.next()?;
    let month = MONTHS.iter().position(|m| *m == name)?;
    let year = digits(parts.next().filter(|y| y.len() == 4)?.as_bytes())?;
    let mut clock = parts.next()?.split(':');
    let mut field = || digits(clock.next().filter(|f| f.len() == 2)?.as_bytes());
    let (hour, minute, second) = (field()?, field()?, field()?);
    if clock.next().is_some() || parts.next() != Some("GMT") || parts.next().is_some() {
        return None;
    }
    Civil {
        year,
        month: i64::try_from(month).ok()? + 1,
        day,
        hour,
        minute,
        second,
    }
    .to_unix()
}

#[cold]
pub fn rfc3339(t: Option<SystemTime>) -> String {
    let mut out = String::with_capacity(ZERO_TIME.len());
    write_rfc3339(&mut out, t);
    out
}

pub fn write_rfc3339(out: &mut String, t: Option<SystemTime>) {
    use std::fmt::Write as _;
    let Some(t) = t.filter(|&t| t >= UNIX_EPOCH) else {
        out.push_str(ZERO_TIME);
        return;
    };
    let secs = i64::try_from(unix_secs(t))
        .unwrap_or(MAX_UNIX)
        .min(MAX_UNIX);
    let c = Civil::from_unix(secs);
    let _ = write!(
        out,
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        c.year, c.month, c.day, c.hour, c.minute, c.second
    );
}

pub fn unix_secs(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

pub fn system_time(secs: i64, nanos: u32) -> Option<SystemTime> {
    if secs >= 0 {
        UNIX_EPOCH.checked_add(Duration::new(secs.cast_unsigned(), nanos))
    } else {
        UNIX_EPOCH
            .checked_sub(Duration::from_secs(secs.unsigned_abs()))
            .and_then(|t| t.checked_add(Duration::from_nanos(u64::from(nanos))))
    }
}

/// RFC 3164 time, `Nov  4 09:05:07`: the day is space-padded. ndm drops datagrams without it
/// and shows it as sent, so it must be local time.
fn rfc3164(c: Civil) -> String {
    let month = usize::try_from(c.month - 1)
        .ok()
        .and_then(|m| MONTHS.get(m))
        .copied()
        .unwrap_or("Jan");
    format!(
        "{month} {:>2} {:02}:{:02}:{:02}",
        c.day, c.hour, c.minute, c.second
    )
}

fn local_now() -> Option<Civil> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?;
    let now = now.as_secs().try_into().ok()?;
    // SAFETY: all-zero is a valid tm: integers and a pointer that may be null.
    #[allow(unsafe_code)]
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    // SAFETY: both pointers are to live locals.
    #[allow(unsafe_code)]
    let done = unsafe { libc::localtime_r(&raw const now, &raw mut tm) };
    if done.is_null() {
        return None;
    }
    Some(Civil {
        year: i64::from(tm.tm_year) + 1900,
        month: i64::from(tm.tm_mon) + 1,
        day: i64::from(tm.tm_mday),
        hour: i64::from(tm.tm_hour),
        minute: i64::from(tm.tm_min),
        second: i64::from(tm.tm_sec),
    })
}

pub fn local_stamp() -> String {
    rfc3164(local_now().unwrap_or(Civil {
        year: 1970,
        month: 1,
        day: 1,
        hour: 0,
        minute: 0,
        second: 0,
    }))
}

/// Without TZ, uses the POSIX zone string in /etc/TZ (Keenetic); musl would use UTC. Call it before
/// other threads exist.
pub(crate) fn adopt_zone() {
    if std::env::var_os("TZ").is_some() {
        return;
    }
    let Ok(zone) = std::fs::read_to_string("/etc/TZ") else {
        return;
    };
    let Ok(zone) = std::ffi::CString::new(zone.trim()) else {
        return;
    };
    if zone.as_bytes().is_empty() {
        return;
    }
    // SAFETY: `log::init*` runs before other threads exist, so nothing reads the environment;
    // both are valid C strings.
    #[allow(unsafe_code)]
    unsafe {
        libc::setenv(c"TZ".as_ptr(), zone.as_ptr(), 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc1123_parses_gmt_only() {
        let want = parse_rfc3339("2026-11-14T21:05:36Z").map(|(s, _)| s);
        assert_eq!(parse_rfc1123("Sat, 14 Nov 2026 21:05:36 GMT"), want);
        assert_eq!(parse_rfc1123("Thu, 01 Jan 1970 00:00:00 GMT"), Some(0));
        for bad in [
            "",
            "14 Nov 2026 21:05:36 GMT",
            "Sat, 14 Nov 2026 21:05:36",
            "Sat, 14 Nov 2026 21:05:36 UTC",
            "Sat, 14 Nov 2026 21:05 GMT",
            "Sat, 14 Nov 2026 21:05:36:01 GMT",
            "Sat, 31 Nov 2026 21:05:36 GMT",
            "Sat, 14 Nov 2026 21:05:36 GMT ",
            "Sat, 14 Foo 2026 21:05:36 GMT",
            "Sat, 14 Nov 999999999999999999 21:05:36 GMT",
            "Sat, 14 Nov 2026 1:05:36 GMT",
        ] {
            assert_eq!(parse_rfc1123(bad), None, "{bad}");
        }
    }

    fn civil(year: i64, month: i64, day: i64, hour: i64, minute: i64, second: i64) -> Civil {
        Civil {
            year,
            month,
            day,
            hour,
            minute,
            second,
        }
    }

    #[test]
    fn rfc3339_parses_edge_cases() {
        let p = parse_rfc3339;
        assert_eq!(p("1970-01-01T00:00:00Z"), Some((0, 0)));
        assert_eq!(p("0001-01-01T00:00:00Z"), Some((ZERO_TIME_UNIX, 0)));
        assert_eq!(p("0001-01-01T01:00:00+01:00"), Some((ZERO_TIME_UNIX, 0)));
        assert_eq!(
            p("2000-02-29T12:34:56.789Z"),
            Some((951_827_696, 789_000_000))
        );
        assert_eq!(p("2000-02-29t12:34:56z"), Some((951_827_696, 0)));
        assert_eq!(
            p("2000-03-01T00:00:00-05:30"),
            Some((951_868_800 + 19_800, 0))
        );
        assert_eq!(p("1969-12-31T23:59:59.5Z"), Some((-1, 500_000_000)));
        assert_eq!(
            p("2038-01-19T03:14:08.1234567891Z"),
            Some((2_147_483_648, 123_456_789))
        );
        assert_eq!(p("9999-12-31T23:59:59Z"), Some((MAX_UNIX, 0)));
        assert_eq!(p("2016-12-31T23:59:60Z"), Some((1_483_228_800, 0)));
        for bad in [
            "",
            "2024",
            "2024-01-01",
            "2024-01-01T00:00:00",
            "2024-01-01T00:00:00.Z",
            "2023-02-29T00:00:00Z",
            "1900-02-29T00:00:00Z",
            "2024-13-01T00:00:00Z",
            "2024-00-01T00:00:00Z",
            "2024-01-00T00:00:00Z",
            "2024-04-31T00:00:00Z",
            "2024-01-01T24:00:00Z",
            "2024-01-01T00:60:00Z",
            "2024-01-01T00:00:61Z",
            "2024-01-01T00:00:00+0100",
            "2024-01-01T00:00:00+24:00",
            "2024-01-01T00:00:00+01:60",
            "2024-01-01T00:00:00Zjunk",
            "2024-01-01T00:00:00 Z",
            "+024-01-01T00:00:00Z",
            "2024/01/01T00:00:00Z",
            "2024-01-01T00:00:0\u{e9}Z",
        ] {
            assert_eq!(p(bad), None, "{bad}");
        }
    }

    #[test]
    fn truncated_input_is_rejected() {
        let full = "2024-05-06T07:08:09.123456789+05:30";
        assert!(parse_rfc3339(full).is_some());
        for len in 0..full.len() {
            assert_eq!(parse_rfc3339(&full[..len]), None, "{len}");
        }
        assert!(parse_rfc3339("2024-05-06T07:08:09Z").is_some());
    }

    #[test]
    fn days_round_trip_and_known_points() {
        // A whole 400-year cycle.
        let mut last = civil_from_days(-73_049);
        for d in -73_048..=73_048 {
            let now = civil_from_days(d);
            assert_eq!(days_from_civil(now.0, now.1, now.2), d);
            let (py, pm, pd) = last;
            let (y, m, day) = now;
            let same_month = (y, m) == (py, pm) && day == pd + 1;
            let next_month =
                day == 1 && ((y == py && m == pm + 1) || (y == py + 1 && m == 1 && pm == 12));
            assert!(same_month || next_month, "{last:?} -> {now:?}");
            last = now;
        }
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2000, 2, 29), 11_016);
        assert_eq!(days_from_civil(1, 1, 1), ZERO_TIME_UNIX / 86_400);
        assert_eq!(civil_from_days(0), (1970, 1, 1));
    }

    #[test]
    fn rfc3339_formats_and_round_trips() {
        let mut secs = 0;
        while secs <= MAX_UNIX {
            let t = system_time(secs, 0).unwrap();
            let s = rfc3339(Some(t));
            assert_eq!(s.len(), 20, "{s}");
            assert_eq!(parse_rfc3339(&s), Some((secs, 0)), "{s}");
            secs += 86_399 * 7_000 + 1_234_567;
        }
        assert_eq!(rfc3339(None), ZERO_TIME);
        assert_eq!(rfc3339(Some(UNIX_EPOCH)), "1970-01-01T00:00:00Z");
        let last = system_time(MAX_UNIX, 0);
        assert_eq!(rfc3339(last), "9999-12-31T23:59:59Z");
        let past = last.map(|t| t + Duration::from_hours(24 * 3650));
        assert_eq!(rfc3339(past), "9999-12-31T23:59:59Z");
        assert_eq!(
            rfc3339(Some(UNIX_EPOCH - Duration::from_secs(1))),
            ZERO_TIME
        );
    }

    #[test]
    fn system_time_orders_negative_seconds() {
        assert_eq!(
            system_time(0, 5),
            Some(UNIX_EPOCH + Duration::from_nanos(5))
        );
        assert_eq!(
            system_time(-1, 500_000_000),
            Some(UNIX_EPOCH - Duration::from_millis(500))
        );
        assert_eq!(unix_secs(UNIX_EPOCH - Duration::from_secs(1)), 0);
        assert_eq!(unix_secs(UNIX_EPOCH + Duration::from_secs(7)), 7);
    }

    #[test]
    fn rfc3164_pads_the_day() {
        assert_eq!(rfc3164(civil(2024, 11, 4, 9, 5, 7)), "Nov  4 09:05:07");
        assert_eq!(rfc3164(civil(2024, 12, 24, 23, 59, 59)), "Dec 24 23:59:59");
        assert_eq!(rfc3164(civil(2024, 13, 1, 0, 0, 0)), "Jan  1 00:00:00");
        assert_eq!(rfc3164(civil(2024, 0, 1, 0, 0, 0)), "Jan  1 00:00:00");
    }

    #[test]
    fn local_stamp_has_the_rfc_3164_shape() {
        let s = local_stamp();
        let b = s.as_bytes();
        assert_eq!(b.len(), 15, "{s}");
        assert!(MONTHS.contains(&&s[..3]), "{s}");
        assert!(
            b[3] == b' ' && b[6] == b' ' && b[9] == b':' && b[12] == b':',
            "{s}"
        );
    }
}
