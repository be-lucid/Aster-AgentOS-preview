//! Native Instant is exactly YYYY-MM-DDTHH:MM:SS.sssZ (commands.schema.json).
//! Milliseconds are exact for authorization/expiry; seconds are for existing
//! duration budgets and state that explicitly uses whole-second timestamps.

pub(crate) fn utc_seconds(value: &str) -> Result<u64, String> {
    Ok(utc_millis(value)? / 1000)
}

pub(crate) fn utc_millis(value: &str) -> Result<u64, String> {
    let b = value.as_bytes();
    if b.len() != 24 {
        return Err("TIME_UNTRUSTED".into());
    }
    for (index, expected) in [(4, b'-'), (7, b'-'), (10, b'T'), (13, b':'),
                              (16, b':'), (19, b'.'), (23, b'Z')] {
        if b[index] != expected {
            return Err("TIME_UNTRUSTED".into());
        }
    }
    let number = |start: usize, end: usize| -> Result<i64, String> {
        b[start..end].iter().try_fold(0, |n, digit| {
            if digit.is_ascii_digit() {
                Ok(n * 10 + i64::from(digit - b'0'))
            } else {
                Err("TIME_UNTRUSTED".into())
            }
        })
    };
    let year = number(0, 4)?;
    let month = number(5, 7)?;
    let day = number(8, 10)?;
    let hour = number(11, 13)?;
    let minute = number(14, 16)?;
    let second = number(17, 19)?;
    let millis = number(20, 23)?;
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let last_day = match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        _ => return Err("TIME_UNTRUSTED".into()),
    };
    if day < 1 || day > last_day || hour > 23 || minute > 59 || second > 59 {
        return Err("TIME_UNTRUSTED".into());
    }
    // Gregorian civil date to Unix epoch, after validating every calendar field.
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yo = y - era * 400;
    let mp = month + if month > 2 { -3 } else { 9 };
    let days = era * 146097 + yo * 365 + yo / 4 - yo / 100
        + (153 * mp + 2) / 5 + day - 1 - 719468;
    ((days * 86400 + hour * 3600 + minute * 60 + second) * 1000 + millis)
        .try_into()
        .map_err(|_| "TIME_UNTRUSTED".into())
}

/// Inclusive issuance, exclusive expiry; the configured duration stays in seconds.
pub(crate) fn utc_window_open(now: &str, issued: &str, until: &str, max_seconds: u64)
    -> Result<bool, String>
{
    let now = utc_millis(now)?;
    let issued = utc_millis(issued)?;
    let until = utc_millis(until)?;
    let max_millis = max_seconds.checked_mul(1000).ok_or("TIME_UNTRUSTED")?;
    Ok(issued <= now && now < until && until - issued <= max_millis)
}
