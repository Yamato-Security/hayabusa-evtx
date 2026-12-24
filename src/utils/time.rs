use crate::err::{DeserializationError, DeserializationResult};

use crate::evtx_parser::ReadSeek;
use byteorder::ReadBytesExt;
use chrono::prelude::*;

/// A Windows FILETIME counts 100 ns ticks since 1601. Split it before
/// converting units so even extreme inputs cannot overflow.
pub(crate) fn read_filetime<R: ReadSeek>(r: &mut R) -> DeserializationResult<DateTime<Utc>> {
    const TICKS_PER_SECOND: u64 = 10_000_000;
    const WINDOWS_TO_UNIX_SECONDS: i64 = 11_644_473_600;
    let ticks = try_read!(r, u64, "FILETIME")?;
    let seconds = (ticks / TICKS_PER_SECOND) as i64 - WINDOWS_TO_UNIX_SECONDS;
    let nanos = (ticks % TICKS_PER_SECOND) as u32 * 100;
    DateTime::from_timestamp(seconds, nanos).ok_or(DeserializationError::InvalidDateTimeError)
}

pub fn read_systemtime<R: ReadSeek>(r: &mut R) -> DeserializationResult<DateTime<Utc>> {
    let year = i32::from(try_read!(r, u16)?);
    let month = u32::from(try_read!(r, u16)?);
    let _day_of_week = try_read!(r, u16)?;
    let day = u32::from(try_read!(r, u16)?);
    let hour = u32::from(try_read!(r, u16)?);
    let minute = u32::from(try_read!(r, u16)?);
    let second = u32::from(try_read!(r, u16)?);
    let milliseconds = u32::from(try_read!(r, u16)?);
    if milliseconds > 999 {
        return Err(DeserializationError::InvalidDateTimeError);
    }

    // The entire value is unset. By convention, use the "1601-01-01T00:00:00.0000000Z" timestamp.
    if year == 0
        && month == 0
        && day == 0
        && hour == 0
        && minute == 0
        && second == 0
        && milliseconds == 0
    {
        return Ok(Utc.from_utc_datetime(
            &NaiveDate::from_ymd_opt(1601, 1, 1)
                .unwrap()
                .and_hms_nano_opt(0, 0, 0, 0)
                .unwrap(),
        ));
    }

    Ok(Utc.from_utc_datetime(
        &NaiveDate::from_ymd_opt(year, month, day)
            .ok_or(DeserializationError::InvalidDateTimeError)?
            .and_hms_milli_opt(hour, minute, second, milliseconds)
            .ok_or(DeserializationError::InvalidDateTimeError)?,
    ))
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use chrono::{Datelike, NaiveDate, TimeZone, Utc};

    use super::{read_filetime, read_systemtime};

    #[test]
    fn filetime_ticks_cover_pre_epoch_extreme_and_truncated_values() {
        let read = |ticks: u64| read_filetime(&mut Cursor::new(ticks.to_le_bytes()));
        assert_eq!(read(0).unwrap().to_rfc3339(), "1601-01-01T00:00:00+00:00");
        assert_eq!(
            read(116_444_735_999_999_999).unwrap().to_rfc3339(),
            "1969-12-31T23:59:59.999999900+00:00"
        );
        assert_eq!(
            read(116_444_736_000_000_001)
                .unwrap()
                .timestamp_subsec_nanos(),
            100
        );
        let max = read(u64::MAX).unwrap();
        assert_eq!(max.timestamp(), 1_833_029_933_770);
        assert_eq!(max.timestamp_subsec_nanos(), 955_161_500);
        assert!(read_filetime(&mut Cursor::new([0u8; 7])).is_err());
    }

    #[test]
    fn test_date_with_too_many_milliseconds_is_an_error() {
        // chrono allows an extra second at :59, but SYSTEMTIME stores 0..=999.
        let mut data = [227u8, 7, 3, 0, 5, 0, 8, 0, 23, 0, 22, 0, 59, 0, 0, 0];
        for ms in [999_u16, 1000, 1999, u16::MAX] {
            data[14..16].copy_from_slice(&ms.to_le_bytes());
            assert_eq!(
                read_systemtime(&mut Cursor::new(data)).is_ok(),
                ms == 999,
                "{ms}"
            );
        }
    }

    #[test]
    fn test_date_regular() {
        let data = [227u8, 7, 3, 0, 5, 0, 8, 0, 23, 0, 22, 0, 5, 0, 0, 0];

        let date = read_systemtime(&mut Cursor::new(data)).unwrap();
        let expected_date = Utc.from_utc_datetime(
            &NaiveDate::from_ymd_opt(2019, 3, 8)
                .unwrap()
                .and_hms_nano_opt(23, 22, 5, 0)
                .unwrap(),
        );
        assert_eq!(date, expected_date);
    }

    #[test]
    fn test_date_invalid_month() {
        // No such month.
        let data = [227u8, 7, 255, 0, 5, 0, 8, 0, 23, 0, 22, 0, 5, 0, 0, 0];
        let date_res = read_systemtime(&mut Cursor::new(data));
        assert!(date_res.is_err());
    }

    #[test]
    fn test_date_invalid_time() {
        // No such hour 255.
        let data = [227u8, 7, 3, 0, 5, 0, 8, 0, 255, 0, 22, 0, 5, 0, 0, 0];
        let date_res = read_systemtime(&mut Cursor::new(data));
        assert!(date_res.is_err());
    }

    #[test]
    fn test_date_zero() {
        let data = [0u8; 16];
        let date = read_systemtime(&mut Cursor::new(data)).unwrap();
        assert_eq!(date.year_ce(), (true, 1601));
    }
}
