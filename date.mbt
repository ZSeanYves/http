///|
let months : ReadOnlyArray[String] = [
  "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
]

///|
let weekdays : ReadOnlyArray[String] = [
  "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat",
]

///|
let long_weekdays : ReadOnlyArray[String] = [
  "Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday",
]

///|
/// Number of days since the Unix epoch at the start of a Gregorian year.
fn jan1(year : Int32) -> Int32 {
  let y = year - 1
  365 * y + y / 4 - y / 100 + y / 400 - 719162
}

///|
fn month_days(y : Int32, m : Int32) -> Int32 {
  match m {
    1 if y % 4 == 0 && (y % 100 != 0 || y % 400 == 0) => 29
    1 => 28
    3 | 5 | 8 | 10 => 30
    _ => 31
  }
}

///|
fn year_at(day : Int32) -> Int32 {
  let mut year = 1970 + (day.to_int64() * 400 / 146097).to_int()
  if jan1(year) > day {
    year -= 1
  }
  if jan1(year + 1) <= day {
    year += 1
  }
  year
}

///|
fn epoch_day(seconds : Int64) -> Int32 {
  let d = (seconds / 86400).to_int()
  if seconds % 86400 < 0 {
    d - 1
  } else {
    d
  }
}

///|
fn weekday(day : Int32) -> Int32 {
  ((day + 4) % 7 + 7) % 7
}

///|
fn two(n : Int32) -> String {
  n.to_string().pad_start(2, '0')
}

///|
/// Format an IMF-fixdate in GMT. Times are Unix seconds, years 1601 to 9999.
pub fn format_date(seconds : Int64) -> String raise HttpError {
  guard seconds >= -11644473600L && seconds < 253402300800L else {
    raise Invalid("HTTP date range")
  }
  let day = epoch_day(seconds)
  let t = (seconds - day.to_int64() * 86400).to_int()
  let year = year_at(day)
  let mut offset = day - jan1(year)
  let mut month = 0
  while offset >= month_days(year, month) {
    offset -= month_days(year, month)
    month += 1
  }
  "\{weekdays[weekday(day)]}, \{two(offset+1)} \{months[month]} \{year} \{two(t/3600)}:\{two(t/60%60)}:\{two(t%60)} GMT"
}

///|
fn date_number(s : StringView) -> Int32 {
  let mut n = 0
  for i in 0..<s.length() {
    if s[i] < '0' || s[i] > '9' {
      return -1
    }
    n = n * 10 + s[i].to_int() - 48
  }
  n
}

///|
/// Accept IMF-fixdate and the two obsolete formats required by RFC 9110.
/// The reference time resolves rolling two-digit years in RFC 850 dates.
pub fn parse_date(text : StringView, now_s~ : Int64) -> Int64? {
  let (name, day, month, year, time, legacy) = if text.length() == 29 &&
    text[3:5] == ", " &&
    text[7] == ' ' &&
    text[11] == ' ' &&
    text[16] == ' ' &&
    text[25:] == " GMT" {
    (
      text[:3],
      date_number(text[5:7]),
      text[8:11],
      date_number(text[12:16]),
      text[17:25],
      false,
    )
  } else if text.length() == 24 &&
    text[3] == ' ' &&
    text[7] == ' ' &&
    text[10] == ' ' &&
    text[19] == ' ' {
    let d = if text[8] == ' ' { text[9:10] } else { text[8:10] }
    (
      text[:3],
      date_number(d),
      text[4:7],
      date_number(text[20:]),
      text[11:19],
      false,
    )
  } else if text.length() <= 33 &&
    text.split_once(", ") is Some((name, rest)) &&
    rest.length() == 22 &&
    rest[2] == '-' &&
    rest[6] == '-' &&
    rest[9] == ' ' &&
    rest[18:] == " GMT" {
    let yy = date_number(rest[7:9])
    if yy < 0 {
      return None
    }
    let this_year = year_at(
      epoch_day(now_s.max(-11644473600L).min(253402300799L)),
    )
    let y = (this_year + 50 - yy) / 100 * 100 + yy
    (name, date_number(rest[:2]), rest[3:6], y, rest[10:18], true)
  } else {
    return None
  }
  guard year >= 1601 && year <= 9999 && time[2] == ':' && time[5] == ':' else {
    return None
  }
  let hours = date_number(time[:2])
  let minutes = date_number(time[3:5])
  let secs = date_number(time[6:])
  guard hours >= 0 &&
    hours < 24 &&
    minutes >= 0 &&
    minutes < 60 &&
    secs >= 0 &&
    secs <= 60 else {
    return None
  }
  let mut index = 0
  let mut days = jan1(year) + day - 1
  while index < 12 && months[index][:] != month {
    days += month_days(year, index)
    index += 1
  }
  if index == 12 || day <= 0 || day > month_days(year, index) {
    return None
  }
  let names = if legacy { long_weekdays } else { weekdays }
  if names[weekday(days)][:] != name {
    return None
  }
  Some(
    days.to_int64() * 86400 + (hours * 3600 + minutes * 60 + secs).to_int64(),
  )
}
