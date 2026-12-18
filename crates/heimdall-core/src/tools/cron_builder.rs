/*
 * Copyright 2026 Julien Bombled
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

//! Five-field cron expressions as the crontab builder reads, checks, describes and runs
//! them forward, as the C# `CrontabBuilderView` (`Views/Tools/CrontabBuilderView.xaml.cs`)
//! does in its own code: minute, hour, day of the month, month and day of the week, each
//! `*`, a number, a range `a-b`, a step `*/n` or `a/n`, or a list of them.

use std::collections::BTreeSet;

use super::date_time::{self, WallClock};

/// Fields of an expression, as the C#'s 5.
pub const FIELD_COUNT: usize = 5;

/// The field that matches anything.
pub const ANY: &str = "*";

/// The bounds of each field, in order, as the C# `ranges` (`CrontabBuilderView.xaml.cs:285`).
pub const FIELD_RANGES: [(i64, i64); FIELD_COUNT] = [(0, 59), (0, 23), (1, 31), (1, 12), (0, 6)];

/// The bounds of each field as a crontab reads them: the day of the week up to 7, which is
/// Sunday as 0 is, as Vixie cron and the C# `CronScheduleCalculator` take it.
pub const CRONTAB_FIELD_RANGES: [(i64, i64); FIELD_COUNT] =
    [(0, 59), (0, 23), (1, 31), (1, 12), (0, 7)];

/// The day of the month and the day of the week, in the fields.
const DAY_OF_MONTH: usize = 2;
const DAY_OF_WEEK: usize = 4;

/// Runs listed ahead, as the C# `NextRunsCount`.
pub const NEXT_RUNS_COUNT: usize = 5;

/// The most minutes looked at for them, about a year, as the C# `maxIterations`.
const MAX_MINUTES_SCANNED: usize = 525_960;

/// Seconds in a minute, and minutes in an hour.
const SIXTY: i64 = 60;

/// Hours in a day.
const DAY_HOURS: i64 = 24;

/// The English abbreviations of the days, as the invariant culture's `ddd`, Sunday first.
const INVARIANT_DAY_ABBREVIATIONS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];

/// The characters a field may hold, as the C# `IsValidCronField`: digits and these.
const FIELD_SYMBOLS: [char; 4] = ['*', '/', '-', ','];

/// The month names a crontab takes, any case, January first, as Vixie cron and the C#
/// `CronScheduleCalculator.MonthNames`.
const MONTH_NAMES: [&str; 12] = [
    "JAN", "FEB", "MAR", "APR", "MAY", "JUN", "JUL", "AUG", "SEP", "OCT", "NOV", "DEC",
];

/// The day names a crontab takes, any case, Sunday first, as the C# `DayNames`.
const DAY_NAMES: [&str; 7] = ["SUN", "MON", "TUE", "WED", "THU", "FRI", "SAT"];

/// What a field reads besides numbers.
#[derive(Debug, Clone, Copy)]
struct Words {
    /// The names it takes, each standing for the field's lowest value plus its place.
    names: &'static [&'static str],
    /// Whether a range may end on Sunday, written 0 or `SUN`, after its start (`FRI-SUN`):
    /// Sunday then closes the week, as day 7, as the C# reads it.
    sunday_closes: bool,
}

/// A field of numbers only.
const NUMBERS_ONLY: Words = Words {
    names: &[],
    sunday_closes: false,
};

/// What each field of the builder reads: numbers only, as the C# `CrontabBuilderView`.
const BUILDER_WORDS: [Words; FIELD_COUNT] = [NUMBERS_ONLY; FIELD_COUNT];

/// What each field of a crontab reads: the month and the day of the week take their names
/// too, as cron does.
const CRONTAB_WORDS: [Words; FIELD_COUNT] = [
    NUMBERS_ONLY,
    NUMBERS_ONLY,
    NUMBERS_ONLY,
    Words {
        names: &MONTH_NAMES,
        sunday_closes: false,
    },
    Words {
        names: &DAY_NAMES,
        sunday_closes: true,
    },
];

/// What is wrong with a typed expression, as the C# `OnManualInputChanged`
/// (`CrontabBuilderView.xaml.cs:252-312`) checks it in turn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CronProblem {
    /// Not five fields, as `ToolCronValidationFieldCount`.
    FieldCount,
    /// Field `field` (0 to 4) holds a character it may not, as
    /// `ToolCronValidationInvalidField`; `text` is the field.
    InvalidField {
        /// Which field.
        field: usize,
        /// What it holds.
        text: String,
    },
    /// Field `field`'s values are out of its bounds, as `ToolCronValidationOutOfRange`; a
    /// range running backwards, a step of 0 or past the field's largest value included.
    OutOfRange {
        /// Which field.
        field: usize,
    },
    /// Field `field` holds only characters it may, but is not `*`, a number or a range, each
    /// with a step or not, in a list: `1-`, `1/2/3`, `1,,2`. The C# reads such a field as it
    /// can; here it is refused.
    Malformed {
        /// Which field.
        field: usize,
        /// What it holds.
        text: String,
    },
}

/// The fields of `text`, split on spaces, as the C# `TryParseCron`
/// (`CrontabBuilderView.xaml.cs:399-413`): five, each of the characters a field may hold;
/// its ranges unchecked.
#[must_use]
pub fn parse(text: &str) -> Option<[String; FIELD_COUNT]> {
    let parts = split(text);
    if parts.len() != FIELD_COUNT || !parts.iter().all(|part| is_valid_field(part)) {
        return None;
    }
    let mut fields: [String; FIELD_COUNT] = Default::default();
    for (field, part) in fields.iter_mut().zip(parts) {
        part.clone_into(field);
    }
    Some(fields)
}

/// What is wrong with `text`, as the C# checks it while it is typed: its count of fields,
/// then each field's characters, then each field's bounds; `None` when nothing is.
#[must_use]
pub fn validate(text: &str) -> Option<CronProblem> {
    let parts = split(text);
    if parts.len() != FIELD_COUNT {
        return Some(CronProblem::FieldCount);
    }
    if let Some((field, part)) = parts
        .iter()
        .enumerate()
        .find(|(_, part)| !is_valid_field(part))
    {
        return Some(CronProblem::InvalidField {
            field,
            text: (*part).to_owned(),
        });
    }
    check_values(&parts, &FIELD_RANGES, &BUILDER_WORDS)
}

/// [`validate`] as a crontab reads its fields, a day of the week of 7 being Sunday, and
/// the month and the day of the week taking their names (`JAN`, `mon`), as cron does.
#[must_use]
pub fn crontab_validate(text: &str) -> Option<CronProblem> {
    let parts = split(text);
    if parts.len() != FIELD_COUNT {
        return Some(CronProblem::FieldCount);
    }
    if let Some((field, part)) = parts
        .iter()
        .zip(CRONTAB_WORDS)
        .enumerate()
        .find(|(_, (part, words))| !is_valid_crontab_field(part, *words))
        .map(|(field, (part, _))| (field, part))
    {
        return Some(CronProblem::InvalidField {
            field,
            text: (*part).to_owned(),
        });
    }
    check_values(&parts, &CRONTAB_FIELD_RANGES, &CRONTAB_WORDS)
}

/// The first field of `parts` that is malformed, or whose values leave its bounds in
/// `ranges`, each checked before anything is expanded; a name not in `words` is malformed.
fn check_values(
    parts: &[&str],
    ranges: &[(i64, i64); FIELD_COUNT],
    words: &[Words; FIELD_COUNT],
) -> Option<CronProblem> {
    parts
        .iter()
        .zip(ranges.iter().zip(words))
        .enumerate()
        .find_map(
            |(field, (part, ((min, max), words)))| match expand(part, *min, *max, *words) {
                Ok(_) => None,
                Err(FieldError::Syntax) => Some(CronProblem::Malformed {
                    field,
                    text: (*part).to_owned(),
                }),
                Err(FieldError::Range) => Some(CronProblem::OutOfRange { field }),
            },
        )
}

/// `text` split on spaces, empty parts dropped, as .NET's `Split(' ', RemoveEmptyEntries)`.
fn split(text: &str) -> Vec<&str> {
    text.split(' ').filter(|part| !part.is_empty()).collect()
}

/// Whether `field` holds only digits and `* / - ,`, and something, as the C#
/// `IsValidCronField` (`CrontabBuilderView.xaml.cs:415-425`).
fn is_valid_field(field: &str) -> bool {
    !field.is_empty()
        && field
            .chars()
            .all(|c| c.is_ascii_digit() || FIELD_SYMBOLS.contains(&c))
}

/// [`is_valid_field`], letters too in a field that takes names; which names is checked as
/// the field is expanded.
fn is_valid_crontab_field(field: &str, words: Words) -> bool {
    !field.is_empty()
        && field.chars().all(|c| {
            c.is_ascii_digit()
                || FIELD_SYMBOLS.contains(&c)
                || (!words.names.is_empty() && c.is_ascii_alphabetic())
        })
}

/// `text` as .NET's `int.TryParse` reads it here: digits only, as the field holds no sign
/// nor space.
fn number(text: &str) -> Option<i64> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse::<i32>().ok().map(i64::from)
}

/// Why a field cannot be expanded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FieldError {
    /// It is not `*`, a number or a range, each with a step or not, in a list.
    Syntax,
    /// A value, a range or a step leaves the field's bounds, or a range runs backwards.
    Range,
}

/// A value of a field: digits only. A number too large for any field reads as the largest,
/// so its bounds refuse it.
fn value(text: &str) -> Result<i64, FieldError> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(FieldError::Syntax);
    }
    Ok(text.parse::<i64>().unwrap_or(i64::MAX))
}

/// A value of a field that takes `words`: a number, or one of its names in any case, which
/// stands for `min` plus its place.
fn named_value(text: &str, words: Words, min: i64) -> Result<i64, FieldError> {
    if let Some(place) = words
        .names
        .iter()
        .position(|name| name.eq_ignore_ascii_case(text))
    {
        return i64::try_from(place)
            .map(|place| min + place)
            .map_err(|_| FieldError::Syntax);
    }
    value(text)
}

/// The values `field` matches between `min` and `max`, as the C# `ExpandField`
/// (`CrontabBuilderView.xaml.cs:518-562`) reads it, without its leniencies: each part of the
/// list is `*`, a number or a range `a-b`, with a step `/n` or not; `a/n` runs from `a` to
/// the field's end, as the C#. Every bound is checked before a value is expanded, so
/// `0-2147483647` is refused, not counted out; a malformed part is refused, never read as
/// the field's start as the C# does with `10-20/5`; a step is 1 to the field's largest
/// value. A value may be one of the names of `words`, as the C# `CronScheduleCalculator`.
fn expand(field: &str, min: i64, max: i64, words: Words) -> Result<BTreeSet<i64>, FieldError> {
    let mut values = BTreeSet::new();
    for part in field.split(',') {
        let (base, step) = match part.split_once('/') {
            Some((base, step)) => (base, Some(value(step)?)),
            None => (part, None),
        };
        let (start, end) = if base == ANY {
            (min, max)
        } else if let Some((first, last)) = base.split_once('-') {
            let (start, end) = (
                named_value(first, words, min)?,
                named_value(last, words, min)?,
            );
            // `FRI-SUN`: Sunday closes the week, as 7, where the field takes 7.
            if words.sunday_closes && end == min && start > end && max >= SUNDAY_AS_SEVEN {
                (start, SUNDAY_AS_SEVEN)
            } else {
                (start, end)
            }
        } else {
            let single = named_value(base, words, min)?;
            (single, if step.is_some() { max } else { single })
        };
        if start < min || end > max || start > end {
            return Err(FieldError::Range);
        }
        let step = step.unwrap_or(1);
        if step < 1 || step > max {
            return Err(FieldError::Range);
        }
        let step = usize::try_from(step).map_err(|_| FieldError::Range)?;
        values.extend((start..=end).step_by(step));
    }
    Ok(values)
}

/// A date and time to the minute, on this computer's wall clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Minute {
    /// Minutes since 1970-01-01T00:00 of the wall clock.
    minutes: i64,
}

impl Minute {
    /// The minute of `clock`, its seconds dropped.
    #[must_use]
    pub fn of(clock: &WallClock) -> Self {
        let days = date_time::days_from_civil(clock.year, clock.month, clock.day);
        Self {
            minutes: days * DAY_HOURS * SIXTY
                + i64::from(clock.hour) * SIXTY
                + i64::from(clock.minute),
        }
    }

    /// What the wall clock shows at it.
    fn clock(self) -> WallClock {
        date_time::Instant::from_unix_seconds(self.minutes * SIXTY).wall_clock(0)
    }
}

/// The next `count` minutes after `now` that `fields` match, as the C# `CalculateNextRuns`
/// (`CrontabBuilderView.xaml.cs:475-516`): from the minute after now, each minute tried in
/// turn for about a year, a minute matching when its month, day, hour and minute all do, its
/// day by the day of the month or of the week as cron reads them; each written
/// `2026-10-09 14:05 (Fri)`, as the invariant culture's `yyyy-MM-dd HH:mm (ddd)`. None when
/// a field is malformed or out of its bounds.
#[must_use]
pub fn next_runs(fields: &[String; FIELD_COUNT], now: Minute, count: usize) -> Vec<String> {
    runs(fields, now, count, false)
}

/// [`next_runs`] as a crontab reads its day of the week, as the cron job manager's C#
/// `CronScheduleCalculator` (`Heimdall.Core/CronJob/CronScheduleCalculator.cs:85-142`) does:
/// 7 is Sunday, as 0 is.
#[must_use]
pub fn crontab_next_runs(fields: &[String; FIELD_COUNT], now: Minute, count: usize) -> Vec<String> {
    runs(fields, now, count, true)
}

/// The day of the week a crontab may write Sunday as, besides 0.
const SUNDAY_AS_SEVEN: i64 = 7;

/// The next `count` minutes after `now` that `fields` match; with `sunday_seven`, read as a
/// crontab: a day of the week of 7 matches Sunday, and months and days take their names.
fn runs(
    fields: &[String; FIELD_COUNT],
    now: Minute,
    count: usize,
    sunday_seven: bool,
) -> Vec<String> {
    let (ranges, words) = if sunday_seven {
        (CRONTAB_FIELD_RANGES, CRONTAB_WORDS)
    } else {
        (FIELD_RANGES, BUILDER_WORDS)
    };
    let expanded: Result<Vec<BTreeSet<i64>>, FieldError> = fields
        .iter()
        .zip(ranges.into_iter().zip(words))
        .map(|(field, ((min, max), words))| expand(field, min, max, words))
        .collect();
    let Ok(mut sets) = expanded else {
        return Vec::new();
    };
    if sunday_seven && sets[DAY_OF_WEEK].remove(&SUNDAY_AS_SEVEN) {
        sets[DAY_OF_WEEK].insert(0);
    }
    // When both days are restricted, a day matching either runs, as Vixie cron reads them
    // (`0 9 1 * 1`: every 1st and every Monday); a field starting with `*` counts as
    // unrestricted, as there and in the C# `CronScheduleCalculator`.
    let either_day =
        !fields[DAY_OF_MONTH].starts_with(ANY) && !fields[DAY_OF_WEEK].starts_with(ANY);
    let mut runs = Vec::new();
    for minute in (now.minutes + 1..).take(MAX_MINUTES_SCANNED) {
        if runs.len() >= count {
            break;
        }
        let clock = Minute { minutes: minute }.clock();
        let month_day = sets[DAY_OF_MONTH].contains(&i64::from(clock.day));
        let week_day = sets[DAY_OF_WEEK].contains(&i64::from(clock.weekday));
        let day = if either_day {
            month_day || week_day
        } else {
            month_day && week_day
        };
        let matches = day
            && sets[3].contains(&i64::from(clock.month))
            && sets[1].contains(&i64::from(clock.hour))
            && sets[0].contains(&i64::from(clock.minute));
        if matches {
            runs.push(format!(
                "{:04}-{:02}-{:02} {:02}:{:02} ({})",
                clock.year,
                clock.month,
                clock.day,
                clock.hour,
                clock.minute,
                INVARIANT_DAY_ABBREVIATIONS
                    .get(usize::try_from(clock.weekday).unwrap_or(0))
                    .copied()
                    .unwrap_or_default()
            ));
        }
    }
    runs
}

/// What an expression does, as the C# `DescribeCron` (`CrontabBuilderView.xaml.cs:427-465`)
/// recognises it: its window writes each in its language.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Description {
    /// `* * * * *`.
    EveryMinute,
    /// `0 * * * *`.
    EveryHour,
    /// `0 0 * * *`.
    EveryDay,
    /// `*/n * * * *`: every `.0` minutes, as written.
    EveryNMinutes(String),
    /// A minute and an hour every day; the time as `HH:mm`.
    DailyAt(String),
    /// A minute and an hour on a day of the week: that day (0 to 6) when it is one number,
    /// else the field as written; the time.
    WeeklyAt(WeekDay, String),
    /// A minute and an hour on a day of the month; the day and the time.
    MonthlyAt(i64, String),
    /// Anything else: the fields joined by spaces.
    Custom(String),
}

/// The day of a weekly description.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WeekDay {
    /// A day, Sunday being 0.
    Day(usize),
    /// A field that is not one day, as written.
    Field(String),
}

/// Whether a step text is the number 1 (digits only, leading zeros allowed, as `NumberStyles.None`).
fn is_single_step(interval: &str) -> bool {
    !interval.is_empty()
        && interval.bytes().all(|byte| byte.is_ascii_digit())
        && interval.parse::<u64>().is_ok_and(|minutes| minutes == 1)
}

/// What `fields` do.
#[must_use]
pub fn describe(fields: &[String; FIELD_COUNT]) -> Description {
    let [minute, hour, dom, month, dow] = fields.each_ref().map(String::as_str);
    let rest_any = dom == ANY && month == ANY;
    if minute == ANY && hour == ANY && rest_any && dow == ANY {
        return Description::EveryMinute;
    }
    if minute == "0" && hour == ANY && rest_any && dow == ANY {
        return Description::EveryHour;
    }
    if minute == "0" && hour == "0" && rest_any && dow == ANY {
        return Description::EveryDay;
    }
    if let Some(interval) = minute.strip_prefix("*/")
        && hour == ANY
        && rest_any
        && dow == ANY
    {
        // C# 8015c058: a `*/1` minute field reads as every minute, like the screen words it.
        if is_single_step(interval) {
            return Description::EveryMinute;
        }
        return Description::EveryNMinutes(interval.to_owned());
    }
    if let (Some(m), Some(h)) = (number(minute), number(hour)) {
        let time = format!("{h:02}:{m:02}");
        if rest_any && dow == ANY {
            return Description::DailyAt(time);
        }
        if rest_any {
            let day = number(dow)
                .and_then(|day| usize::try_from(day).ok())
                .filter(|day| *day < INVARIANT_DAY_ABBREVIATIONS.len())
                .map_or_else(|| WeekDay::Field(dow.to_owned()), WeekDay::Day);
            return Description::WeeklyAt(day, time);
        }
        if let Some(day) = number(dom)
            && month == ANY
            && dow == ANY
        {
            return Description::MonthlyAt(day, time);
        }
    }
    Description::Custom(fields.join(" "))
}

/// The expression the five selectors make, as the C# `UpdateFromSelectors`.
#[must_use]
pub fn join(fields: &[String; FIELD_COUNT]) -> String {
    fields.join(" ")
}
