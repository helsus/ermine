//! `/proc/PID/stat`, to recognize a process whose PID may be reused.
use std::fs;

fn stat(pid: impl std::fmt::Display) -> Option<String> {
    fs::read_to_string(format!("/proc/{pid}/stat")).ok()
}

/// The start time of `pid` in clock ticks after boot.
pub fn start_time(pid: impl std::fmt::Display) -> Option<u64> {
    stat_fields(&stat(pid)?).nth(19)?.parse().ok()
}

/// The fields of a stat line after the comm, which can itself contain spaces and parentheses.
pub fn stat_fields(stat: &str) -> std::str::SplitWhitespace<'_> {
    stat.rsplit_once(')')
        .map_or("", |(_, rest)| rest)
        .split_whitespace()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stat_fields_survive_a_hostile_comm() {
        let stat = "7 (a) b) c) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 777 20";
        assert_eq!(stat_fields(stat).next(), Some("S"));
        assert_eq!(stat_fields(stat).nth(19), Some("777"));
    }
}
