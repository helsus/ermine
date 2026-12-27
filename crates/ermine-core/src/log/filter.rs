//! Level directives: `info,ermine_net::firewall=debug`. A target matches its own name and
//! every `::` path below it; the longest matching rule wins. The bare level reaches other
//! crates' targets (h2) only up to info; a rule naming them goes further.
use std::fmt;

use tracing::level_filters::LevelFilter;

const MAX_RULES: usize = 32;
const MAX_SPEC: usize = 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Directives {
    default: LevelFilter,
    // Longest target first.
    rules: Vec<(String, LevelFilter)>,
}

fn level(name: &str) -> Option<LevelFilter> {
    Some(match name.to_ascii_lowercase().as_str() {
        "off" => LevelFilter::OFF,
        "error" => LevelFilter::ERROR,
        "warn" | "warning" => LevelFilter::WARN,
        "info" => LevelFilter::INFO,
        "debug" => LevelFilter::DEBUG,
        "trace" => LevelFilter::TRACE,
        _ => return None,
    })
}

fn name(level: LevelFilter) -> &'static str {
    match level.into_level() {
        None => "off",
        Some(tracing::Level::ERROR) => "error",
        Some(tracing::Level::WARN) => "warn",
        Some(tracing::Level::INFO) => "info",
        Some(tracing::Level::DEBUG) => "debug",
        Some(_) => "trace",
    }
}

pub fn matches(target: &str, prefix: &str) -> bool {
    target
        .strip_prefix(prefix)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with("::"))
}

impl Directives {
    pub const fn new() -> Self {
        Self {
            default: LevelFilter::INFO,
            rules: Vec::new(),
        }
    }

    pub fn parse(spec: &str) -> Result<Self, String> {
        let mut out = Self::new();
        out.extend(spec)?;
        Ok(out)
    }

    pub fn extend(&mut self, spec: &str) -> Result<(), String> {
        if spec.len() > MAX_SPEC {
            return Err(format!("log directives longer than {MAX_SPEC} bytes"));
        }
        let unknown = |l: &str| {
            format!("unknown log level {l:?}; use off, error, warn, info, debug or trace")
        };
        for part in spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            match part.split_once('=') {
                None => self.default = level(part).ok_or_else(|| unknown(part))?,
                Some((target, l)) => {
                    let target = target.trim();
                    let valid = !target.is_empty()
                        && target
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b':');
                    if !valid {
                        return Err(format!("invalid log target {target:?}"));
                    }
                    let l = level(l.trim()).ok_or_else(|| unknown(l.trim()))?;
                    self.set(target, l)?;
                }
            }
        }
        Ok(())
    }

    fn set(&mut self, target: &str, level: LevelFilter) -> Result<(), String> {
        if let Some(rule) = self.rules.iter_mut().find(|(t, _)| t == target) {
            rule.1 = level;
            return Ok(());
        }
        if self.rules.len() >= MAX_RULES {
            return Err(format!("more than {MAX_RULES} log targets"));
        }
        self.rules.push((target.to_owned(), level));
        self.rules
            .sort_by(|a, b| b.0.len().cmp(&a.0.len()).then(a.0.cmp(&b.0)));
        Ok(())
    }

    pub fn level_for(&self, target: &str) -> LevelFilter {
        match self.rules.iter().find(|(t, _)| matches(target, t)) {
            Some(&(_, level)) => level,
            None if target.starts_with("ermine") => self.default,
            None => self.default.min(LevelFilter::INFO),
        }
    }

    pub fn enabled(&self, target: &str, level: tracing::Level) -> bool {
        level <= self.level_for(target)
    }

    pub fn max(&self) -> LevelFilter {
        self.rules
            .iter()
            .map(|&(_, l)| l)
            .fold(self.default, std::cmp::max)
    }
}

impl fmt::Display for Directives {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(name(self.default))?;
        let mut rules: Vec<_> = self.rules.iter().collect();
        rules.sort();
        for (target, level) in rules {
            write!(f, ",{target}={}", name(*level))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tracing::Level;

    #[test]
    fn directives_parse_and_match_by_prefix() {
        let d = Directives::parse("warn, ermine_net=info,ermine_net::firewall=debug").unwrap();
        assert!(d.enabled("ermine_net::firewall::iptables", Level::DEBUG));
        assert!(d.enabled("ermine_net::firewall", Level::DEBUG));
        assert!(!d.enabled("ermine_net::routing", Level::DEBUG));
        assert!(d.enabled("ermine_net::routing", Level::INFO));
        assert!(d.enabled("ermine_net", Level::INFO));
        assert!(!d.enabled("ermine_netx", Level::INFO));
        assert!(!d.enabled("ermine_core", Level::INFO));
        assert!(d.enabled("ermine_core", Level::WARN));
        assert_eq!(d.max(), LevelFilter::DEBUG);
        assert_eq!(
            d.to_string(),
            "warn,ermine_net=info,ermine_net::firewall=debug"
        );
        assert_eq!(Directives::parse(&d.to_string()), Ok(d));
        let d = Directives::parse("debug").unwrap();
        assert!(d.enabled("ermine", Level::DEBUG));
        assert!(!d.enabled("h2::proto", Level::DEBUG));
        assert!(d.enabled("h2::proto", Level::INFO));
        let d = Directives::parse("debug,h2=debug").unwrap();
        assert!(d.enabled("h2::proto", Level::DEBUG));
    }

    #[test]
    fn later_entries_win_and_bad_input_is_refused() {
        let d = Directives::parse("debug,x=trace,info,x=off").unwrap();
        assert_eq!(d.to_string(), "info,x=off");
        assert!(!d.enabled("x::y", Level::ERROR));
        assert_eq!(Directives::parse("").unwrap().to_string(), "info");
        assert!(Directives::parse("loud").is_err());
        assert!(Directives::parse("x=loud").is_err());
        assert!(Directives::parse("=debug").is_err());
        assert!(Directives::parse("a b=debug").is_err());
        assert!(Directives::parse(&"x".repeat(MAX_SPEC + 1)).is_err());
        let many: Vec<String> = (0..=MAX_RULES).map(|n| format!("t{n}=debug")).collect();
        assert!(Directives::parse(&many.join(",")).is_err());
    }
}
