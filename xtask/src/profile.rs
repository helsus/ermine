//! `profile symbolize BINARY DUMP [TOP]`: reads an `ERMINE_PROFILE_OUT` dump of a binary built with
//! `ERMINE_PROFILE=profiling just build mipsel --features profiling`.
use std::collections::HashMap;
use std::hash::Hash;
use std::path::Path;

use regex::Regex;

use crate::util::{Result, Run as _, bail, cmd, find, matches, which};

/// LLVM's tool when installed: it reads every target.
fn tool(name: &str) -> String {
    let llvm = format!("llvm-{name}");
    if which(&llvm) { llvm } else { name.to_owned() }
}

/// Function addresses and names, sorted.
struct Symbols(Vec<(u64, String)>);

impl Symbols {
    fn load(file: &Path) -> Result<Self> {
        let names = cmd!(tool("nm"), "-C", "--defined-only", file).text()?;
        let line = Regex::new(r"(?m)^([0-9a-fA-F]+) [tTwWiI] (.*?)(::h[0-9a-f]{16})?(@.*)?$")?;
        let mut symbols = Vec::new();
        for m in line.captures_iter(&names) {
            let address = u64::from_str_radix(&m[1], 16)?;
            symbols.push((address, m[2].to_owned()));
        }
        symbols.sort();
        Ok(Self(symbols))
    }

    /// The symbol at or below an address.
    fn name(&self, address: u64) -> &str {
        let after = self.0.partition_point(|s| s.0 <= address);
        let symbol = after.checked_sub(1).and_then(|i| self.0.get(i));
        symbol.map_or("?", |s| &s.1)
    }
}

/// Largest count first.
fn sorted<K: Hash + Eq + Ord, V: Copy + Ord>(counts: &HashMap<K, V>) -> Vec<(&K, V)> {
    let mut list: Vec<_> = counts.iter().map(|(k, v)| (k, *v)).collect();
    list.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    list
}

#[allow(clippy::cast_precision_loss)]
fn percent(part: i64, whole: i64) -> f64 {
    100.0 * part as f64 / whole.max(1) as f64
}

type Counts = HashMap<String, i64>;

fn table(counts: &Counts, total: i64, top: usize, width: usize) {
    for (name, n) in sorted(counts).into_iter().take(top) {
        println!("  {:>5.1}% {n:>7}  {name:.width$}", percent(n, total));
    }
}

fn symbolize(binary: &Path, dump: &Path, top: usize) -> Result {
    let header = cmd!(tool("readelf"), "-h", binary).text()?;
    // A position-independent binary moves; the first map line says where to.
    let moves = matches("Type:.*DYN", &header);
    let symbols = Symbols::load(binary)?;
    let dump = std::fs::read_to_string(dump)?;
    let mut base = 0;
    if moves && let Some(start) = find("(?m)^# map ([0-9a-f]+)-", &dump) {
        base = u64::from_str_radix(&start, 16)?;
    }
    let names: HashMap<_, _> = Regex::new(r"(?m)^# thread (\d+) (.*)$")?
        .captures_iter(&dump)
        .map(|m| (m[1].to_owned(), m[2].to_owned()))
        .collect();
    let name = |address: u64| symbols.name(address.wrapping_sub(base));
    let caller = |address: u64| if address == 0 { "?" } else { name(address) };

    // Samples by function and by call chain for each thread.
    let mut threads: HashMap<String, (Counts, Counts)> = HashMap::new();
    let (mut all, mut per_thread) = (Counts::new(), Counts::new());
    let sample = Regex::new(r"(?m)^([0-9a-f]+) ([0-9a-f]+) ([0-9a-f]+) (\d+) (\d+)")?;
    for m in sample.captures_iter(&dump) {
        let hex = |i: usize| u64::from_str_radix(&m[i], 16);
        let (function, n, thread) = (name(hex(1)?), m[4].parse::<i64>()?, &m[5]);
        let thread_name = names.get(thread).map_or("?", String::as_str);
        let thread = format!("{thread_name}:{thread}");
        let leaf = match function {
            // musl's system call wrapper: the first argument is the call.
            "sccp" => format!("sccp(a0={})", hex(3)?),
            _ => function.to_owned(),
        };
        let chain = format!("{leaf} <- {}", caller(hex(2)?));
        let (functions, chains) = threads.entry(thread.clone()).or_default();
        *functions.entry(function.to_owned()).or_default() += n;
        *chains.entry(chain).or_default() += n;
        *all.entry(function.to_owned()).or_default() += n;
        *per_thread.entry(thread).or_default() += n;
    }
    let total: i64 = all.values().sum();
    let lost = find(r"(?m)^# lost (\d+)", &dump).unwrap_or_else(|| "0".into());
    println!("total samples {total}  lost {lost}\n\nper thread");
    for (thread, n) in sorted(&per_thread) {
        println!("  {thread:<24} {n:>8} {:>5.1}%", percent(n, total));
    }
    println!("\nall threads, top {top}");
    table(&all, total, top, 90);
    for (thread, n) in sorted(&per_thread) {
        if n * 20 < total {
            continue;
        }
        let (functions, chains) = &threads[thread];
        let share = percent(n, total);
        println!("\nthread {thread} ({share:.1}% of samples), top {top}");
        table(functions, n, top, 90);
        println!("\n  function <- caller");
        table(chains, n, top, 150);
    }
    Ok(())
}

pub(crate) fn run(args: &[String]) -> Result {
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    match *args {
        ["symbolize", binary, dump] => symbolize(binary.as_ref(), dump.as_ref(), 25),
        ["symbolize", binary, dump, top] => symbolize(binary.as_ref(), dump.as_ref(), top.parse()?),
        _ => bail!("usage: profile symbolize BINARY DUMP [TOP]"),
    }
}
