//! Markdown tables of a benchmark's JSON lines.
use std::fmt::Write as _;

use serde_json::Value;

use crate::util::{Result, ensure};

fn float(value: &Value) -> f64 {
    value.as_f64().unwrap_or(0.0)
}

fn sorted(values: &[f64]) -> Vec<f64> {
    let mut values: Vec<_> = values.iter().copied().filter(|v| v.is_finite()).collect();
    values.sort_by(f64::total_cmp);
    values
}

/// NaN without values.
fn quantile(values: &[f64], q: f64) -> f64 {
    let values = sorted(values);
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss
    )]
    let at = (q * values.len() as f64) as usize;
    let last = values.len().saturating_sub(1);
    values.get(at.min(last)).copied().unwrap_or(f64::NAN)
}

fn median(values: &[f64]) -> f64 {
    let values = sorted(values);
    let middle = values.len() / 2;
    match values.len() {
        0 => f64::NAN,
        n if n % 2 == 0 => f64::midpoint(values[middle - 1], values[middle]),
        _ => values[middle],
    }
}

fn round_trips(rows: &[&Value], key: &str) -> Vec<f64> {
    let lists = rows.iter().filter_map(|r| r[key].as_array());
    lists.flatten().map(float).collect()
}

fn quantiles(values: &[f64]) -> String {
    [0.5, 0.99, 0.999]
        .map(|q| format!("{:.3}", quantile(values, q)))
        .join("/")
}

/// The change of a counter, or of the sum of a histogram's part from bin FROM.
fn delta(row: &Value, side: &str, key: &str, from: usize) -> f64 {
    let total = |stats: &Value| {
        let value = &stats[key];
        let bins = value
            .as_array()
            .map(|b| b.iter().skip(from).map(float).sum());
        bins.unwrap_or_else(|| float(value))
    };
    total(&row[format!("stats_{side}")]) - total(&row[format!("stats_before_{side}")])
}

/// Received bytes or bits per second, both directions.
fn received(row: &Value, what: &str) -> f64 {
    let end = &row["iperf"];
    let sum = end.get("sum_received").unwrap_or(&end["sum"]);
    let lost = if row["test"] == "udp" {
        float(&end["sum"]["lost_percent"])
    } else {
        0.0
    };
    let one_way = float(&sum[what]) * (1.0 - lost / 100.0);
    one_way + float(&end["sum_received_bidir_reverse"][what])
}

fn table(out: &mut String, title: &str, columns: &[&str], rows: &[Vec<String>]) -> Result {
    writeln!(out, "\n{title}\n\n| {} |", columns.join(" | "))?;
    writeln!(out, "| --- | ---{}|", " | ---:".repeat(columns.len() - 2))?;
    for row in rows {
        writeln!(out, "| {} |", row.join(" | ").replace("NaN", "-"))?;
    }
    Ok(())
}

pub(crate) fn report(text: &str) -> Result<String> {
    let lines = text.lines().filter(|l| !l.is_empty());
    let rows = lines
        .map(serde_json::from_str)
        .collect::<std::result::Result<Vec<Value>, _>>()?;
    let text = |row: &Value, key: &str| row[key].as_str().unwrap_or_default().to_owned();
    let mut out = String::new();
    let (metadata, rows): (Vec<_>, Vec<_>) = rows.iter().partition(|r| r["test"] == "metadata");
    ensure!(!rows.is_empty(), "no results");
    let first = metadata.first().ok_or("no metadata")?;
    let dirty = if first["dirty"] == true {
        ", dirty"
    } else {
        ""
    };
    writeln!(
        out,
        "Commit {}{dirty}, inner MTU {}",
        text(first, "git"),
        text(first, "mtu")
    )?;

    let mut buffers = Vec::new();
    for row in metadata.iter().filter(|r| r["round"] == 1) {
        let keys = [
            "impl",
            "pin_tools",
            "affinity_a",
            "affinity_b",
            "socket_buffers_a",
            "socket_buffers_b",
        ];
        buffers.push(keys.map(|k| text(row, k)).to_vec());
    }
    let columns = [
        "Client",
        "Tool CPUs",
        "CPUs A",
        "CPUs B",
        "Socket rb/tb A",
        "Socket rb/tb B",
    ];
    table(&mut out, "Setup", &columns, &buffers)?;

    let mut groups: Vec<(String, String, Vec<&Value>)> = Vec::new();
    for row in rows {
        let (client, scenario) = (text(row, "impl"), text(row, "scenario"));
        match groups.iter_mut().find(|g| g.0 == client && g.1 == scenario) {
            Some(group) => group.2.push(row),
            None => groups.push((client, scenario, vec![row])),
        }
    }
    let (mut speed, mut memory, mut counters) = (Vec::new(), Vec::new(), Vec::new());
    for (client, scenario, rows) in &groups {
        let over = |f: &dyn Fn(&Value) -> f64| rows.iter().map(|r| f(r)).collect::<Vec<_>>();
        let name = || vec![client.clone(), scenario.clone()];

        let rates = if scenario == "churn" {
            over(&|r| float(&r["iperf"]["connections_per_second"]))
        } else {
            over(&|r| received(r, "bits_per_second") / 1e9)
        };
        let cost = over(&|r| {
            let used = float(&r["cpu_a"]) + float(&r["cpu_b"]);
            if used > 0.0 {
                used / float(&r["clk"]) / (received(r, "bytes") / 1e9)
            } else {
                f64::NAN
            }
        });
        let retransmits = over(&|r| {
            let end = &r["iperf"];
            let sums = ["sum_sent", "sum_sent_bidir_reverse"];
            sums.iter().map(|s| float(&end[s]["retransmits"])).sum()
        });
        let packets = over(&|r| {
            let sum = &r["iperf"]["sum"];
            (float(&sum["packets"]) - float(&sum["lost_packets"])) / float(&sum["seconds"])
        });
        // A failed reading is not zero.
        let drops = |side: &str| {
            median(&over(&|r| {
                r[format!("tun_tx_dropped_{side}")]
                    .as_f64()
                    .unwrap_or(f64::NAN)
            }))
        };
        let (low, high) = (quantile(&rates, 0.0), quantile(&rates, 1.0));
        speed.push(
            [
                name(),
                vec![
                    rows.len().to_string(),
                    format!("{:.3}/{low:.3}/{high:.3}", median(&rates)),
                    format!("{:.0}", median(&packets)),
                    format!("{:.2}", median(&cost)),
                    quantiles(&round_trips(&rows[..1], "rtt_idle")),
                    quantiles(&round_trips(rows, "rtt_load")),
                    format!("{:.0}", median(&retransmits)),
                    format!("{:.0}/{:.0}", drops("a"), drops("b")),
                ],
            ]
            .concat(),
        );

        let pair = |key: &str, unit: f64| {
            let side = |side| median(&over(&|r| float(&r[format!("{key}_{side}")]))) / unit;
            format!("{:.1}/{:.1}", side("a"), side("b"))
        };
        let kib = [
            "rss_start_kib",
            "rss_peak_kib",
            "hwm_kib",
            "pss_kib",
            "private_dirty_kib",
        ];
        let kib = kib.map(|key| pair(key, 1024.0)).to_vec();
        memory.push([name(), kib, vec![pair("threads", 1.0)]].concat());

        for side in ["a", "b"].into_iter().filter(|_| client == "ermine") {
            let sum = |key: &str| median(&over(&|r| delta(r, side, key, 0)));
            let per = |key: &str, count: &dyn Fn(&Value) -> f64, unit: f64| {
                median(&over(&|r| {
                    delta(r, side, key, 0) / count(r).max(1.0) / unit
                }))
            };
            // Groups of 32 packets and more.
            let large = |key: &str| {
                median(&over(&|r| {
                    100.0 * delta(r, side, key, 6) / delta(r, side, key, 0).max(1.0)
                }))
            };
            let calls = |r: &Value| {
                delta(r, side, "udp_recv_calls", 0) - delta(r, side, "udp_recv_empty", 0)
            };
            let batches = |r: &Value| delta(r, side, "crypto_batches", 0);
            let mut cells = vec![side.to_uppercase()];
            cells.extend(DROPS.map(|key| format!("{:.0}", sum(key))));
            cells.extend([
                format!("{:.1}", per("udp_received", &calls, 1.0)),
                format!(
                    "{:.1}/{:.1}",
                    large("udp_gso_segments"),
                    large("udp_gro_segments")
                ),
                format!("{:.1}", per("queue_total_ns", &batches, 1000.0)),
                format!("{:.1}", per("crypto_ns", &batches, 1000.0)),
            ]);
            counters.push([name(), cells].concat());
        }
    }
    let columns = [
        "Client",
        "Scenario",
        "N",
        "Gbit/s (churn: conn/s) median/min/max",
        "UDP packets/s",
        "CPU s/GB, A+B",
        "RTT idle p50/p99/p999 ms",
        "RTT load p50/p99/p999 ms",
        "Retransmits",
        "TUN queue drops A/B",
    ];
    table(&mut out, "Speed", &columns, &speed)?;
    let columns = [
        "Client",
        "Scenario",
        "RSS start",
        "RSS peak",
        "RSS high water",
        "PSS",
        "Private dirty",
        "Threads",
    ];
    table(&mut out, "Memory of A/B, MiB", &columns, &memory)?;
    if !counters.is_empty() {
        let mut columns = vec!["Client", "Scenario", "Node"];
        columns.extend(DROPS);
        columns.extend([
            "packets per receive",
            "GSO/GRO groups of 32+ %",
            "crypto queue us",
            "crypto run us",
        ]);
        table(
            &mut out,
            "Counters of ermine, median change per repetition",
            &columns,
            &counters,
        )?;
    }
    Ok(out)
}

const DROPS: [&str; 14] = [
    "udp_kernel_drop",
    "udp_unsent",
    "udp_retry",
    "tun_dropped",
    "tun_retry",
    "replay_drop",
    "crypto_drop",
    "no_session_drop",
    "auth_drop",
    "policy_drop",
    "deadline_drop",
    "sojourn_drop",
    "session_expired",
    "pipeline_full",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quantiles_and_medians() {
        assert!((median(&[3.0, 1.0, 2.0]) - 2.0).abs() < 1e-9);
        assert!((median(&[4.0, 1.0, 2.0, 3.0]) - 2.5).abs() < 1e-9);
        assert!((quantile(&[1.0, 2.0, 3.0, 4.0], 0.99) - 4.0).abs() < 1e-9);
        assert!(median(&[]).is_nan());
    }

    #[test]
    fn reports_a_run() -> Result {
        let run = r#"{"impl":"ermine","test":"metadata","round":1,"git":"abc","mtu":"1280"}
{"impl":"ermine","test":"tcp","scenario":"tcp","clk":100,"cpu_a":100,"cpu_b":100,"iperf":{"sum_received":{"bytes":1e9,"bits_per_second":8e9}},"stats_before_a":{"udp_unsent":1},"stats_a":{"udp_unsent":4}}"#;
        let report = report(run)?;
        assert!(
            report.contains("| ermine | tcp | 1 | 8.000/8.000/8.000 | - | 2.00 |"),
            "{report}"
        );
        assert!(report.contains("| ermine | tcp | A | 0 | 3 |"), "{report}");
        Ok(())
    }
}
