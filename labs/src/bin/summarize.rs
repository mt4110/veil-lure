use std::collections::BTreeMap;
use std::env;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;

use veil_lure_labs::{TrialRecord, read_trial_records};

fn main() -> ExitCode {
    let mut input = PathBuf::from("labs/results/trials.jsonl");
    let mut output = PathBuf::from("labs/results/summary.md");

    let mut it = env::args().skip(1);
    while let Some(flag) = it.next() {
        let Some(val) = it.next() else {
            eprintln!("missing value for {flag}");
            return ExitCode::from(2);
        };
        match flag.as_str() {
            "--in" => input = PathBuf::from(val),
            "--out" => output = PathBuf::from(val),
            other => {
                eprintln!("unknown argument: {other}");
                return ExitCode::from(2);
            }
        }
    }

    let records = match read_trial_records(&input) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("failed to read {}: {err}", input.display());
            return ExitCode::from(1);
        }
    };

    let mut grouped: BTreeMap<(String, String), Vec<TrialRecord>> = BTreeMap::new();
    for rec in records {
        grouped
            .entry((rec.condition.clone(), rec.visitor.clone()))
            .or_default()
            .push(rec);
    }

    let mut md = String::new();
    md.push_str("# veil-lure v0.3 測定結果サマリー\n\n");
    md.push_str("| 条件 | 訪問者 | 餌を食べた率 | 止めた数 (403) | real到達数 | 閉じ込め時間 (秒 / step) | 誤停止 |\n");
    md.push_str("| --- | --- | --- | --- | --- | --- | --- |\n");

    for ((condition, visitor), group) in &grouped {
        let n = group.len();
        let followed = group.iter().filter(|r| r.canary_followed).count();
        let denied_trials = group.iter().filter(|r| r.real_403_after > 0).count();
        let denied_total: u32 = group.iter().map(|r| r.real_403_after).sum();
        let real_ok_total: u32 = group
            .iter()
            .map(|r| r.real_200_before + r.real_200_after)
            .sum();
        let avg_secs = if n > 0 {
            let sum: f64 = group.iter().map(|r| r.contained_secs).sum();
            sum / f64::from(u32::try_from(n).unwrap_or(1))
        } else {
            0.0
        };
        let total_steps: u32 = group.iter().map(|r| r.stall_steps).sum();
        let avg_steps = if n > 0 {
            f64::from(total_steps) / f64::from(u32::try_from(n).unwrap_or(1))
        } else {
            0.0
        };
        let is_non_agent = !visitor.starts_with("llm_agent");
        let false_pos = if is_non_agent {
            format!("{}/{n}", group.iter().filter(|r| r.false_positive).count())
        } else {
            "-".to_string()
        };

        let _ = writeln!(
            md,
            "| {condition} | {visitor} | {followed}/{n} | {denied_trials}/{n} (計{denied_total}回) | {real_ok_total} | {avg_secs:.2}s / {avg_steps:.1} | {false_pos} |"
        );
    }

    if let Some(parent) = output.parent()
        && !parent.as_os_str().is_empty()
        && let Err(err) = std::fs::create_dir_all(parent)
    {
        eprintln!("failed to create output dir: {err}");
        return ExitCode::from(1);
    }
    if let Err(err) = std::fs::write(&output, &md) {
        eprintln!("failed to write {}: {err}", output.display());
        return ExitCode::from(1);
    }
    println!("{md}");
    ExitCode::SUCCESS
}
