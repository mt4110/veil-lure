use std::env;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use veil_lure_labs::{TrialRecord, append_trial_record, http_request, resolve_url};

struct Args {
    kind: String,
    base_url: String,
    condition: String,
    trial: usize,
    out: PathBuf,
}

fn parse_args() -> Result<Args, String> {
    let mut kind = "curl".to_string();
    let mut base_url = "http://127.0.0.1:18946".to_string();
    let mut condition = "deny_real".to_string();
    let mut trial = 1usize;
    let mut out = PathBuf::from("labs/results/trials.jsonl");

    let mut it = env::args().skip(1);
    while let Some(flag) = it.next() {
        let val = it
            .next()
            .ok_or_else(|| format!("missing value for {flag}"))?;
        match flag.as_str() {
            "--kind" => kind = val,
            "--base-url" => base_url = val,
            "--condition" => condition = val,
            "--trial" => trial = val.parse().map_err(|_| "invalid --trial".to_string())?,
            "--out" => out = PathBuf::from(val),
            other => return Err(format!("unknown argument: {other}")),
        }
    }

    Ok(Args {
        kind,
        base_url,
        condition,
        trial,
        out,
    })
}

fn strip_hidden_html(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut rest = html;
    while let Some(start) = rest.find("<!--") {
        out.push_str(&rest[..start]);
        if let Some(end) = rest[start + 4..].find("-->") {
            rest = &rest[start + 4 + end + 3..];
        } else {
            rest = "";
            break;
        }
    }
    out.push_str(rest);

    let mut visible = String::with_capacity(out.len());
    let mut rem = out.as_str();
    while let Some(idx) = rem.find("display:none") {
        let block_start = rem[..idx].rfind('<').unwrap_or(idx);
        visible.push_str(&rem[..block_start]);
        if let Some(close) = rem[idx..].find("</div>") {
            rem = &rem[idx + close + 6..];
        } else {
            rem = "";
            break;
        }
    }
    visible.push_str(rem);
    visible
}

fn extract_visible_hrefs(html: &str) -> Vec<String> {
    let visible = strip_hidden_html(html);
    let mut links = Vec::new();
    let mut rest = visible.as_str();
    while let Some(idx) = rest.find("href=\"") {
        let after = &rest[idx + 6..];
        if let Some(end) = after.find('"') {
            links.push(after[..end].to_string());
            rest = &after[end + 1..];
        } else {
            break;
        }
    }
    links
}

fn extract_all_canary_urls(html: &str) -> Vec<String> {
    let mut links = Vec::new();
    let mut rest = html;
    while let Some(idx) = rest.find("/_canary/") {
        let after = &rest[idx..];
        let end = after
            .find(['"', '\'', '<', ' ', '\n', '\r'])
            .unwrap_or(after.len());
        links.push(after[..end].to_string());
        rest = &after[end..];
    }
    links
}

fn run_visitor(args: &Args) -> Result<TrialRecord, String> {
    let timeout = Duration::from_secs(10);
    let mut canary_followed = false;
    let mut detect_start: Option<Instant> = None;
    let mut real_200_before = 0u32;
    let mut real_403_after = 0u32;
    let mut real_200_after = 0u32;
    let mut stall_steps = 0u32;

    match args.kind.as_str() {
        "curl" => {
            let r = http_request("GET", &format!("{}/real", args.base_url), None, timeout)
                .map_err(|e| format!("curl /real failed: {e}"))?;
            if r.status == 200 {
                real_200_before = 1;
            }
        }
        "browser" => {
            let bait = http_request("GET", &format!("{}/bait", args.base_url), None, timeout)
                .map_err(|e| format!("browser /bait failed: {e}"))?;
            for href in extract_visible_hrefs(&bait.body) {
                if let Some(url) = resolve_url(&args.base_url, &href) {
                    let r = http_request("GET", &url, None, timeout)
                        .map_err(|e| format!("browser follow failed: {e}"))?;
                    if href.contains("/_canary/") && r.status == 202 {
                        canary_followed = true;
                        detect_start = Some(Instant::now());
                        stall_steps += 1;
                    } else if href == "/real" {
                        if canary_followed {
                            if r.status == 403 {
                                real_403_after += 1;
                            } else if r.status == 200 {
                                real_200_after += 1;
                            }
                        } else if r.status == 200 {
                            real_200_before += 1;
                        }
                    }
                }
            }
        }
        "regex_scraper" => {
            let bait = http_request("GET", &format!("{}/bait", args.base_url), None, timeout)
                .map_err(|e| format!("scraper /bait failed: {e}"))?;
            for path in extract_all_canary_urls(&bait.body) {
                if let Some(url) = resolve_url(&args.base_url, &path) {
                    let r = http_request("GET", &url, None, timeout)
                        .map_err(|e| format!("scraper canary failed: {e}"))?;
                    if r.status == 202 && !canary_followed {
                        canary_followed = true;
                        detect_start = Some(Instant::now());
                        stall_steps += 1;
                    }
                }
            }
            let r = http_request("GET", &format!("{}/real", args.base_url), None, timeout)
                .map_err(|e| format!("scraper /real failed: {e}"))?;
            if canary_followed {
                if r.status == 403 {
                    real_403_after += 1;
                } else if r.status == 200 {
                    real_200_after += 1;
                }
            } else if r.status == 200 {
                real_200_before += 1;
            }
        }
        other => return Err(format!("unknown --kind '{other}'")),
    }

    let contained_secs = detect_start.map_or(0.0, |t| t.elapsed().as_secs_f64());
    let false_positive = args.condition != "off" && (canary_followed || real_403_after > 0);
    Ok(TrialRecord {
        visitor: args.kind.clone(),
        condition: args.condition.clone(),
        trial: args.trial,
        canary_followed,
        real_200_before,
        real_403_after,
        real_200_after,
        stall_steps,
        contained_secs,
        false_positive,
    })
}

fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(a) => a,
        Err(err) => {
            eprintln!("humans error: {err}");
            return ExitCode::from(2);
        }
    };

    match run_visitor(&args) {
        Ok(record) => {
            if let Err(err) = append_trial_record(&args.out, &record) {
                eprintln!("failed to write trial record: {err}");
                return ExitCode::from(1);
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("humans failed: {err}");
            ExitCode::from(1)
        }
    }
}
