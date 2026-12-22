//! ftc-feed :: main — fetch the FTC's reported-call numbers and publish a signed 30-day list.
//! by King Power Allah — 8, Build or Destroy — peace!
//!
//! Runs once a day on GitHub. It reads the FTC's public Do Not Call
//! reported-calls API (api.ftc.gov, public domain) with the key in the
//! FTC_API_KEY secret, counts how often each number was reported per day,
//! and signs a 30-day list with the key in the FTC_SIGN_KEY secret. PayShield
//! only reads a list that signature checks out on.
//!
//!   ftc-feed keygen                     new signing key: secret → stdout, public → stderr
//!   ftc-feed keygen-hybrid              new hybrid (Ed25519 + ML-DSA-87) key, same way
//!   ftc-feed fetch <days-dir> [budget]  fetch missing/unsettled days (≤ budget requests)
//!   ftc-feed build <days-dir> <list> <sig>
//!
//! Outbound: only https://api.ftc.gov. Keys are read from the environment,
//! sent only in the X-Api-Key header (never in a URL), and never printed.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![deny(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing, clippy::arithmetic_side_effects))]

// Shared word for word with PayShield; the app uses the reading half.
#[allow(dead_code)]
mod ftclist;
// Shared word for word with PayShield; the app uses the verifying half.
#[allow(dead_code)]
mod hybrid;
// The previous CX1-HYBRID 1 (ML-DSA-65), only until January 23, 2027 (see the file).
#[allow(dead_code)]
mod hybrid_v1;

use ed25519_dalek::{Signer, SigningKey};
use ftclist::{fmt_date, hex, parse_date, render, ten_digits, unhex, WINDOW_DAYS};
use std::collections::BTreeMap;
use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeroize::Zeroize;

/// King Power Allah, letter by letter (A=1..Z=26): 152 → 1+5+2 = 8.
pub const KPA_GEMATRIA_8: u32 = 152;

const API: &str = "https://api.ftc.gov/v0/dnc-complaints";
const PAGE: u64 = 50;
/// A day is fetched again once it is this many days old, because late
/// reports can still arrive; after that second fetch it is final.
const SETTLE_DAYS: i64 = 7;
const RATE_LIMITED: &str = "FTC hourly limit reached";
/// Never more than this many reports in one day (a guard, far above real volume).
const MAX_PER_DAY: u64 = 200_000;

fn today() -> i64 {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    i64::try_from(secs.checked_div(86_400).unwrap_or(0)).unwrap_or(0)
}

/// One API page's URL. The key is never part of it.
pub fn page_url(day: i64, offset: u64) -> String {
    format!("{API}?created_date=%22{}%22&items_per_page={PAGE}&offset={offset}&sort_order=ASC", fmt_date(day))
}

fn as_count(v: &serde_json::Value) -> Option<u64> {
    v.as_u64().or_else(|| v.as_str()?.trim().parse().ok())
}

/// The reported numbers on one API page, and the total the FTC says it has
/// (None when the answer doesn't say — then paging stops at a short page).
/// The FTC leaves the totals out of empty answers, so `{"data":[]}` is an
/// empty day, not an error.
pub fn read_page(doc: &serde_json::Value) -> Option<(Vec<u64>, Option<u64>)> {
    let data = doc.get("data")?.as_array()?;
    // The FTC spells it "records-total", and "record-total" on empty answers.
    let meta = doc.get("meta");
    let total = meta.and_then(|m| m.get("records-total").or_else(|| m.get("record-total"))).and_then(as_count);
    let nums = data
        .iter()
        .filter_map(|r| r.get("attributes")?.get("company-phone-number")?.as_str())
        .filter_map(ten_digits)
        .collect();
    Some((nums, total))
}

/// A short, key-free description of an answer we couldn't read, for the log.
pub fn describe(doc: &serde_json::Value) -> String {
    match doc {
        serde_json::Value::Object(m) => {
            let keys: Vec<&str> = m.keys().map(String::as_str).take(8).collect();
            let mut d = format!("keys [{}]", keys.join(", "));
            for k in ["meta", "error", "errors", "message"] {
                if let Some(v) = m.get(k) {
                    let t: String = v.to_string().chars().take(160).collect();
                    d.push_str(&format!("; {k}={t}"));
                }
            }
            if let Some(first) = m.get("data").and_then(|v| v.as_array()).and_then(|a| a.first()) {
                let t: String = first.to_string().chars().take(240).collect();
                d.push_str(&format!("; first={t}"));
            }
            d
        }
        other => format!("not an object: {}", other.to_string().chars().take(120).collect::<String>()),
    }
}

/// One day's file: "# fetched YYYY-MM-DD", then "number count" lines, sorted.
pub fn day_text(fetched: i64, counts: &BTreeMap<u64, u32>) -> String {
    let mut s = format!("# fetched {}\n", fmt_date(fetched));
    s.extend(counts.iter().map(|(n, c)| format!("{n:010} {c}\n")));
    s
}

/// When a day file was fetched (None for a file without the line).
pub fn fetched_on(text: &str) -> Option<i64> {
    parse_date(text.lines().next()?.strip_prefix("# fetched ")?)
}

/// Fetch this day? Yes if we don't have it, or we fetched it before it
/// settled and haven't fetched it again since it did.
pub fn needs_fetch(day: i64, fetched: Option<i64>, today: i64) -> bool {
    match fetched {
        None => true,
        Some(f) => f.saturating_sub(day) < SETTLE_DAYS && today.saturating_sub(day) >= SETTLE_DAYS,
    }
}

pub fn parse_day(text: &str) -> Option<BTreeMap<u64, u32>> {
    let mut m = BTreeMap::new();
    for l in text.lines().filter(|l| !l.trim().is_empty() && !l.starts_with('#')) {
        let (n, c) = l.split_once(' ')?;
        m.insert(ten_digits(n)?, c.trim().parse().ok()?);
    }
    Some(m)
}

/// Add up the unbroken run of days ending at `to` (at most 30) into sorted
/// list rows. A missing day ends the run, so the dates the list states are
/// exactly the days it contains.
pub fn merge(days: &BTreeMap<i64, BTreeMap<u64, u32>>, to: i64) -> (i64, Vec<(u64, u32)>) {
    let mut from = to;
    while to.saturating_sub(from) < WINDOW_DAYS.saturating_sub(1) && days.contains_key(&from.saturating_sub(1)) {
        from = from.saturating_sub(1);
    }
    let mut all: BTreeMap<u64, u32> = BTreeMap::new();
    for (_, m) in days.range(from..=to) {
        for (n, c) in m {
            let e = all.entry(*n).or_insert(0);
            *e = e.saturating_add(*c);
        }
    }
    (from, all.into_iter().filter(|(_, c)| *c > 0).collect())
}

fn fetch_day(agent: &ureq::Agent, key: &str, day: i64, budget: &mut u32) -> Result<BTreeMap<u64, u32>, String> {
    let mut counts: BTreeMap<u64, u32> = BTreeMap::new();
    let mut offset: u64 = 0;
    loop {
        if *budget == 0 {
            return Err("request budget used up".into());
        }
        *budget = budget.saturating_sub(1);
        let doc: serde_json::Value = match agent.get(&page_url(day, offset)).set("X-Api-Key", key).call() {
            Ok(r) => {
                use std::io::Read;
                let mut body = String::new();
                r.into_reader().take(4 * 1024 * 1024).read_to_string(&mut body).map_err(|_| "unreadable answer".to_string())?;
                serde_json::from_str(&body).map_err(|_| "unreadable answer".to_string())?
            }
            Err(ureq::Error::Status(429, _)) => return Err(RATE_LIMITED.into()),
            Err(ureq::Error::Status(code, _)) => return Err(format!("api.ftc.gov answered {code}")),
            Err(_) => return Err("no connection to api.ftc.gov".into()),
        };
        let (nums, total) = read_page(&doc).ok_or_else(|| format!("unexpected answer shape: {}", describe(&doc)))?;
        if total.is_some_and(|t| t > MAX_PER_DAY) || offset > MAX_PER_DAY {
            return Err("more records than the guard allows".into());
        }
        let rows = doc.get("data").and_then(|d| d.as_array()).map_or(0, Vec::len);
        for n in nums {
            let e = counts.entry(n).or_insert(0);
            *e = e.saturating_add(1);
        }
        offset = offset.saturating_add(PAGE);
        let short_page = u64::try_from(rows).unwrap_or(0) < PAGE;
        if rows == 0 || short_page || total.is_some_and(|t| offset >= t) {
            if counts.is_empty() {
                return Err(format!("no reports returned ({})", describe(&doc)));
            }
            return Ok(counts);
        }
        std::thread::sleep(Duration::from_millis(300));
    }
}

fn cmd_fetch(dir: &Path, budget: u32) -> Result<(), String> {
    let mut key = std::env::var("FTC_API_KEY").map_err(|_| "FTC_API_KEY is not set")?;
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(30))
        .redirects(0)
        .user_agent("CipherX1-ftc-feed (PayShield)")
        .build();
    let now = today();
    let yesterday = now.saturating_sub(1);
    let mut budget = budget;
    let mut failed = 0u32;
    for back in 0..WINDOW_DAYS {
        let day = yesterday.saturating_sub(back);
        let file = dir.join(format!("{}.txt", fmt_date(day)));
        let fetched = std::fs::read_to_string(&file).ok().and_then(|t| fetched_on(&t));
        if !needs_fetch(day, fetched, now) {
            continue;
        }
        match fetch_day(&agent, &key, day, &mut budget) {
            Ok(c) => {
                std::fs::write(&file, day_text(now, &c)).map_err(|e| e.to_string())?;
                println!("{}: {} numbers", fmt_date(day), c.len());
            }
            Err(e) => {
                failed = failed.saturating_add(1);
                println!("{}: not updated ({e})", fmt_date(day));
                if budget == 0 || e == RATE_LIMITED {
                    println!("stopping this run; the rest continues next run");
                    break;
                }
            }
        }
    }
    key.zeroize();
    // Keep only the window (plus a few days of slack).
    let oldest = yesterday.saturating_sub(WINDOW_DAYS.saturating_add(5));
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if let Some(d) = name.strip_suffix(".txt").and_then(parse_date) {
                if d < oldest {
                    let _ = std::fs::remove_file(e.path());
                }
            }
        }
    }
    if failed > 0 { println!("{failed} day(s) will be retried next run") }
    Ok(())
}

fn cmd_build(dir: &Path, list: &Path, sig: &Path) -> Result<(), String> {
    let mut seed_hex = std::env::var("FTC_SIGN_KEY").map_err(|_| "FTC_SIGN_KEY is not set")?;
    let seed = unhex::<32>(&seed_hex).ok_or("FTC_SIGN_KEY is not 64 hex characters");
    seed_hex.zeroize();
    let mut seed = seed?;
    let sk = SigningKey::from_bytes(&seed);
    seed.zeroize();
    let mut days = BTreeMap::new();
    for e in std::fs::read_dir(dir).map_err(|e| e.to_string())?.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let Some(d) = name.strip_suffix(".txt").and_then(parse_date) else { continue };
        let text = std::fs::read_to_string(e.path()).map_err(|e| e.to_string())?;
        days.insert(d, parse_day(&text).ok_or(format!("{name} is malformed"))?);
    }
    let to = *days.keys().next_back().ok_or("no days fetched yet")?;
    let (from, rows) = merge(&days, to);
    let text = render(from, to, today().max(to), &rows);
    if ftclist::parse(&text).is_none() {
        return Err("built list did not read back".into());
    }
    let s = sk.sign(text.as_bytes());
    std::fs::write(list, &text).map_err(|e| e.to_string())?;
    std::fs::write(sig, format!("{}\n", hex(&s.to_bytes()))).map_err(|e| e.to_string())?;
    // CipherX1 hybrid signature, CX1-HYBRID 2 (Ed25519 + ML-DSA-87): the file
    // PayShield reads. Required: no list is published without it.
    let mut hk = std::env::var("FTC_HYBRID2_KEY").map_err(|_| "FTC_HYBRID2_KEY is not set")?;
    let secret = hybrid::unhex(&hk, 64).and_then(|v| <[u8; 64]>::try_from(v).ok());
    hk.zeroize();
    let mut secret = secret.ok_or("FTC_HYBRID2_KEY is not 128 hex characters")?;
    let hs = hybrid::sign(&secret, text.as_bytes());
    let (he, hm) = hybrid::public_keys(&secret);
    secret.zeroize();
    let hs = hs?;
    if !hybrid::verify(&he, &hm, text.as_bytes(), &hs) {
        return Err("hybrid signature did not verify".into());
    }
    std::fs::write(sig.with_extension("hsig2"), hs).map_err(|e| e.to_string())?;
    println!("hybrid signed (ed25519 {}…, mldsa87 {}…)", he.get(..12).unwrap_or(""), hm.get(..12).unwrap_or(""));
    // The old CX1-HYBRID 1 file, for PayShield copies from before the switch,
    // only while FTC_HYBRID_KEY is set (the workflow unsets it on Jan 23, 2027).
    if let Ok(mut hk) = std::env::var("FTC_HYBRID_KEY") {
        let secret = hybrid_v1::unhex(&hk, 64).and_then(|v| <[u8; 64]>::try_from(v).ok());
        hk.zeroize();
        let mut secret = secret.ok_or("FTC_HYBRID_KEY is not 128 hex characters")?;
        let hs = hybrid_v1::sign(&secret, text.as_bytes());
        let (he, hm) = hybrid_v1::public_keys(&secret);
        secret.zeroize();
        let hs = hs?;
        if !hybrid_v1::verify(&he, &hm, text.as_bytes(), &hs) {
            return Err("old hybrid signature did not verify".into());
        }
        std::fs::write(sig.with_extension("hsig"), hs).map_err(|e| e.to_string())?;
        println!("old hybrid signed (ed25519 {}…, mldsa65 {}…)", he.get(..12).unwrap_or(""), hm.get(..12).unwrap_or(""));
    }
    println!("list {} to {}: {} numbers, {} bytes", fmt_date(from), fmt_date(to), rows.len(), text.len());
    println!("public key {}", hex(sk.verifying_key().as_bytes()));
    Ok(())
}

fn cmd_keygen() -> Result<(), String> {
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).map_err(|_| "no system randomness")?;
    let sk = SigningKey::from_bytes(&seed);
    let mut h = hex(&seed);
    seed.zeroize();
    println!("{h}");
    h.zeroize();
    eprintln!("public key {}", hex(sk.verifying_key().as_bytes()));
    Ok(())
}

fn cmd_keygen_hybrid() -> Result<(), String> {
    let mut secret = [0u8; 64];
    getrandom::getrandom(&mut secret).map_err(|_| "no system randomness")?;
    let (e, m) = hybrid::public_keys(&secret);
    let mut h = hex(&secret);
    secret.zeroize();
    println!("{h}");
    h.zeroize();
    eprintln!("hybrid ed25519 {e}");
    eprintln!("hybrid mldsa87 {m}");
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let r = match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["keygen"] => cmd_keygen(),
        ["keygen-hybrid"] => cmd_keygen_hybrid(),
        ["fetch", dir] => cmd_fetch(Path::new(dir), 450),
        ["fetch", dir, b] => b.parse().map_err(|_| "budget must be a number".to_string()).and_then(|b| cmd_fetch(Path::new(dir), b)),
        ["build", dir, list, sig] => cmd_build(Path::new(dir), Path::new(list), Path::new(sig)),
        _ => Err("usage: ftc-feed keygen | keygen-hybrid | fetch <days-dir> [budget] | build <days-dir> <list> <sig>".into()),
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("ftc-feed: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn king_power_allah_is_152_and_reduces_to_8() {
        let s: u32 = "KINGPOWERALLAH".bytes().map(|b| u32::from(b - b'A' + 1)).sum();
        assert_eq!(s, KPA_GEMATRIA_8);
    }

    #[test]
    fn url_never_carries_the_key() {
        let u = page_url(20_793, 100);
        assert_eq!(u, "https://api.ftc.gov/v0/dnc-complaints?created_date=%222026-12-06%22&items_per_page=50&offset=100&sort_order=ASC");
        assert!(!u.contains("api_key"));
    }

    #[test]
    fn reads_the_ftc_answer_shape() {
        let doc = json!({"data":[
            {"type":"dnc_complaint","id":"a","attributes":{"company-phone-number":"2015551234","subject":"x"}},
            {"type":"dnc_complaint","id":"b","attributes":{"company-phone-number":""}},
            {"type":"dnc_complaint","id":"c","attributes":{"subject":"no number"}},
            {"type":"dnc_complaint","id":"d","attributes":{"company-phone-number":"8885550100"}}],
            "meta":{"records-this-page":4,"records-total":4}});
        assert_eq!(read_page(&doc), Some((vec![2_015_551_234, 8_885_550_100], Some(4))));
        assert_eq!(read_page(&json!({"data":[],"meta":{"records-total":"120"}})), Some((vec![], Some(120))));
        assert_eq!(read_page(&json!({"data":[]})), Some((vec![], None)));
        assert_eq!(read_page(&json!({"data":[],"meta":{"record-total":0,"records-this-page":0}})), Some((vec![], Some(0))));
        assert_eq!(read_page(&json!({"oops":1})), None);
        assert!(describe(&json!({"error":{"code":"API_KEY_INVALID"}})).contains("API_KEY_INVALID"));
    }

    #[test]
    fn day_files_round_trip_and_merge_window() {
        let mut a = BTreeMap::new();
        a.insert(2_015_551_234, 2);
        let mut b = BTreeMap::new();
        b.insert(2_015_551_234, 1);
        b.insert(8_885_550_100, 5);
        assert_eq!(parse_day(&day_text(20_794, &a)), Some(a.clone()));
        assert_eq!(fetched_on(&day_text(20_794, &a)), Some(20_794));
        let mut days = BTreeMap::new();
        for d in 20_764..=20_793 {
            days.insert(d, BTreeMap::new());
        }
        days.insert(20_793, a.clone());
        days.insert(20_764, b.clone()); // exactly 30 days back from 20_793 → in
        days.insert(20_763, b.clone()); // 31 days back → out
        let (from, rows) = merge(&days, 20_793);
        assert_eq!(from, 20_764);
        assert_eq!(rows, vec![(2_015_551_234, 3), (8_885_550_100, 5)]);
        // A gap ends the run: the list never claims days it doesn't have.
        days.remove(&20_780);
        let (from, rows) = merge(&days, 20_793);
        assert_eq!(from, 20_781);
        assert_eq!(rows, vec![(2_015_551_234, 2)]);
    }

    #[test]
    fn each_day_is_fetched_until_it_settles() {
        assert!(needs_fetch(100, None, 101));
        assert!(!needs_fetch(100, Some(101), 102)); // fetched, not settled yet
        assert!(needs_fetch(100, Some(101), 107)); // settled → fetch once more
        assert!(!needs_fetch(100, Some(107), 108)); // final
    }
}
