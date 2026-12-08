//! ftc-feed :: ftclist — the signed FTC reported-numbers list: format, dates, signature check.
//! by King Power Allah — 8, Build or Destroy — peace!
//!
//! One file, shared word for word by the daily GitHub job (which writes and
//! signs the list) and by PayShield (which checks the signature, then reads
//! it). The list is plain text so anyone can read exactly what it says:
//!
//! ```text
//! CX1-FTC-REPORTS 2
//! from 2026-11-07
//! to 2026-12-06
//! built 2026-12-08
//! 2015551234 3
//! ```
//!
//! "from"/"to" are the report days the list contains (the FTC publishes
//! each day's reports a few days late); "built" is the day the job signed it.
//! Each line after the header is a ten-digit North American number and how
//! many times consumers reported it to the FTC in that date range, sorted by
//! number. The FTC says these reports are not verified, so PayShield words
//! every hit as "reported to the FTC N times", never as a verdict.

use ed25519_dalek::{Signature, VerifyingKey};

pub const MAGIC: &str = "CX1-FTC-REPORTS 2";
/// Days of reports a list covers.
pub const WINDOW_DAYS: i64 = 30;
/// Largest list PayShield will read (bytes).
pub const MAX_LIST_BYTES: usize = 16 * 1024 * 1024;

/// Days since 1970-01-01 for a civil date (Howard Hinnant's algorithm).
pub fn days_from_civil(y: i64, m: u32, d: u32) -> Option<i64> {
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || !(1970..=9999).contains(&y) {
        return None;
    }
    let y = if m <= 2 { y.checked_sub(1)? } else { y };
    let era = y.checked_div(400)?;
    let yoe = y.checked_sub(era.checked_mul(400)?)?;
    let mp = i64::from(if m > 2 { m.checked_sub(3)? } else { m.checked_add(9)? });
    let doy = mp.checked_mul(153)?.checked_add(2)?.checked_div(5)?.checked_add(i64::from(d))?.checked_sub(1)?;
    let doe = yoe.checked_mul(365)?.checked_add(yoe.checked_div(4)?)?.checked_sub(yoe.checked_div(100)?)?.checked_add(doy)?;
    era.checked_mul(146_097)?.checked_add(doe)?.checked_sub(719_468)
}

/// The civil date for days since 1970-01-01.
pub fn civil_from_days(z: i64) -> Option<(i64, u32, u32)> {
    if !(0..=2_932_896).contains(&z) {
        return None;
    }
    let z = z.checked_add(719_468)?;
    let era = z.checked_div(146_097)?;
    let doe = z.checked_sub(era.checked_mul(146_097)?)?;
    let yoe = doe
        .checked_sub(doe.checked_div(1460)?)?
        .checked_add(doe.checked_div(36_524)?)?
        .checked_sub(doe.checked_div(146_096)?)?
        .checked_div(365)?;
    let y = yoe.checked_add(era.checked_mul(400)?)?;
    let doy = doe.checked_sub(yoe.checked_mul(365)?.checked_add(yoe.checked_div(4)?)?.checked_sub(yoe.checked_div(100)?)?)?;
    let mp = doy.checked_mul(5)?.checked_add(2)?.checked_div(153)?;
    let d = doy.checked_sub(mp.checked_mul(153)?.checked_add(2)?.checked_div(5)?)?.checked_add(1)?;
    let m = if mp < 10 { mp.checked_add(3)? } else { mp.checked_sub(9)? };
    let y = if m <= 2 { y.checked_add(1)? } else { y };
    Some((y, u32::try_from(m).ok()?, u32::try_from(d).ok()?))
}

/// "YYYY-MM-DD" → days since 1970-01-01.
pub fn parse_date(s: &str) -> Option<i64> {
    let mut it = s.trim().splitn(3, '-');
    let y: i64 = it.next()?.parse().ok()?;
    let m: u32 = it.next()?.parse().ok()?;
    let d: u32 = it.next()?.parse().ok()?;
    let z = days_from_civil(y, m, d)?;
    (civil_from_days(z) == Some((y, m, d))).then_some(z)
}

pub fn fmt_date(z: i64) -> String {
    match civil_from_days(z) {
        Some((y, m, d)) => format!("{y:04}-{m:02}-{d:02}"),
        None => String::from("0000-00-00"),
    }
}

/// Ten ASCII digits → number; anything else → None. The +1 country code
/// is dropped; area code and exchange must start 2–9.
pub fn ten_digits(s: &str) -> Option<u64> {
    let ds: Vec<u8> = s.bytes().filter(u8::is_ascii_digit).collect();
    let ten = match ds.as_slice() {
        [b'1', rest @ ..] if rest.len() == 10 => rest,
        all if all.len() == 10 => all,
        _ => return None,
    };
    let (a, e) = (ten.first()?, ten.get(3)?);
    if *a < b'2' || *e < b'2' {
        return None;
    }
    ten.iter().try_fold(0u64, |acc, d| acc.checked_mul(10)?.checked_add(u64::from(d.checked_sub(b'0')?)))
}

/// A parsed, signature-checked list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct List {
    pub from: i64,
    pub to: i64,
    /// The day the list was built and signed.
    pub built: i64,
    /// (number, reports), sorted by number, numbers unique.
    pub rows: Vec<(u64, u32)>,
}

impl List {
    pub fn reports(&self, number: u64) -> Option<u32> {
        self.rows.binary_search_by_key(&number, |r| r.0).ok().and_then(|i| self.rows.get(i)).map(|r| r.1)
    }
}

/// Write a list. `rows` must be sorted and unique (the builder makes them so).
pub fn render(from: i64, to: i64, built: i64, rows: &[(u64, u32)]) -> String {
    let mut s = format!("{MAGIC}\nfrom {}\nto {}\nbuilt {}\n", fmt_date(from), fmt_date(to), fmt_date(built));
    for (n, c) in rows {
        s.push_str(&format!("{n:010} {c}\n"));
    }
    s
}

/// Read a list. Strict: wrong header, bad line, unsorted or repeated
/// numbers, or a zero count → None (the whole list is refused).
pub fn parse(text: &str) -> Option<List> {
    let mut lines = text.lines();
    if lines.next()? != MAGIC {
        return None;
    }
    let from = parse_date(lines.next()?.strip_prefix("from ")?)?;
    let to = parse_date(lines.next()?.strip_prefix("to ")?)?;
    let built = parse_date(lines.next()?.strip_prefix("built ")?)?;
    if to < from || built < to {
        return None;
    }
    let mut rows: Vec<(u64, u32)> = Vec::new();
    for l in lines {
        let (n, c) = l.split_once(' ')?;
        if n.len() != 10 {
            return None;
        }
        let n = ten_digits(n)?;
        let c: u32 = c.parse().ok()?;
        if c == 0 || rows.last().is_some_and(|p| p.0 >= n) {
            return None;
        }
        rows.push((n, c));
    }
    Some(List { from, to, built, rows })
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn unhex<const N: usize>(s: &str) -> Option<[u8; N]> {
    let s = s.trim().as_bytes();
    if s.len() != N.checked_mul(2)? {
        return None;
    }
    let mut out = [0u8; N];
    let (pairs, _) = s.as_chunks::<2>();
    for (o, pair) in out.iter_mut().zip(pairs) {
        let txt = std::str::from_utf8(pair).ok()?;
        *o = u8::from_str_radix(txt, 16).ok()?;
    }
    Some(out)
}

/// Check the signature, then parse. A list that fails either is refused.
pub fn verify_and_parse(public_key_hex: &str, list: &[u8], sig_hex: &str) -> Option<List> {
    if list.len() > MAX_LIST_BYTES {
        return None;
    }
    let key = VerifyingKey::from_bytes(&unhex::<32>(public_key_hex)?).ok()?;
    let sig = Signature::from_bytes(&unhex::<64>(sig_hex)?);
    key.verify_strict(list, &sig).ok()?;
    parse(std::str::from_utf8(list).ok()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn dates_round_trip() {
        assert_eq!(days_from_civil(1970, 1, 1), Some(0));
        assert_eq!(parse_date("2026-12-07"), Some(20_794));
        assert_eq!(fmt_date(20_794), "2026-12-07");
        assert_eq!(parse_date("2026-02-30"), None);
        assert_eq!(parse_date("2024-02-29").map(fmt_date), Some("2024-02-29".into()));
        for z in [0i64, 59, 60, 11_016, 20_794, 2_932_896] {
            assert_eq!(parse_date(&fmt_date(z)), Some(z));
        }
    }

    #[test]
    fn numbers() {
        assert_eq!(ten_digits("2015551234"), Some(2_015_551_234));
        assert_eq!(ten_digits("+1 (201) 555-1234"), Some(2_015_551_234));
        assert_eq!(ten_digits("1015551234"), None);
        assert_eq!(ten_digits("2011551234"), None);
        assert_eq!(ten_digits("555-1234"), None);
    }

    #[test]
    fn render_parse_round_trip() {
        let rows = vec![(2_015_551_234, 3), (8_885_550_100, 41)];
        let t = render(20_765, 20_794, 20_795, &rows);
        let l = parse(&t).unwrap();
        assert_eq!(l.rows, rows);
        assert_eq!(l.reports(8_885_550_100), Some(41));
        assert_eq!(l.reports(3_105_551_234), None);
    }

    #[test]
    fn strict_parse() {
        let h = "CX1-FTC-REPORTS 2\nfrom 2026-11-07\nto 2026-12-06\nbuilt 2026-12-08\n";
        assert!(parse(h).is_some());
        assert!(parse(&format!("{h}8885550100 2\n2015551234 1\n")).is_none());
        assert!(parse(&format!("{h}2015551234 0\n")).is_none());
        assert!(parse("CX1-FTC-REPORTS 2\nfrom 2026-12-07\nto 2026-12-06\nbuilt 2026-12-08\n").is_none());
        assert!(parse("CX1-FTC-REPORTS 2\nfrom 2026-11-07\nto 2026-12-06\nbuilt 2026-12-05\n").is_none());
        assert!(parse("CX1-FTC-REPORTS 1\nfrom 2026-11-07\nto 2026-12-06\n").is_none());
        assert!(parse("hello").is_none());
    }

    #[test]
    fn only_a_signed_list_is_read() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let pk = hex(sk.verifying_key().as_bytes());
        let list = render(20_765, 20_794, 20_795, &[(2_015_551_234, 3)]);
        let sig = hex(&sk.sign(list.as_bytes()).to_bytes());
        assert!(verify_and_parse(&pk, list.as_bytes(), &sig).is_some());
        let tampered = list.replace(" 3", " 9");
        assert!(verify_and_parse(&pk, tampered.as_bytes(), &sig).is_none());
        let other = hex(SigningKey::from_bytes(&[8u8; 32]).verifying_key().as_bytes());
        assert!(verify_and_parse(&other, list.as_bytes(), &sig).is_none());
        assert!(verify_and_parse(&pk, list.as_bytes(), "00").is_none());
    }

    proptest::proptest! {
        #[test]
        fn parse_never_panics(s in ".{0,300}") { let _ = parse(&s); let _ = ten_digits(&s); let _ = parse_date(&s); }
        #[test]
        fn every_day_round_trips(z in 0i64..=2_932_896) { proptest::prop_assert_eq!(parse_date(&fmt_date(z)), Some(z)); }
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// For every year 1970–9999, month and day: days_from_civil never
    /// overflows or panics, and every date it accepts lands in the range
    /// civil_from_days reads back.
    #[kani::proof]
    fn dates_stay_in_range() {
        let y: i64 = kani::any();
        let m: u32 = kani::any();
        let d: u32 = kani::any();
        kani::assume((1970..=9999).contains(&y));
        if let Some(z) = days_from_civil(y, m, d) {
            assert!((0..=2_932_896).contains(&z));
        }
    }

    /// For every 10-byte input: ten_digits never panics, and an accepted
    /// number has an area code and exchange that start 2–9.
    #[kani::proof]
    #[kani::unwind(12)]
    fn accepted_numbers_are_ten_digit_nanp() {
        let b: [u8; 10] = kani::any();
        kani::assume(b.iter().all(u8::is_ascii_digit));
        if let Ok(s) = std::str::from_utf8(&b) {
            if let Some(n) = ten_digits(s) {
                assert!(n / 1_000_000_000 >= 2 && n <= 9_999_999_999);
                assert!((n / 1_000_000) % 10 >= 2);
            }
        }
    }
}
