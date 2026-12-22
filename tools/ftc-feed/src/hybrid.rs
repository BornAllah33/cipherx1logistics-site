//! cipherx1 :: hybrid — CipherX1 hybrid signatures: Ed25519 + ML-DSA-87, both must check out.
//! by King Power Allah — 8, Build or Destroy — peace!
//!
//! One signature, two algorithms, so it stays trustworthy if either one is
//! ever broken:
//!
//! * **Ed25519** — the classic, battle-tested elliptic-curve signature.
//! * **ML-DSA-87** — NIST's post-quantum signature standard (FIPS 204,
//!   security category 5), built to resist future quantum computers.
//!
//! A message counts as signed only if **both** signatures verify. The math
//! comes from well-known open-source crates (`ed25519-dalek`; RustCrypto
//! `ml-dsa`, which its authors note has not been independently audited —
//! exactly why it never stands alone here). The design, format and every
//! check around them are CipherX1's, in Matrix Rust.
//!
//! Both signatures are bound to the context "CX1-HYBRID-v2", so a signature
//! made for this scheme can't be replayed as an ordinary one.
//!
//! Signature file (text):
//! ```text
//! CX1-HYBRID 2
//! ed25519 <128 hex>
//! mldsa87 <hex>
//! ```
//! Shared word for word by the FTC job and PayShield.

use ed25519_dalek::Signer;
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa87};
use zeroize::Zeroize;

/// King Power Allah, letter by letter (A=1..Z=26): 152 → 1+5+2 = 8.
pub const KPA_GEMATRIA_8: u32 = 152;

pub const MAGIC: &str = "CX1-HYBRID 2";
/// Binds both signatures to this scheme.
pub const CONTEXT: &[u8] = b"CX1-HYBRID-v2";
pub const ED_PUB_LEN: usize = 32;
pub const ED_SIG_LEN: usize = 64;
pub const ML_PUB_LEN: usize = 2592;
pub const ML_SIG_LEN: usize = 4627;

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_digit(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => c.checked_sub(b'0'),
        b'a'..=b'f' => c.checked_sub(b'a').and_then(|v| v.checked_add(10)),
        b'A'..=b'F' => c.checked_sub(b'A').and_then(|v| v.checked_add(10)),
        _ => None,
    }
}

/// Two hex characters → one byte. The byte-level core of `unhex`.
pub fn hex_pair(hi: u8, lo: u8) -> Option<u8> {
    let h = hex_digit(hi)?;
    let l = hex_digit(lo)?;
    h.checked_mul(16)?.checked_add(l)
}

/// Exact-length hex decode; anything else → None.
pub fn unhex(s: &str, len: usize) -> Option<Vec<u8>> {
    let s = s.trim().as_bytes();
    if s.len() != len.checked_mul(2)? {
        return None;
    }
    let (pairs, rest) = s.as_chunks::<2>();
    if !rest.is_empty() {
        return None;
    }
    pairs.iter().map(|[h, l]| hex_pair(*h, *l)).collect()
}

/// Ed25519 signs CONTEXT ‖ message (domain separation).
fn ed_message(msg: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(CONTEXT.len().saturating_add(msg.len()));
    m.extend_from_slice(CONTEXT);
    m.extend_from_slice(msg);
    m
}

/// The two signing keys, from one 64-byte secret: the first half seeds
/// Ed25519, the second half seeds ML-DSA-87 (FIPS 204 key generation).
fn keys(secret: &[u8; 64]) -> (ed25519_dalek::SigningKey, ml_dsa::SigningKey<MlDsa87>) {
    let mut ed_seed = [0u8; 32];
    let mut ml_seed = [0u8; 32];
    for (i, b) in secret.iter().enumerate() {
        if let Some(s) = ed_seed.get_mut(i) {
            *s = *b;
        } else if let Some(s) = i.checked_sub(32).and_then(|j| ml_seed.get_mut(j)) {
            *s = *b;
        }
    }
    let ed = ed25519_dalek::SigningKey::from_bytes(&ed_seed);
    let ml = ml_dsa::SigningKey::<MlDsa87>::from_seed(&ml_seed.into());
    ed_seed.zeroize();
    ml_seed.zeroize();
    (ed, ml)
}

/// Public keys for a secret: (Ed25519 hex, ML-DSA-87 hex).
pub fn public_keys(secret: &[u8; 64]) -> (String, String) {
    let (ed, ml) = keys(secret);
    (hex(ed.verifying_key().as_bytes()), hex(&ml.expanded_key().verifying_key().encode()))
}

/// Sign `msg` with both algorithms; returns the signature file text.
pub fn sign(secret: &[u8; 64], msg: &[u8]) -> Result<String, String> {
    let (ed, ml) = keys(secret);
    let e = ed.sign(&ed_message(msg));
    let m = ml.expanded_key().sign_deterministic(msg, CONTEXT).map_err(|_| "ML-DSA signing failed")?;
    Ok(format!("{MAGIC}\ned25519 {}\nmldsa87 {}\n", hex(&e.to_bytes()), hex(&m.encode())))
}

/// The two signatures in a signature file. Strict: exact header, exact
/// field order, exact lengths.
pub fn parse(sig_text: &str) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut lines = sig_text.lines();
    if lines.next()? != MAGIC {
        return None;
    }
    let ed = unhex(lines.next()?.strip_prefix("ed25519 ")?, ED_SIG_LEN)?;
    let ml = unhex(lines.next()?.strip_prefix("mldsa87 ")?, ML_SIG_LEN)?;
    if lines.any(|l| !l.trim().is_empty()) {
        return None;
    }
    Some((ed, ml))
}

/// True only if BOTH the Ed25519 and the ML-DSA-87 signature are valid for
/// `msg` under the given public keys (hex).
pub fn verify(ed_pub_hex: &str, ml_pub_hex: &str, msg: &[u8], sig_text: &str) -> bool {
    let Some((ed_sig, ml_sig)) = parse(sig_text) else { return false };
    let ed_ok = (|| {
        let pk: [u8; ED_PUB_LEN] = unhex(ed_pub_hex, ED_PUB_LEN)?.try_into().ok()?;
        let key = ed25519_dalek::VerifyingKey::from_bytes(&pk).ok()?;
        let sig = ed25519_dalek::Signature::from_slice(&ed_sig).ok()?;
        key.verify_strict(&ed_message(msg), &sig).ok()
    })()
    .is_some();
    let ml_ok = (|| {
        let pk_bytes = unhex(ml_pub_hex, ML_PUB_LEN)?;
        let pk_enc = EncodedVerifyingKey::<MlDsa87>::try_from(pk_bytes.as_slice()).ok()?;
        let key = ml_dsa::VerifyingKey::<MlDsa87>::decode(&pk_enc);
        let sig_enc = EncodedSignature::<MlDsa87>::try_from(ml_sig.as_slice()).ok()?;
        let sig = ml_dsa::Signature::<MlDsa87>::decode(&sig_enc)?;
        key.verify_with_context(msg, CONTEXT, &sig).then_some(())
    })()
    .is_some();
    // Both, always both.
    ed_ok && ml_ok
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret(b: u8) -> [u8; 64] { [b; 64] }

    #[test]
    fn king_power_allah_is_152_and_reduces_to_8() {
        let s: u32 = "KINGPOWERALLAH".bytes().map(|b| u32::from(b - b'A' + 1)).sum();
        assert_eq!(s, KPA_GEMATRIA_8);
    }

    #[test]
    fn sizes_match_fips_204() {
        let (e, m) = public_keys(&secret(1));
        assert_eq!(e.len(), ED_PUB_LEN * 2);
        assert_eq!(m.len(), ML_PUB_LEN * 2);
        let s = sign(&secret(1), b"x").unwrap();
        assert!(parse(&s).is_some());
    }

    #[test]
    fn signs_and_verifies() {
        let (e, m) = public_keys(&secret(7));
        let s = sign(&secret(7), b"CX1-FTC-REPORTS 2\n").unwrap();
        assert!(verify(&e, &m, b"CX1-FTC-REPORTS 2\n", &s));
    }

    #[test]
    fn both_halves_are_required() {
        let (e, m) = public_keys(&secret(7));
        let msg = b"the list";
        let good = sign(&secret(7), msg).unwrap();
        // wrong message
        assert!(!verify(&e, &m, b"the lisT", &good));
        // a valid Ed25519 half with a foreign ML-DSA half fails
        let other = sign(&secret(9), msg).unwrap();
        let mixed = format!("{MAGIC}\n{}\n{}\n", good.lines().nth(1).unwrap(), other.lines().nth(2).unwrap());
        assert!(!verify(&e, &m, msg, &mixed));
        // and the other way round
        let mixed2 = format!("{MAGIC}\n{}\n{}\n", other.lines().nth(1).unwrap(), good.lines().nth(2).unwrap());
        assert!(!verify(&e, &m, msg, &mixed2));
        // wrong keys
        let (e2, m2) = public_keys(&secret(9));
        assert!(!verify(&e2, &m, msg, &good));
        assert!(!verify(&e, &m2, msg, &good));
    }

    #[test]
    fn plain_ed25519_signature_without_context_is_rejected() {
        // A signature over the bare message (no CX1 context) must not pass.
        let (e, m) = public_keys(&secret(7));
        let (ed, _) = keys(&secret(7));
        let bare = ed.sign(b"msg");
        let good = sign(&secret(7), b"msg").unwrap();
        let forged = format!("{MAGIC}\ned25519 {}\n{}\n", hex(&bare.to_bytes()), good.lines().nth(2).unwrap());
        assert!(!verify(&e, &m, b"msg", &forged));
    }

    #[test]
    fn strict_parsing() {
        assert!(parse("").is_none());
        assert!(parse("CX1-HYBRID 2\ned25519 00\nmldsa87 00\n").is_none());
        let good = sign(&secret(3), b"m").unwrap();
        assert!(parse(&format!("{good}extra\n")).is_none());
        assert!(parse(&good.replace("CX1-HYBRID 2", "CX1-HYBRID 3")).is_none());
    }

    #[test]
    fn an_old_cx1_hybrid_1_file_is_refused() {
        // A version-1 file (ML-DSA-65, context CX1-HYBRID-v1) never passes here.
        let (e, m) = public_keys(&secret(7));
        let good = sign(&secret(7), b"msg").unwrap();
        let old = good.replace("CX1-HYBRID 2", "CX1-HYBRID 1").replace("mldsa87 ", "mldsa65 ");
        assert!(parse(&old).is_none());
        assert!(!verify(&e, &m, b"msg", &old));
    }

    proptest::proptest! {
        #[test]
        fn never_panics(s in "\\PC{0,300}", m in proptest::collection::vec(proptest::num::u8::ANY, 0..64)) {
            let _ = parse(&s);
            let _ = verify(&s, &s, &m, &s);
        }
    }
}

#[cfg(kani)]
mod proofs {
    use super::hex_pair;

    /// For every pair of bytes: hex_pair never panics, accepts exactly the
    /// hex digits 0-9 a-f A-F, and returns their value 16·high + low.
    #[kani::proof]
    fn hex_pair_is_exact() {
        let hi: u8 = kani::any();
        let lo: u8 = kani::any();
        let val = |c: u8| -> Option<u32> {
            if c.is_ascii_digit() {
                Some(u32::from(c - b'0'))
            } else if (b'a'..=b'f').contains(&c) {
                Some(u32::from(c - b'a') + 10)
            } else if (b'A'..=b'F').contains(&c) {
                Some(u32::from(c - b'A') + 10)
            } else {
                None
            }
        };
        match (val(hi), val(lo), hex_pair(hi, lo)) {
            (Some(h), Some(l), Some(b)) => assert!(u32::from(b) == h * 16 + l),
            (Some(_), Some(_), None) => panic!("valid hex refused"),
            (_, _, Some(_)) => panic!("non-hex accepted"),
            _ => {}
        }
    }
}
