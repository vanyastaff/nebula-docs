//! The outside world of the tests: servers by host name, their logs, and what they accept.
use crate::json::Json;
use std::{collections::BTreeMap, sync::Mutex};
#[derive(Default)]
pub struct Server { pub log: Vec<String>, pub accepts: Vec<String>, pub replies: BTreeMap<String, Vec<Json>>, pub by_key: BTreeMap<String, Json>, pub lose_answer: bool, pub ignores_keys: bool, /** a known key is answered with 409 */ pub conflicts: bool, pub refuse: BTreeMap<String, String> }
pub static CLOCK: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(1000);
pub fn now() -> i64 { CLOCK.load(std::sync::atomic::Ordering::SeqCst) }
static WORLD: Mutex<BTreeMap<String, Server>> = Mutex::new(BTreeMap::new());
pub fn at<T>(host: &str, f: impl FnOnce(&mut Server) -> T) -> T { f(WORLD.lock().unwrap_or_else(|e| e.into_inner()).entry(host.to_string()).or_default()) }
pub fn log(host: &str) -> Vec<String> { at(host, |s| s.log.clone()) }
/// HMAC-SHA256 of a text, in hex.
pub fn mac(secret: &str, text: &str) -> String { hex(&hmac(secret.as_bytes(), text.as_bytes())) }
pub fn hex(b: &[u8]) -> String { b.iter().map(|b| format!("{b:02x}")).collect() }
pub fn hmac(key: &[u8], text: &[u8]) -> [u8; 32] { let mut k = [0u8; 64]; if key.len() > 64 { k[..32].copy_from_slice(&sha256(key)) } else { k[..key.len()].copy_from_slice(key) } let with = |x: u8, m: &[u8]| sha256(&[&k.map(|b| b ^ x)[..], m].concat()); with(0x5c, &with(0x36, text)) }
/// FIPS 180-4. In the real one: the `sha2` and `hmac` crates.
pub fn sha256(m: &[u8]) -> [u8; 32] {
    let primes: Vec<u64> = (2u64..312).filter(|n| (2..*n).all(|d| n % d != 0)).collect(); let frac = |p: u64, cube: bool| { let (mut lo, mut hi) = (0u128, 1u128 << 40); let want = (p as u128) << if cube { 96 } else { 64 }; while hi - lo > 1 { let m = (lo + hi) / 2; if (if cube { m * m * m } else { m * m }) <= want { lo = m } else { hi = m } } lo as u32 }; // the constants are the fractions of roots of primes
    let k: Vec<u32> = primes[..64].iter().map(|p| frac(*p, true)).collect(); let mut h: Vec<u32> = primes[..8].iter().map(|p| frac(*p, false)).collect();
    let mut d = m.to_vec(); d.push(0x80); while d.len() % 64 != 56 { d.push(0) } d.extend((m.len() as u64 * 8).to_be_bytes());
    for c in d.chunks(64) { let mut w: Vec<u32> = c.chunks(4).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]])).collect(); for i in 16..64 { let (a, b) = (w[i - 15], w[i - 2]); w.push(w[i - 16].wrapping_add(a.rotate_right(7) ^ a.rotate_right(18) ^ (a >> 3)).wrapping_add(w[i - 7]).wrapping_add(b.rotate_right(17) ^ b.rotate_right(19) ^ (b >> 10))) }
        let mut v = h.clone(); for i in 0..64 { let (a, e) = (v[0], v[4]); let x = v[7].wrapping_add(e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25)).wrapping_add((e & v[5]) ^ (!e & v[6])).wrapping_add(k[i]).wrapping_add(w[i]); let y = (a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22)).wrapping_add((a & v[1]) ^ (a & v[2]) ^ (v[1] & v[2])); v.rotate_right(1); v[4] = v[4].wrapping_add(x); v[0] = x.wrapping_add(y); }
        for (a, b) in h.iter_mut().zip(v) { *a = a.wrapping_add(b) } }
    let mut out = [0; 32]; for (o, w) in out.chunks_mut(4).zip(h) { o.copy_from_slice(&w.to_be_bytes()) } out
}
const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
pub fn base64(b: &[u8]) -> String { b.chunks(3).map(|c| { let n = u32::from(c[0]) << 16 | u32::from(*c.get(1).unwrap_or(&0)) << 8 | u32::from(*c.get(2).unwrap_or(&0)); (0..4).map(|i| if i > c.len() { '=' } else { B64[(n >> (18 - 6 * i)) as usize & 63] as char }).collect::<String>() }).collect() }
pub fn unbase64(t: &str) -> Vec<u8> { let v: Vec<u32> = t.bytes().filter_map(|c| B64.iter().position(|b| *b == c).map(|i| i as u32)).collect(); v.chunks(4).flat_map(|c| { let n = c.iter().fold(0, |n, v| n << 6 | v) << (6 * (4 - c.len())); (0..c.len().saturating_sub(1)).map(move |i| (n >> (16 - 8 * i)) as u8).collect::<Vec<_>>() }).collect() }
