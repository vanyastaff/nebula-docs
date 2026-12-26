//! SHA-256 and HMAC, so that proofs of letters and digests are real here. In Nebula: the `sha2` and `hmac` crates that main already has.
const K: [u32; 64] = [0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
    let mut m = data.to_vec(); m.push(0x80); while m.len() % 64 != 56 { m.push(0) } m.extend((data.len() as u64 * 8).to_be_bytes());
    for b in m.chunks_exact(64) {
        let mut w = [0u32; 64]; for (i, c) in b.chunks_exact(4).enumerate() { w[i] = u32::from_be_bytes([c[0], c[1], c[2], c[3]]) }
        for i in 16..64 { let (a, b) = (w[i - 15], w[i - 2]); w[i] = w[i - 16].wrapping_add(a.rotate_right(7) ^ a.rotate_right(18) ^ (a >> 3)).wrapping_add(w[i - 7]).wrapping_add(b.rotate_right(17) ^ b.rotate_right(19) ^ (b >> 10)) }
        let mut v = h;
        for i in 0..64 { let a = v[7].wrapping_add(v[4].rotate_right(6) ^ v[4].rotate_right(11) ^ v[4].rotate_right(25)).wrapping_add((v[4] & v[5]) ^ (!v[4] & v[6])).wrapping_add(K[i]).wrapping_add(w[i]);
            let b = (v[0].rotate_right(2) ^ v[0].rotate_right(13) ^ v[0].rotate_right(22)).wrapping_add((v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2])); v = [a.wrapping_add(b), v[0], v[1], v[2], v[3].wrapping_add(a), v[4], v[5], v[6]] }
        for i in 0..8 { h[i] = h[i].wrapping_add(v[i]) }
    }
    let mut out = [0; 32]; for (i, x) in h.iter().enumerate() { out[i * 4..i * 4 + 4].copy_from_slice(&x.to_be_bytes()) } out
}
pub fn hmac(key: &[u8], text: &[u8]) -> [u8; 32] { let mut k = [0u8; 64]; if key.len() > 64 { k[..32].copy_from_slice(&sha256(key)) } else { k[..key.len()].copy_from_slice(key) }
    let mut inner: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect(); inner.extend(text); let mut outer: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect(); outer.extend(sha256(&inner)); sha256(&outer) }
pub fn hex(b: &[u8]) -> String { b.iter().map(|b| format!("{b:02x}")).collect() }
/// A digest in the letters a-v and 0-9: what Google Calendar takes as the id of an event.
pub fn base32hex(b: &[u8]) -> String { let (mut out, mut bits, mut n) = (String::new(), 0u32, 0); for x in b { bits = bits << 8 | u32::from(*x); n += 8; while n >= 5 { n -= 5; out.push(b"0123456789abcdefghijklmnopqrstuv"[(bits >> n & 31) as usize] as char) } } out }
/// Same time for a right and a wrong text.
pub fn same_text(a: &str, b: &str) -> bool { a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0, |x, (a, b)| x | (a ^ b)) == 0 }
/// The usual alphabet and the one for addresses; what is no letter of it is left out.
pub fn unbase64(s: &str) -> Vec<u8> { let (mut out, mut bits, mut n) = (vec![], 0u32, 0); for c in s.bytes() { let v = match c { b'A'..=b'Z' => c - b'A', b'a'..=b'z' => c - b'a' + 26, b'0'..=b'9' => c - b'0' + 52, b'+' | b'-' => 62, b'/' | b'_' => 63, _ => continue }; bits = bits << 6 | u32::from(v); n += 6; if n >= 8 { n -= 8; out.push((bits >> n) as u8) } } out }
