//! Hardware-accelerated x86_64 inline assembly (`core::arch::asm!`) and AVX2 SIMD
//! kernels for ultra-fast byte histogramming, Shannon entropy calculation,
//! differential XOR obfuscation detection, and rolling hashing.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CpuCapabilities {
    pub arch: String,
    pub cpu_brand: String,
    pub logical_cores: usize,
    pub sse42: bool,
    pub avx2: bool,
    pub aes_ni: bool,
    pub sha_ni: bool,
    pub popcnt: bool,
    pub asm_kernels_active: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct EntropyMetrics {
    pub shannon_entropy: f64,
    pub chi_square: f64,
    pub unique_bytes: usize,
}

/// Detect CPU SIMD / hardware security extensions at runtime.
pub fn detect_cpu_capabilities() -> CpuCapabilities {
    let logical_cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);

    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        let sse42 = std::is_x86_feature_detected!("sse4.2");
        let avx2 = std::is_x86_feature_detected!("avx2");
        let aes_ni = std::is_x86_feature_detected!("aes");
        let sha_ni = std::is_x86_feature_detected!("sha");
        let popcnt = std::is_x86_feature_detected!("popcnt");
        let cpu_brand = read_x86_brand_string();
        CpuCapabilities {
            arch: std::env::consts::ARCH.to_string(),
            cpu_brand,
            logical_cores,
            sse42,
            avx2,
            aes_ni,
            sha_ni,
            popcnt,
            asm_kernels_active: cfg!(target_arch = "x86_64"),
        }
    }

    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    {
        CpuCapabilities {
            arch: std::env::consts::ARCH.to_string(),
            cpu_brand: "Generic CPU".to_string(),
            logical_cores,
            sse42: false,
            avx2: false,
            aes_ni: false,
            sha_ni: false,
            popcnt: false,
            asm_kernels_active: false,
        }
    }
}

#[cfg(target_arch = "x86_64")]
fn read_x86_brand_string() -> String {
    use core::arch::x86_64::__cpuid;
    let max_ext = __cpuid(0x8000_0000).eax;
    if max_ext < 0x8000_0004 {
        let vendor = __cpuid(0);
        let mut bytes = [0u8; 12];
        bytes[0..4].copy_from_slice(&vendor.ebx.to_le_bytes());
        bytes[4..8].copy_from_slice(&vendor.edx.to_le_bytes());
        bytes[8..12].copy_from_slice(&vendor.ecx.to_le_bytes());
        return String::from_utf8_lossy(&bytes).trim().to_string();
    }

    let mut raw = [0u8; 48];
    for (idx, leaf) in [0x8000_0002u32, 0x8000_0003u32, 0x8000_0004u32]
        .iter()
        .enumerate()
    {
        let res = __cpuid(*leaf);
        let base = idx * 16;
        raw[base..base + 4].copy_from_slice(&res.eax.to_le_bytes());
        raw[base + 4..base + 8].copy_from_slice(&res.ebx.to_le_bytes());
        raw[base + 8..base + 12].copy_from_slice(&res.ecx.to_le_bytes());
        raw[base + 12..base + 16].copy_from_slice(&res.edx.to_le_bytes());
    }
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..end]).trim().to_string()
}

#[cfg(target_arch = "x86")]
fn read_x86_brand_string() -> String {
    "x86 CPU".to_string()
}

/// Compute a 256-bin byte frequency histogram using a 4-way unrolled x86_64
/// inline assembly hot loop (zero bounds checks), with scalar tail handling.
#[inline]
pub fn fast_byte_histogram(data: &[u8]) -> [u64; 256] {
    let mut hist = [0u64; 256];
    if data.is_empty() {
        return hist;
    }

    #[cfg(target_arch = "x86_64")]
    {
        let chunks = data.len() / 4;
        let rem = data.len() % 4;
        if chunks > 0 {
            let ptr = data.as_ptr();
            let count = chunks;
            let hist_ptr = hist.as_mut_ptr();
            // SAFETY: `ptr` reads `chunks * 4 <= data.len()` valid bytes; `hist_ptr`
            // points to a valid `[u64; 256]` buffer and every zero-extended byte
            // index is strictly in `0..256`.
            unsafe {
                core::arch::asm!(
                    "2:",
                    "movzx {b0}, byte ptr [{ptr}]",
                    "movzx {b1}, byte ptr [{ptr} + 1]",
                    "movzx {b2}, byte ptr [{ptr} + 2]",
                    "movzx {b3}, byte ptr [{ptr} + 3]",
                    "add qword ptr [{hist} + {b0}*8], 1",
                    "add qword ptr [{hist} + {b1}*8], 1",
                    "add qword ptr [{hist} + {b2}*8], 1",
                    "add qword ptr [{hist} + {b3}*8], 1",
                    "add {ptr}, 4",
                    "sub {cnt}, 1",
                    "jnz 2b",
                    ptr = inout(reg) ptr => _,
                    cnt = inout(reg) count => _,
                    hist = in(reg) hist_ptr,
                    b0 = out(reg) _,
                    b1 = out(reg) _,
                    b2 = out(reg) _,
                    b3 = out(reg) _,
                    options(nostack)
                );
            }
        }
        let tail_start = chunks * 4;
        for &b in &data[tail_start..tail_start + rem] {
            hist[b as usize] += 1;
        }
        return hist;
    }

    #[cfg(not(target_arch = "x86_64"))]
    {
        for &b in data {
            hist[b as usize] += 1;
        }
        hist
    }
}

/// Scalar reference histogram used for cross-verification in tests.
pub fn scalar_byte_histogram(data: &[u8]) -> [u64; 256] {
    let mut hist = [0u64; 256];
    for &b in data {
        hist[b as usize] += 1;
    }
    hist
}

/// Compute Shannon entropy in `[0.0, 8.0]`, chi-square statistic, and unique byte count.
pub fn analyze_entropy(data: &[u8]) -> EntropyMetrics {
    if data.is_empty() {
        return EntropyMetrics {
            shannon_entropy: 0.0,
            chi_square: 0.0,
            unique_bytes: 0,
        };
    }

    let hist = fast_byte_histogram(data);
    let len_f = data.len() as f64;
    let expected = len_f / 256.0;
    let mut entropy = 0.0f64;
    let mut chi_square = 0.0f64;
    let mut unique_bytes = 0usize;

    for &count in &hist {
        if count > 0 {
            unique_bytes += 1;
            let p = (count as f64) / len_f;
            entropy -= p * p.log2();
        }
        let diff = (count as f64) - expected;
        chi_square += (diff * diff) / expected;
    }

    EntropyMetrics {
        shannon_entropy: entropy.clamp(0.0, 8.0),
        chi_square,
        unique_bytes,
    }
}

/// Convenience wrapper returning Shannon entropy in `[0.0, 8.0]`.
#[inline]
pub fn fast_shannon_entropy(data: &[u8]) -> f64 {
    analyze_entropy(data).shannon_entropy
}

/// Differential single-byte XOR pattern scanner (`key in 1..=255`).
///
/// Uses an AVX2 SIMD differential filter (`haystack[i] ^ haystack[i+1] == needle[0] ^ needle[1]`)
/// to scan at memory bandwidth in a single pass, falling back to scalar on short buffers
/// or CPUs without AVX2. Returns `Some((xor_key, offset))` on first match.
pub fn scan_single_byte_xor(haystack: &[u8], needle: &[u8]) -> Option<(u8, usize)> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }

    if needle.len() == 1 {
        for (idx, &b) in haystack.iter().enumerate() {
            let key = b ^ needle[0];
            if key != 0 {
                return Some((key, idx));
            }
        }
        return None;
    }

    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        if std::is_x86_feature_detected!("avx2") && haystack.len() >= needle.len() + 33 {
            // SAFETY: Runtime feature check confirmed AVX2 support.
            return unsafe { scan_single_byte_xor_avx2(haystack, needle) };
        }
    }

    scan_single_byte_xor_scalar(haystack, needle)
}

#[inline]
pub fn scan_single_byte_xor_scalar(haystack: &[u8], needle: &[u8]) -> Option<(u8, usize)> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    if needle.len() == 1 {
        for (idx, &b) in haystack.iter().enumerate() {
            let key = b ^ needle[0];
            if key != 0 {
                return Some((key, idx));
            }
        }
        return None;
    }
    let diff01 = needle[0] ^ needle[1];
    let limit = haystack.len() - needle.len();
    for i in 0..=limit {
        if (haystack[i] ^ haystack[i + 1]) == diff01 {
            let key = haystack[i] ^ needle[0];
            if key != 0 && verify_xor_match(&haystack[i..i + needle.len()], needle, key) {
                return Some((key, i));
            }
        }
    }
    None
}

#[inline]
fn verify_xor_match(slice: &[u8], needle: &[u8], key: u8) -> bool {
    for (&h, &n) in slice.iter().zip(needle.iter()) {
        if (h ^ key) != n {
            return false;
        }
    }
    true
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
unsafe fn scan_single_byte_xor_avx2(haystack: &[u8], needle: &[u8]) -> Option<(u8, usize)> {
    #[cfg(target_arch = "x86_64")]
    use core::arch::x86_64::*;
    #[cfg(target_arch = "x86")]
    use core::arch::x86::*;

    let diff01 = (needle[0] ^ needle[1]) as i8;
    let target = _mm256_set1_epi8(diff01);
    let limit = haystack.len() - needle.len();
    let mut i = 0usize;

    // Ensure `i + 32` is valid for `haystack[i + 1 .. i + 33]`
    while i + 32 <= limit {
        // SAFETY: `i + 33 <= haystack.len()` because `limit = haystack.len() - needle.len()` and `needle.len() >= 2`.
        let v0 = unsafe { _mm256_loadu_si256(haystack.as_ptr().add(i) as *const __m256i) };
        let v1 = unsafe { _mm256_loadu_si256(haystack.as_ptr().add(i + 1) as *const __m256i) };
        let xored = _mm256_xor_si256(v0, v1);
        let cmp = _mm256_cmpeq_epi8(xored, target);
        let mut mask = _mm256_movemask_epi8(cmp) as u32;

        while mask != 0 {
            let bit = mask.trailing_zeros() as usize;
            let pos = i + bit;
            let key = haystack[pos] ^ needle[0];
            if key != 0 && verify_xor_match(&haystack[pos..pos + needle.len()], needle, key) {
                return Some((key, pos));
            }
            mask &= mask - 1;
        }
        i += 32;
    }

    while i <= limit {
        if (haystack[i] ^ haystack[i + 1]) == (needle[0] ^ needle[1]) {
            let key = haystack[i] ^ needle[0];
            if key != 0 && verify_xor_match(&haystack[i..i + needle.len()], needle, key) {
                return Some((key, i));
            }
        }
        i += 1;
    }

    None
}

/// Fast 64-bit FNV-1a rolling fingerprint implemented with x86_64 inline assembly.
pub fn fast_rolling_hash_asm(data: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    if data.is_empty() {
        return hash;
    }

    #[cfg(target_arch = "x86_64")]
    {
        let ptr = data.as_ptr();
        let len = data.len();
        let prime: u64 = 0x00000100000001B3;
        // SAFETY: `ptr` iterates exactly `len` bytes inside `data`.
        unsafe {
            core::arch::asm!(
                "2:",
                "movzx {tmp}, byte ptr [{ptr}]",
                "xor {h}, {tmp}",
                "imul {h}, {prime}",
                "add {ptr}, 1",
                "sub {cnt}, 1",
                "jnz 2b",
                h = inout(reg) hash,
                ptr = inout(reg) ptr => _,
                cnt = inout(reg) len => _,
                prime = in(reg) prime,
                tmp = out(reg) _,
                options(nostack)
            );
        }
        return hash;
    }

    #[cfg(not(target_arch = "x86_64"))]
    {
        for &b in data {
            hash ^= b as u64;
            hash = hash.wrapping_mul(0x00000100000001B3);
        }
        hash
    }
}

/// Scalar FNV-1a reference for verification.
pub fn scalar_rolling_hash(data: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in data {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x00000100000001B3);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cpu_capabilities() {
        let caps = detect_cpu_capabilities();
        assert!(caps.logical_cores >= 1);
        assert!(!caps.arch.is_empty());
    }

    #[test]
    fn test_histogram_asm_matches_scalar() {
        for size in [0usize, 1, 2, 3, 4, 5, 31, 63, 255, 4099, 65537] {
            let buf: Vec<u8> = (0..size).map(|i| ((i * 73 + 19) % 256) as u8).collect();
            let asm_hist = fast_byte_histogram(&buf);
            let scalar_hist = scalar_byte_histogram(&buf);
            assert_eq!(asm_hist, scalar_hist, "mismatch at size {size}");
        }
    }

    #[test]
    fn test_entropy_bounds() {
        let zero_buf = vec![0u8; 4096];
        assert_eq!(fast_shannon_entropy(&zero_buf), 0.0);

        let uniform_buf: Vec<u8> = (0..4096).map(|i| (i % 256) as u8).collect();
        let ent = fast_shannon_entropy(&uniform_buf);
        assert!((ent - 8.0).abs() < 1e-6, "expected 8.0, got {ent}");
    }

    #[test]
    fn test_xor_scanner_avx2_and_scalar() {
        let mut payload = vec![0x90u8; 512];
        let secret = b"This program cannot be run in DOS mode";
        let key = 0x5Au8;
        let offset = 137usize;
        for (i, &b) in secret.iter().enumerate() {
            payload[offset + i] = b ^ key;
        }

        let simd_res = scan_single_byte_xor(&payload, secret);
        let scalar_res = scan_single_byte_xor_scalar(&payload, secret);
        assert_eq!(simd_res, Some((key, offset)));
        assert_eq!(simd_res, scalar_res);
    }

    #[test]
    fn test_xor_scanner_ignores_plaintext_key_zero() {
        let buf = b"hello This program cannot be run in DOS mode world";
        assert_eq!(
            scan_single_byte_xor(buf, b"This program cannot be run in DOS mode"),
            None
        );
    }

    #[test]
    fn test_rolling_hash_asm_matches_scalar() {
        let buf: Vec<u8> = (0..1027).map(|i| ((i * 31) ^ 0xA5) as u8).collect();
        assert_eq!(fast_rolling_hash_asm(&buf), scalar_rolling_hash(&buf));
        assert_eq!(fast_rolling_hash_asm(&[]), scalar_rolling_hash(&[]));
    }
}
