//! Small, panic-free helpers for reading little-endian primitives out of a
//! byte slice. Every accessor is bounds-checked and returns `None` on overflow
//! so that a malformed or truncated PE file can never crash the analyzer.

/// A cursor over a byte slice that reads little-endian integers safely.
pub struct Reader<'a> {
    data: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Reader { data }
    }

    #[allow(dead_code)]
    pub fn len(&self) -> usize {
        self.data.len()
    }

    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    pub fn u8(&self, off: usize) -> Option<u8> {
        self.data.get(off).copied()
    }

    pub fn u16(&self, off: usize) -> Option<u16> {
        let b = self.data.get(off..off + 2)?;
        Some(u16::from_le_bytes([b[0], b[1]]))
    }

    pub fn u32(&self, off: usize) -> Option<u32> {
        let b = self.data.get(off..off + 4)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn u64(&self, off: usize) -> Option<u64> {
        let b = self.data.get(off..off + 8)?;
        Some(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    /// Read a NUL-terminated ASCII string starting at `off`, up to `max` bytes.
    pub fn cstr(&self, off: usize, max: usize) -> Option<String> {
        let end = (off + max).min(self.data.len());
        let slice = self.data.get(off..end)?;
        let nul = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
        Some(String::from_utf8_lossy(&slice[..nul]).into_owned())
    }

    #[allow(dead_code)]
    pub fn bytes(&self) -> &'a [u8] {
        self.data
    }
}

/// Shannon entropy (bits/byte, 0.0..=8.0) of a buffer. Values above ~7.2 are a
/// strong signal that the data is compressed, encrypted or packed.
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut entropy = 0.0;
    for &c in counts.iter() {
        if c == 0 {
            continue;
        }
        let p = c as f64 / len;
        entropy -= p * p.log2();
    }
    entropy
}

/// Case-insensitive `contains` for ASCII haystacks.
pub fn contains_ascii_ci(haystack: &[u8], needle: &str) -> bool {
    let n = needle.as_bytes();
    if n.is_empty() || haystack.len() < n.len() {
        return false;
    }
    let lower = |c: u8| c.to_ascii_lowercase();
    haystack
        .windows(n.len())
        .any(|w| w.iter().map(|&c| lower(c)).eq(n.iter().map(|&c| lower(c))))
}
