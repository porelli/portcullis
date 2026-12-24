//! Go 1.27.4's `compress/flate` decompressor (inflate.go) and
//! `compress/gzip` Reader (gunzip.go, multistream), for the agent scrape's
//! transparent gzip (vectors `agent_gather.json` `gzip` and `deflate`).
//!
//! Go's acceptance, not zlib's: a Huffman code must be complete (or a
//! single code of length 1), a distance may not reach before the start of
//! the stream's output, HLIT ≤ 286, HDIST ≤ 30, length symbols 286 / 287
//! and distance codes 30 / 31 are corrupt. Bytes are consumed one at a
//! time, as many as Go's decompressor consumes for a valid stream (Go
//! never reads past a DEFLATE stream's end), so the gzip trailer and the
//! next member start where Go's do.
//!
//! The output goes to a sink as it is made: nothing but the 32 KiB window
//! is held, and the caller's sink stops a bomb at its cap.

use std::future::Future;

use flate2::Crc;

/// A byte source: Ok(None) at its end.
pub trait ByteIn: Send {
    fn byte(&mut self) -> impl Future<Output = Result<Option<u8>, String>> + Send;
}

/// Where the output goes; an error stops the inflation (a cap).
pub trait Sink: Send {
    fn write(&mut self, b: &[u8]) -> Result<(), String>;
}

/// Go `maxMatchOffset`: the window.
const WINDOW: usize = 1 << 15;
const MAX_NUM_LIT: usize = 286;
const MAX_NUM_DIST: usize = 30;
const CODE_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

fn corrupt() -> String {
    "flate: corrupt input".to_string()
}

fn unexpected_eof() -> String {
    "unexpected EOF".to_string()
}

/// A canonical Huffman code (puff's count / symbol tables).
struct Huff {
    count: [u16; 16],
    symbol: Vec<u16>,
}

impl Huff {
    /// Go `huffmanDecoder.init`'s acceptance: complete, or a single code
    /// of length 1, or empty (fails when used).
    fn new(lengths: &[u8]) -> Option<Huff> {
        let mut count = [0u16; 16];
        let (mut min, mut max) = (0usize, 0usize);
        for &n in lengths {
            let n = usize::from(n);
            if n == 0 {
                continue;
            }
            if min == 0 || n < min {
                min = n;
            }
            max = max.max(n);
            let c = count.get_mut(n)?;
            *c = c.checked_add(1)?;
        }
        if max != 0 {
            let mut code: u64 = 0;
            for i in min..=max {
                code = code
                    .checked_shl(1)?
                    .checked_add(u64::from(*count.get(i)?))?;
            }
            let full = 1u64.checked_shl(u32::try_from(max).ok()?)?;
            if code != full && !(code == 1 && max == 1) {
                return None;
            }
        }
        // Symbols by length, then by value.
        let mut symbol = Vec::new();
        for len in 1..16u8 {
            for (s, &n) in lengths.iter().enumerate() {
                if n == len {
                    symbol.push(u16::try_from(s).ok()?);
                }
            }
        }
        Some(Huff { count, symbol })
    }

    fn fixed_lit() -> Option<Huff> {
        let mut l = [0u8; 288];
        for (i, v) in l.iter_mut().enumerate() {
            *v = match i {
                0..=143 => 8,
                144..=255 => 9,
                256..=279 => 7,
                _ => 8,
            };
        }
        Huff::new(&l)
    }
}

struct Bits<'a, B> {
    src: &'a mut B,
    b: u32,
    nb: u32,
}

impl<B: ByteIn> Bits<'_, B> {
    async fn need(&mut self, n: u32) -> Result<(), String> {
        while self.nb < n {
            let c = self.src.byte().await?.ok_or_else(unexpected_eof)?;
            self.b |= u32::from(c).checked_shl(self.nb).unwrap_or(0);
            self.nb = self.nb.saturating_add(8);
        }
        Ok(())
    }

    async fn bits(&mut self, n: u32) -> Result<u32, String> {
        self.need(n).await?;
        let mask = 1u32.checked_shl(n).map_or(u32::MAX, |m| m.wrapping_sub(1));
        let v = self.b & mask;
        self.b = self.b.checked_shr(n).unwrap_or(0);
        self.nb = self.nb.saturating_sub(n);
        Ok(v)
    }

    /// Drops the bits left in the current byte (a stored block).
    fn align(&mut self) {
        self.b = 0;
        self.nb = 0;
    }

    async fn decode(&mut self, h: &Huff) -> Result<usize, String> {
        let (mut code, mut first, mut index) = (0i64, 0i64, 0i64);
        for len in 1..16 {
            code |= i64::from(self.bits(1).await?);
            let count = i64::from(*h.count.get(len).ok_or_else(corrupt)?);
            if code.saturating_sub(count) < first {
                let i = index.saturating_add(code.saturating_sub(first));
                let s = h
                    .symbol
                    .get(usize::try_from(i).map_err(|_| corrupt())?)
                    .ok_or_else(corrupt)?;
                return Ok(usize::from(*s));
            }
            index = index.saturating_add(count);
            first = first.saturating_add(count).saturating_mul(2);
            code = code.saturating_mul(2);
        }
        Err(corrupt())
    }
}

/// The output window and sink.
struct Out<'a, S> {
    sink: &'a mut S,
    win: Vec<u8>,
    /// Bytes written by this stream (Go's histSize is min(total, 32K)).
    total: usize,
}

impl<S: Sink> Out<'_, S> {
    fn push(&mut self, b: &[u8]) -> Result<(), String> {
        self.sink.write(b)?;
        self.win.extend_from_slice(b);
        if self.win.len() > 2 * WINDOW {
            let cut = self.win.len().saturating_sub(WINDOW);
            self.win.drain(..cut);
        }
        self.total = self.total.saturating_add(b.len());
        Ok(())
    }

    fn copy(&mut self, dist: usize, len: usize) -> Result<(), String> {
        if dist > self.total.min(WINDOW) || dist == 0 {
            return Err(corrupt());
        }
        let mut chunk = Vec::with_capacity(len);
        let start = self.win.len().checked_sub(dist).ok_or_else(corrupt)?;
        for k in 0..len {
            // Overlapping copies read what they write.
            let i = start.saturating_add(k);
            let c = match self.win.get(i) {
                Some(&c) => c,
                None => *chunk
                    .get(i.saturating_sub(self.win.len()))
                    .ok_or_else(corrupt)?,
            };
            chunk.push(c);
        }
        self.push(&chunk)
    }
}

fn length_base(v: usize) -> Option<(usize, u32)> {
    // Go's table (huffmanBlock).
    let r = match v {
        257..=264 => (v.checked_sub(254)?, 0),
        265..=268 => (v.checked_mul(2)?.checked_sub(265 * 2 - 11)?, 1),
        269..=272 => (v.checked_mul(4)?.checked_sub(269 * 4 - 19)?, 2),
        273..=276 => (v.checked_mul(8)?.checked_sub(273 * 8 - 35)?, 3),
        277..=280 => (v.checked_mul(16)?.checked_sub(277 * 16 - 67)?, 4),
        281..=284 => (v.checked_mul(32)?.checked_sub(281 * 32 - 131)?, 5),
        285 => (258, 0),
        _ => return None,
    };
    Some(r)
}

/// One DEFLATE stream from `src` (`flate.NewReader` read to its EOF).
pub async fn inflate<B: ByteIn, S: Sink>(src: &mut B, sink: &mut S) -> Result<(), String> {
    let mut bits = Bits { src, b: 0, nb: 0 };
    let mut out = Out {
        sink,
        win: Vec::new(),
        total: 0,
    };
    let fixed = Huff::fixed_lit().ok_or_else(corrupt)?;
    loop {
        let fin = bits.bits(1).await? == 1;
        match bits.bits(2).await? {
            0 => {
                bits.align();
                let n = bits.bits(16).await?;
                let nn = bits.bits(16).await?;
                if n != (!nn & 0xffff) {
                    return Err(corrupt());
                }
                let mut buf = Vec::with_capacity(usize::try_from(n).map_err(|_| corrupt())?);
                for _ in 0..n {
                    buf.push(bits.src.byte().await?.ok_or_else(unexpected_eof)?);
                    if buf.len() >= 4096 {
                        out.push(&buf)?;
                        buf.clear();
                    }
                }
                out.push(&buf)?;
            }
            1 => block(&mut bits, &mut out, &fixed, None).await?,
            2 => {
                let nlit = usize::try_from(bits.bits(5).await?)
                    .map_err(|_| corrupt())?
                    .saturating_add(257);
                if nlit > MAX_NUM_LIT {
                    return Err(corrupt());
                }
                let ndist = usize::try_from(bits.bits(5).await?)
                    .map_err(|_| corrupt())?
                    .saturating_add(1);
                if ndist > MAX_NUM_DIST {
                    return Err(corrupt());
                }
                let nclen = usize::try_from(bits.bits(4).await?)
                    .map_err(|_| corrupt())?
                    .saturating_add(4);
                let mut cl = [0u8; 19];
                for &i in CODE_ORDER.iter().take(nclen) {
                    let v = u8::try_from(bits.bits(3).await?).map_err(|_| corrupt())?;
                    *cl.get_mut(i).ok_or_else(corrupt)? = v;
                }
                let h = Huff::new(&cl).ok_or_else(corrupt)?;
                let n = nlit.saturating_add(ndist);
                let mut lens = vec![0u8; n];
                let mut i = 0usize;
                while i < n {
                    let x = bits.decode(&h).await?;
                    if x < 16 {
                        *lens.get_mut(i).ok_or_else(corrupt)? =
                            u8::try_from(x).map_err(|_| corrupt())?;
                        i = i.saturating_add(1);
                        continue;
                    }
                    let (rep, nb, b) = match x {
                        16 => {
                            if i == 0 {
                                return Err(corrupt());
                            }
                            (
                                3usize,
                                2u32,
                                *lens.get(i.saturating_sub(1)).ok_or_else(corrupt)?,
                            )
                        }
                        17 => (3, 3, 0),
                        18 => (11, 7, 0),
                        _ => return Err(corrupt()),
                    };
                    let rep = rep.saturating_add(
                        usize::try_from(bits.bits(nb).await?).map_err(|_| corrupt())?,
                    );
                    if i.saturating_add(rep) > n {
                        return Err(corrupt());
                    }
                    for _ in 0..rep {
                        *lens.get_mut(i).ok_or_else(corrupt)? = b;
                        i = i.saturating_add(1);
                    }
                }
                let lit = Huff::new(lens.get(..nlit).ok_or_else(corrupt)?).ok_or_else(corrupt)?;
                let dist = Huff::new(lens.get(nlit..).ok_or_else(corrupt)?).ok_or_else(corrupt)?;
                block(&mut bits, &mut out, &lit, Some(&dist)).await?;
            }
            _ => return Err(corrupt()),
        }
        if fin {
            return Ok(());
        }
    }
}

async fn block<B: ByteIn, S: Sink>(
    bits: &mut Bits<'_, B>,
    out: &mut Out<'_, S>,
    lit: &Huff,
    dist_tree: Option<&Huff>,
) -> Result<(), String> {
    let mut lits: Vec<u8> = Vec::new();
    loop {
        let v = bits.decode(lit).await?;
        if v < 256 {
            lits.push(u8::try_from(v).map_err(|_| corrupt())?);
            if lits.len() >= 4096 {
                out.push(&lits)?;
                lits.clear();
            }
            continue;
        }
        out.push(&lits)?;
        lits.clear();
        if v == 256 {
            return Ok(());
        }
        let (base, n) = length_base(v).ok_or_else(corrupt)?;
        let length =
            base.saturating_add(usize::try_from(bits.bits(n).await?).map_err(|_| corrupt())?);
        let d = match dist_tree {
            None => {
                // A fixed distance: 5 bits, most significant first.
                let mut d = 0usize;
                for _ in 0..5 {
                    d = d.saturating_mul(2).saturating_add(
                        usize::try_from(bits.bits(1).await?).map_err(|_| corrupt())?,
                    );
                }
                d
            }
            Some(h) => bits.decode(h).await?,
        };
        let dist = match d {
            0..=3 => d.saturating_add(1),
            4..=29 => {
                let nb = u32::try_from(d.saturating_sub(2) >> 1).map_err(|_| corrupt())?;
                let extra = (d & 1) << nb;
                let extra = extra | usize::try_from(bits.bits(nb).await?).map_err(|_| corrupt())?;
                (1usize << nb.saturating_add(1))
                    .saturating_add(1)
                    .saturating_add(extra)
            }
            _ => return Err(corrupt()),
        };
        out.copy(dist, length)?;
    }
}

/// The gzip header after its first byte (Go `readHeader`): Err for
/// ErrHeader or a truncation.
async fn gzip_header<B: ByteIn>(src: &mut B, first: u8) -> Result<(), String> {
    let bad = || "gzip: invalid header".to_string();
    let mut crc = Crc::new();
    let mut h = vec![first];
    for _ in 1..10 {
        h.push(src.byte().await?.ok_or_else(unexpected_eof)?);
    }
    crc.update(&h);
    let (id1, id2, cm, flg) = (
        h.first(),
        h.get(1),
        h.get(2),
        h.get(3).copied().unwrap_or(0),
    );
    if id1 != Some(&0x1f) || id2 != Some(&0x8b) || cm != Some(&8) {
        return Err(bad());
    }
    if flg & 4 != 0 {
        let lo = src.byte().await?.ok_or_else(unexpected_eof)?;
        let hi = src.byte().await?.ok_or_else(unexpected_eof)?;
        crc.update(&[lo, hi]);
        for _ in 0..u16::from_le_bytes([lo, hi]) {
            let c = src.byte().await?.ok_or_else(unexpected_eof)?;
            crc.update(&[c]);
        }
    }
    for bit in [8u8, 16] {
        if flg & bit == 0 {
            continue;
        }
        let mut n = 0usize;
        loop {
            if n >= 512 {
                return Err(bad());
            }
            let c = src.byte().await?.ok_or_else(unexpected_eof)?;
            crc.update(&[c]);
            n = n.saturating_add(1);
            if c == 0 {
                break;
            }
        }
    }
    if flg & 2 != 0 {
        let lo = src.byte().await?.ok_or_else(unexpected_eof)?;
        let hi = src.byte().await?.ok_or_else(unexpected_eof)?;
        let [s0, s1, _, _] = crc.sum().to_le_bytes();
        if [lo, hi] != [s0, s1] {
            return Err(bad());
        }
    }
    Ok(())
}

struct GzSink<'a, S> {
    inner: &'a mut S,
    crc: Crc,
    size: u32,
}

impl<S: Sink> Sink for GzSink<'_, S> {
    fn write(&mut self, b: &[u8]) -> Result<(), String> {
        self.crc.update(b);
        self.size = self
            .size
            .wrapping_add(u32::try_from(b.len() & 0xffff_ffff).unwrap_or(0));
        self.inner.write(b)
    }
}

/// Go `gzip.NewReader` + reading to EOF (multistream): an empty input is
/// an empty body (Go's io.EOF from NewReader).
pub async fn gunzip<B: ByteIn, S: Sink>(src: &mut B, sink: &mut S) -> Result<(), String> {
    loop {
        let Some(first) = src.byte().await? else {
            return Ok(());
        };
        gzip_header(src, first).await?;
        let mut gs = GzSink {
            inner: sink,
            crc: Crc::new(),
            size: 0,
        };
        inflate(src, &mut gs).await?;
        let mut t = [0u8; 8];
        for x in t.iter_mut() {
            *x = src.byte().await?.ok_or_else(unexpected_eof)?;
        }
        let [a, b, c, d, e, f, g, h] = t;
        if u32::from_le_bytes([a, b, c, d]) != gs.crc.sum()
            || u32::from_le_bytes([e, f, g, h]) != gs.size
        {
            return Err("gzip: invalid checksum".to_string());
        }
    }
}

/// A capped buffer sink: fails once the output passes `max` bytes.
pub struct CapSink {
    pub out: Vec<u8>,
    pub max: usize,
}

impl Sink for CapSink {
    fn write(&mut self, b: &[u8]) -> Result<(), String> {
        if self.out.len().saturating_add(b.len()) > self.max {
            return Err("body too large".to_string());
        }
        self.out.extend_from_slice(b);
        Ok(())
    }
}

/// A slice as a byte source.
pub struct SliceIn<'a>(pub &'a [u8]);

impl ByteIn for SliceIn<'_> {
    #[allow(clippy::manual_async_fn)]
    fn byte(&mut self) -> impl Future<Output = Result<Option<u8>, String>> + Send {
        let r = match self.0.split_first() {
            Some((&c, rest)) => {
                self.0 = rest;
                Some(c)
            }
            None => None,
        };
        async move { Ok(r) }
    }
}

/// Polls a future that never waits (a [`SliceIn`] source) to its end.
pub fn run_ready<F: Future>(f: F) -> Option<F::Output> {
    let mut f = std::pin::pin!(f);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match f.as_mut().poll(&mut cx) {
        std::task::Poll::Ready(v) => Some(v),
        std::task::Poll::Pending => None,
    }
}
