//! sniff — Go 1.27.4's `http.DetectContentType`, ported from
//! net/http/internal/sniff.go (the WHATWG MIME sniffing table, in Go's
//! order).

/// Go `SniffLen` (sniff.go:15).
pub const SNIFF_LEN: usize = 512;

/// Go `isWS` (sniff.go:42).
fn is_ws(b: u8) -> bool {
    matches!(b, b'\t' | b'\n' | 0x0c | b'\r' | b' ')
}

/// Go `isTT` (sniff.go:52).
fn is_tt(b: u8) -> bool {
    matches!(b, b' ' | b'>')
}

enum Sig {
    /// Go `htmlSig` (sniff.go:237).
    Html(&'static [u8]),
    /// Go `maskedSig` (sniff.go:209).
    Masked {
        mask: &'static [u8],
        pat: &'static [u8],
        skip_ws: bool,
        ct: &'static str,
    },
    /// Go `exactSig` (sniff.go:197).
    Exact(&'static [u8], &'static str),
    /// Go `mp4Sig` (sniff.go:263).
    Mp4,
    /// Go `textSig` (sniff.go:290).
    Text,
}

const fn masked(mask: &'static [u8], pat: &'static [u8], ct: &'static str) -> Sig {
    Sig::Masked {
        mask,
        pat,
        skip_ws: false,
        ct,
    }
}

/// Go `sniffSignatures` (sniff.go:66).
const SIGNATURES: &[Sig] = &[
    Sig::Html(b"<!DOCTYPE HTML"),
    Sig::Html(b"<HTML"),
    Sig::Html(b"<HEAD"),
    Sig::Html(b"<SCRIPT"),
    Sig::Html(b"<IFRAME"),
    Sig::Html(b"<H1"),
    Sig::Html(b"<DIV"),
    Sig::Html(b"<FONT"),
    Sig::Html(b"<TABLE"),
    Sig::Html(b"<A"),
    Sig::Html(b"<STYLE"),
    Sig::Html(b"<TITLE"),
    Sig::Html(b"<B"),
    Sig::Html(b"<BODY"),
    Sig::Html(b"<BR"),
    Sig::Html(b"<P"),
    Sig::Html(b"<!--"),
    Sig::Masked {
        mask: b"\xFF\xFF\xFF\xFF\xFF",
        pat: b"<?xml",
        skip_ws: true,
        ct: "text/xml; charset=utf-8",
    },
    Sig::Exact(b"%PDF-", "application/pdf"),
    Sig::Exact(b"%!PS-Adobe-", "application/postscript"),
    // UTF BOMs.
    masked(b"\xFF\xFF\x00\x00", b"\xFE\xFF\x00\x00", "text/plain; charset=utf-16be"),
    masked(b"\xFF\xFF\x00\x00", b"\xFF\xFE\x00\x00", "text/plain; charset=utf-16le"),
    masked(b"\xFF\xFF\xFF\x00", b"\xEF\xBB\xBF\x00", "text/plain; charset=utf-8"),
    // Image types
    Sig::Exact(b"\x00\x00\x01\x00", "image/x-icon"),
    Sig::Exact(b"\x00\x00\x02\x00", "image/x-icon"),
    Sig::Exact(b"BM", "image/bmp"),
    Sig::Exact(b"GIF87a", "image/gif"),
    Sig::Exact(b"GIF89a", "image/gif"),
    masked(
        b"\xFF\xFF\xFF\xFF\x00\x00\x00\x00\xFF\xFF\xFF\xFF\xFF\xFF",
        b"RIFF\x00\x00\x00\x00WEBPVP",
        "image/webp",
    ),
    Sig::Exact(b"\x89PNG\x0D\x0A\x1A\x0A", "image/png"),
    Sig::Exact(b"\xFF\xD8\xFF", "image/jpeg"),
    // Audio and Video types
    masked(
        b"\xFF\xFF\xFF\xFF\x00\x00\x00\x00\xFF\xFF\xFF\xFF",
        b"FORM\x00\x00\x00\x00AIFF",
        "audio/aiff",
    ),
    masked(b"\xFF\xFF\xFF", b"ID3", "audio/mpeg"),
    masked(b"\xFF\xFF\xFF\xFF\xFF", b"OggS\x00", "application/ogg"),
    masked(
        b"\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF",
        b"MThd\x00\x00\x00\x06",
        "audio/midi",
    ),
    masked(
        b"\xFF\xFF\xFF\xFF\x00\x00\x00\x00\xFF\xFF\xFF\xFF",
        b"RIFF\x00\x00\x00\x00AVI ",
        "video/avi",
    ),
    masked(
        b"\xFF\xFF\xFF\xFF\x00\x00\x00\x00\xFF\xFF\xFF\xFF",
        b"RIFF\x00\x00\x00\x00WAVE",
        "audio/wave",
    ),
    Sig::Mp4,
    Sig::Exact(b"\x1A\x45\xDF\xA3", "video/webm"),
    // Font types
    masked(
        b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xFF\xFF",
        b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00LP",
        "application/vnd.ms-fontobject",
    ),
    Sig::Exact(b"\x00\x01\x00\x00", "font/ttf"),
    Sig::Exact(b"OTTO", "font/otf"),
    Sig::Exact(b"ttcf", "font/collection"),
    Sig::Exact(b"wOFF", "font/woff"),
    Sig::Exact(b"wOF2", "font/woff2"),
    // Archive types
    Sig::Exact(b"\x1F\x8B\x08", "application/x-gzip"),
    Sig::Exact(b"PK\x03\x04", "application/zip"),
    Sig::Exact(b"Rar!\x1A\x07\x00", "application/x-rar-compressed"), // RAR v1.5-v4.0
    Sig::Exact(b"Rar!\x1A\x07\x01\x00", "application/x-rar-compressed"), // RAR v5+
    Sig::Exact(b"\x00\x61\x73\x6D", "application/wasm"),
    Sig::Text, // should be last
];

impl Sig {
    fn matches(&self, data: &[u8], first_non_ws: usize) -> Option<&'static str> {
        let rest = data.get(first_non_ws..).unwrap_or_default();
        match *self {
            Sig::Exact(sig, ct) => data.starts_with(sig).then_some(ct),
            Sig::Masked {
                mask,
                pat,
                skip_ws,
                ct,
            } => {
                let data = if skip_ws { rest } else { data };
                if pat.len() != mask.len() || data.len() < pat.len() {
                    return None;
                }
                pat.iter()
                    .zip(mask)
                    .zip(data)
                    .all(|((&pb, &mb), &db)| db & mb == pb)
                    .then_some(ct)
            }
            Sig::Html(h) => {
                if rest.len() < h.len().saturating_add(1) {
                    return None;
                }
                for (&b, &db) in h.iter().zip(rest) {
                    let db = if b.is_ascii_uppercase() {
                        db & 0xDF
                    } else {
                        db
                    };
                    if b != db {
                        return None;
                    }
                }
                // Next byte must be a tag-terminating byte(0xTT).
                rest.get(h.len())
                    .is_some_and(|&c| is_tt(c))
                    .then_some("text/html; charset=utf-8")
            }
            Sig::Mp4 => mp4_match(data),
            Sig::Text => {
                // c.f. section 5, step 4.
                rest.iter()
                    .all(|&b| {
                        !(b <= 0x08
                            || b == 0x0B
                            || (0x0E..=0x1A).contains(&b)
                            || (0x1C..=0x1F).contains(&b))
                    })
                    .then_some("text/plain; charset=utf-8")
            }
        }
    }
}

/// Go `mp4Sig.match` (sniff.go:265).
fn mp4_match(data: &[u8]) -> Option<&'static str> {
    // https://mimesniff.spec.whatwg.org/#signature-for-mp4
    // c.f. section 6.2.1
    if data.len() < 12 {
        return None;
    }
    let size_bytes: [u8; 4] = data.get(..4)?.try_into().ok()?;
    let box_size = usize::try_from(u32::from_be_bytes(size_bytes)).ok()?;
    if data.len() < box_size || box_size % 4 != 0 {
        return None;
    }
    if data.get(4..8)? != b"ftyp" {
        return None;
    }
    let mut st = 8usize;
    while st < box_size {
        if st != 12 {
            // Ignores the four bytes that correspond to the version
            // number of the "major brand".
            if data.get(st..st.saturating_add(3))? == b"mp4" {
                return Some("video/mp4");
            }
        }
        st = st.saturating_add(4);
    }
    None
}

/// Go `DetectContentType` (sniff.go:21): at most the first 512 bytes,
/// `application/octet-stream` when nothing matches.
pub fn detect_content_type(data: &[u8]) -> &'static str {
    let data = data.get(..SNIFF_LEN).unwrap_or(data);
    // Index of the first non-whitespace byte in data.
    let first_non_ws = data.iter().position(|&b| !is_ws(b)).unwrap_or(data.len());
    SIGNATURES
        .iter()
        .find_map(|sig| sig.matches(data, first_non_ws))
        .unwrap_or("application/octet-stream") // fallback
}
