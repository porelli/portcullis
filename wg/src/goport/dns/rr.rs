//! Resource records: the header (`RR_Header`), `TypeToRR` as one table of
//! field kinds ([`TYPES`], the struct tags of types.go), the generated
//! field codecs of zmsg.go / ztypes.go run over that table, and RFC 3597
//! for every other type (`UnpackRR`, `UnpackRRWithHeader`, `packRR`,
//! `len`).

use super::compress::{domain_name_len, pack_domain_name, unpack_domain_name, LenMap, PackMap};
use super::edns::{opts_len, pack_opts, unpack_opts, EdnsOpt};
use super::rdata::{
    b64_decoded_len, pack_a, pack_aaaa, pack_any, pack_apl, pack_b32, pack_b64, pack_gateway,
    pack_hex, pack_names, pack_nsec, pack_octet_string, pack_svcb, pack_txt, pack_txt_string,
    pack_u16, pack_u32, pack_u48, pack_u64, pack_u8, put, type_bitmap_len, unpack_a, unpack_aaaa,
    unpack_any, unpack_apl, unpack_b32, unpack_b64, unpack_gateway, unpack_hex, unpack_names,
    unpack_nsec, unpack_string, unpack_svcb, unpack_txt, unpack_u16, unpack_u32, unpack_u48,
    unpack_u64, unpack_u8, AplPrefix, SvcbKv,
};
use super::{add, derr, sub, ERR_RDATA};

/// `RR_Header`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RrHeader {
    pub name: String,
    pub rrtype: u16,
    pub class: u16,
    pub ttl: u32,
    /// As unpacked; pack writes the real length.
    pub rdlength: u16,
}

/// A field's struct tag (and Go type where the tag is empty).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    U8,
    U16,
    U32,
    U64,
    /// `uint48`.
    U48,
    /// `a` (net.IP).
    A,
    /// `aaaa` (net.IP).
    Aaaa,
    /// `cdomain-name`: compressed when the message is.
    CName,
    /// `domain-name`: never compressed (still a compression target).
    Name,
    /// `[]string` `domain-name`.
    Names,
    /// An untagged string: a character string.
    Str,
    /// `[]string` `txt`.
    Txt,
    /// `base64` (to the rdata's end).
    B64,
    /// `hex` (to the rdata's end).
    Hex,
    /// `any`: raw bytes to the rdata's end.
    Any,
    /// `octet`: raw bytes to the message's end (= the rdata's end).
    Octet,
    /// `size-hex:<field>` (the length field's index).
    SizeHex(usize),
    /// `size-hex:SaltLength`: as SizeHex, but `-` packs nothing.
    Salt(usize),
    /// `size-base32:<field>`.
    SizeB32(usize),
    /// `size-base64:<field>`.
    SizeB64(usize),
    /// `nsec`.
    Nsec,
    /// `opt`.
    Opt,
    /// `pairs`.
    Pairs,
    /// `apl`.
    Apl,
    /// `-` on GatewayAddr: filled by the next field.
    GwAddr,
    /// `ipsechost` / `amtrelayhost` (the GatewayType field's index; the
    /// address is the field before this one).
    GwHost(usize),
}

impl Kind {
    /// A Go slice field: no early-return check after it.
    fn is_slice(self) -> bool {
        matches!(
            self,
            Kind::Txt | Kind::Opt | Kind::Nsec | Kind::Pairs | Kind::Names | Kind::Apl
        )
    }

    fn zero(self) -> Val {
        match self {
            Kind::U8 | Kind::U16 | Kind::U32 | Kind::U64 | Kind::U48 => Val::N(0),
            Kind::A | Kind::Aaaa | Kind::GwAddr => Val::Ip(Vec::new()),
            Kind::Any | Kind::Octet => Val::B(Vec::new()),
            Kind::Txt | Kind::Names => Val::L(Vec::new()),
            Kind::Nsec => Val::T(Vec::new()),
            Kind::Opt => Val::O(Vec::new()),
            Kind::Pairs => Val::P(Vec::new()),
            Kind::Apl => Val::Ap(Vec::new()),
            Kind::CName
            | Kind::Name
            | Kind::Str
            | Kind::B64
            | Kind::Hex
            | Kind::SizeHex(_)
            | Kind::Salt(_)
            | Kind::SizeB32(_)
            | Kind::SizeB64(_)
            | Kind::GwHost(_) => Val::S(String::new()),
        }
    }
}

/// A field's value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Val {
    /// Every integer kind.
    N(u64),
    /// net.IP (empty = nil).
    Ip(Vec<u8>),
    /// Names, character strings (escaped), hex / base64 / base32 text.
    S(String),
    /// Raw Go-string bytes (`any`, `octet`).
    B(Vec<u8>),
    /// `[]string`.
    L(Vec<String>),
    /// A type bitmap.
    T(Vec<u16>),
    O(Vec<EdnsOpt>),
    P(Vec<SvcbKv>),
    Ap(Vec<AplPrefix>),
}

/// One `TypeToRR` entry: the code, the Go type name (errors name it) and
/// its fields after the header.
#[derive(Debug, PartialEq, Eq)]
pub struct TypeSpec {
    pub code: u16,
    pub name: &'static str,
    pub fields: &'static [(&'static str, Kind)],
}

macro_rules! spec {
    ($code:expr, $name:expr, [$(($f:expr, $k:expr)),* $(,)?]) => {
        TypeSpec { code: $code, name: $name, fields: &[$(($f, $k)),*] }
    };
}

use Kind::{
    Any, Apl, Hex, Names, Nsec, Octet, Pairs, Salt, SizeB32, SizeB64, SizeHex, Str, Txt, A, B64,
    U16, U32, U48, U64, U8,
};
const CN: Kind = Kind::CName;
const DN: Kind = Kind::Name;

const RRSIG_FIELDS: &[(&str, Kind)] = &[
    ("TypeCovered", U16),
    ("Algorithm", U8),
    ("Labels", U8),
    ("OrigTtl", U32),
    ("Expiration", U32),
    ("Inception", U32),
    ("KeyTag", U16),
    ("SignerName", DN),
    ("Signature", B64),
];
const DNSKEY_FIELDS: &[(&str, Kind)] = &[
    ("Flags", U16),
    ("Protocol", U8),
    ("Algorithm", U8),
    ("PublicKey", B64),
];
const DS_FIELDS: &[(&str, Kind)] = &[
    ("KeyTag", U16),
    ("Algorithm", U8),
    ("DigestType", U8),
    ("Digest", Hex),
];
const NSEC_FIELDS: &[(&str, Kind)] = &[("NextDomain", DN), ("TypeBitMap", Nsec)];
const TLSA_FIELDS: &[(&str, Kind)] = &[
    ("Usage", U8),
    ("Selector", U8),
    ("MatchingType", U8),
    ("Certificate", Hex),
];
const SVCB_FIELDS: &[(&str, Kind)] = &[("Priority", U16), ("Target", DN), ("Value", Pairs)];

/// `TypeToRR` (miekg/dns v1.1.74, every entry), in code order.
pub static TYPES: &[TypeSpec] = &[
    spec!(1, "A", [("A", A)]),
    spec!(2, "NS", [("Ns", CN)]),
    spec!(3, "MD", [("Md", CN)]),
    spec!(4, "MF", [("Mf", CN)]),
    spec!(5, "CNAME", [("Target", CN)]),
    spec!(
        6,
        "SOA",
        [
            ("Ns", CN),
            ("Mbox", CN),
            ("Serial", U32),
            ("Refresh", U32),
            ("Retry", U32),
            ("Expire", U32),
            ("Minttl", U32)
        ]
    ),
    spec!(7, "MB", [("Mb", CN)]),
    spec!(8, "MG", [("Mg", CN)]),
    spec!(9, "MR", [("Mr", CN)]),
    spec!(10, "NULL", [("Data", Any)]),
    spec!(12, "PTR", [("Ptr", CN)]),
    spec!(13, "HINFO", [("Cpu", Str), ("Os", Str)]),
    spec!(14, "MINFO", [("Rmail", CN), ("Email", CN)]),
    spec!(15, "MX", [("Preference", U16), ("Mx", CN)]),
    spec!(16, "TXT", [("Txt", Txt)]),
    spec!(17, "RP", [("Mbox", DN), ("Txt", DN)]),
    spec!(18, "AFSDB", [("Subtype", U16), ("Hostname", DN)]),
    spec!(19, "X25", [("PSDNAddress", Str)]),
    spec!(20, "ISDN", [("Address", Str), ("SubAddress", Str)]),
    spec!(21, "RT", [("Preference", U16), ("Host", DN)]),
    spec!(23, "NSAPPTR", [("Ptr", DN)]),
    TypeSpec {
        code: 24,
        name: "SIG",
        fields: RRSIG_FIELDS,
    },
    TypeSpec {
        code: 25,
        name: "KEY",
        fields: DNSKEY_FIELDS,
    },
    spec!(
        26,
        "PX",
        [("Preference", U16), ("Map822", DN), ("Mapx400", DN)]
    ),
    spec!(
        27,
        "GPOS",
        [("Longitude", Str), ("Latitude", Str), ("Altitude", Str)]
    ),
    spec!(28, "AAAA", [("AAAA", Kind::Aaaa)]),
    spec!(
        29,
        "LOC",
        [
            ("Version", U8),
            ("Size", U8),
            ("HorizPre", U8),
            ("VertPre", U8),
            ("Latitude", U32),
            ("Longitude", U32),
            ("Altitude", U32)
        ]
    ),
    TypeSpec {
        code: 30,
        name: "NXT",
        fields: NSEC_FIELDS,
    },
    spec!(31, "EID", [("Endpoint", Hex)]),
    spec!(32, "NIMLOC", [("Locator", Hex)]),
    spec!(
        33,
        "SRV",
        [
            ("Priority", U16),
            ("Weight", U16),
            ("Port", U16),
            ("Target", DN)
        ]
    ),
    spec!(
        35,
        "NAPTR",
        [
            ("Order", U16),
            ("Preference", U16),
            ("Flags", Str),
            ("Service", Str),
            ("Regexp", Str),
            ("Replacement", DN)
        ]
    ),
    spec!(36, "KX", [("Preference", U16), ("Exchanger", DN)]),
    spec!(
        37,
        "CERT",
        [
            ("Type", U16),
            ("KeyTag", U16),
            ("Algorithm", U8),
            ("Certificate", B64)
        ]
    ),
    spec!(39, "DNAME", [("Target", DN)]),
    spec!(41, "OPT", [("Option", Kind::Opt)]),
    spec!(42, "APL", [("Prefixes", Apl)]),
    TypeSpec {
        code: 43,
        name: "DS",
        fields: DS_FIELDS,
    },
    spec!(
        44,
        "SSHFP",
        [("Algorithm", U8), ("Type", U8), ("FingerPrint", Hex)]
    ),
    spec!(
        45,
        "IPSECKEY",
        [
            ("Precedence", U8),
            ("GatewayType", U8),
            ("Algorithm", U8),
            ("GatewayAddr", Kind::GwAddr),
            ("GatewayHost", Kind::GwHost(1)),
            ("PublicKey", B64)
        ]
    ),
    TypeSpec {
        code: 46,
        name: "RRSIG",
        fields: RRSIG_FIELDS,
    },
    TypeSpec {
        code: 47,
        name: "NSEC",
        fields: NSEC_FIELDS,
    },
    TypeSpec {
        code: 48,
        name: "DNSKEY",
        fields: DNSKEY_FIELDS,
    },
    spec!(49, "DHCID", [("Digest", B64)]),
    spec!(
        50,
        "NSEC3",
        [
            ("Hash", U8),
            ("Flags", U8),
            ("Iterations", U16),
            ("SaltLength", U8),
            ("Salt", Salt(3)),
            ("HashLength", U8),
            ("NextDomain", SizeB32(5)),
            ("TypeBitMap", Nsec)
        ]
    ),
    spec!(
        51,
        "NSEC3PARAM",
        [
            ("Hash", U8),
            ("Flags", U8),
            ("Iterations", U16),
            ("SaltLength", U8),
            ("Salt", Salt(3))
        ]
    ),
    TypeSpec {
        code: 52,
        name: "TLSA",
        fields: TLSA_FIELDS,
    },
    TypeSpec {
        code: 53,
        name: "SMIMEA",
        fields: TLSA_FIELDS,
    },
    spec!(
        55,
        "HIP",
        [
            ("HitLength", U8),
            ("PublicKeyAlgorithm", U8),
            ("PublicKeyLength", U16),
            ("Hit", SizeHex(0)),
            ("PublicKey", SizeB64(2)),
            ("RendezvousServers", Names)
        ]
    ),
    spec!(56, "NINFO", [("ZSData", Txt)]),
    TypeSpec {
        code: 57,
        name: "RKEY",
        fields: DNSKEY_FIELDS,
    },
    spec!(58, "TALINK", [("PreviousName", DN), ("NextName", DN)]),
    TypeSpec {
        code: 59,
        name: "CDS",
        fields: DS_FIELDS,
    },
    TypeSpec {
        code: 60,
        name: "CDNSKEY",
        fields: DNSKEY_FIELDS,
    },
    spec!(61, "OPENPGPKEY", [("PublicKey", B64)]),
    spec!(
        62,
        "CSYNC",
        [("Serial", U32), ("Flags", U16), ("TypeBitMap", Nsec)]
    ),
    spec!(
        63,
        "ZONEMD",
        [
            ("Serial", U32),
            ("Scheme", U8),
            ("Hash", U8),
            ("Digest", Hex)
        ]
    ),
    TypeSpec {
        code: 64,
        name: "SVCB",
        fields: SVCB_FIELDS,
    },
    TypeSpec {
        code: 65,
        name: "HTTPS",
        fields: SVCB_FIELDS,
    },
    spec!(99, "SPF", [("Txt", Txt)]),
    spec!(100, "UINFO", [("Uinfo", Str)]),
    spec!(101, "UID", [("Uid", U32)]),
    spec!(102, "GID", [("Gid", U32)]),
    spec!(104, "NID", [("Preference", U16), ("NodeID", U64)]),
    spec!(105, "L32", [("Preference", U16), ("Locator32", A)]),
    spec!(106, "L64", [("Preference", U16), ("Locator64", U64)]),
    spec!(107, "LP", [("Preference", U16), ("Fqdn", DN)]),
    spec!(108, "EUI48", [("Address", U48)]),
    spec!(109, "EUI64", [("Address", U64)]),
    spec!(128, "NXNAME", []),
    spec!(
        249,
        "TKEY",
        [
            ("Algorithm", DN),
            ("Inception", U32),
            ("Expiration", U32),
            ("Mode", U16),
            ("Error", U16),
            ("KeySize", U16),
            ("Key", SizeHex(5)),
            ("OtherLen", U16),
            ("OtherData", SizeHex(7))
        ]
    ),
    spec!(
        250,
        "TSIG",
        [
            ("Algorithm", DN),
            ("TimeSigned", U48),
            ("Fudge", U16),
            ("MACSize", U16),
            ("MAC", SizeHex(3)),
            ("OrigId", U16),
            ("Error", U16),
            ("OtherLen", U16),
            ("OtherData", SizeHex(7))
        ]
    ),
    spec!(255, "ANY", []),
    spec!(
        256,
        "URI",
        [("Priority", U16), ("Weight", U16), ("Target", Octet)]
    ),
    spec!(257, "CAA", [("Flag", U8), ("Tag", Str), ("Value", Octet)]),
    spec!(258, "AVC", [("Txt", Txt)]),
    spec!(
        260,
        "AMTRELAY",
        [
            ("Precedence", U8),
            ("GatewayType", U8),
            ("GatewayAddr", Kind::GwAddr),
            ("GatewayHost", Kind::GwHost(1))
        ]
    ),
    spec!(261, "RESINFO", [("Txt", Txt)]),
    TypeSpec {
        code: 32768,
        name: "TA",
        fields: DS_FIELDS,
    },
    TypeSpec {
        code: 32769,
        name: "DLV",
        fields: DS_FIELDS,
    },
];

/// `TypeToRR[t]`.
pub(crate) fn type_spec(t: u16) -> Option<&'static TypeSpec> {
    TYPES
        .binary_search_by_key(&t, |s| s.code)
        .ok()
        .and_then(|i| TYPES.get(i))
}

/// A record: a `TypeToRR` type, or RFC 3597 for any other.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rr {
    Typed {
        hdr: RrHeader,
        spec: &'static TypeSpec,
        /// One value per `spec.fields` entry.
        fields: Vec<Val>,
        /// The unpacker returned before the last field (the rdata ended
        /// early, or was empty): the rest hold their zero values.
        partial: bool,
    },
    /// `RFC3597`: the rdata as lower-case hex.
    Unknown { hdr: RrHeader, rdata: String },
}

fn n_of(v: Option<&Val>) -> u64 {
    match v {
        Some(Val::N(n)) => *n,
        _ => 0,
    }
}

fn s_of(v: Option<&Val>) -> &str {
    match v {
        Some(Val::S(s)) => s,
        _ => "",
    }
}

fn ip_of(v: Option<&Val>) -> &[u8] {
    match v {
        Some(Val::Ip(b)) => b,
        _ => &[],
    }
}

fn low<T: TryFrom<u64> + Default>(n: u64) -> T {
    T::try_from(n).unwrap_or_default()
}

impl Rr {
    /// A typed record of `spec`'s type with zero-valued fields.
    pub fn zero(hdr: RrHeader, spec: &'static TypeSpec) -> Rr {
        Rr::Typed {
            hdr,
            spec,
            fields: spec.fields.iter().map(|(_, k)| k.zero()).collect(),
            partial: false,
        }
    }

    /// An A record.
    pub fn new_a(hdr: RrHeader, a: Vec<u8>) -> Rr {
        let mut r = match type_spec(1) {
            Some(spec) => Rr::zero(hdr, spec),
            None => Rr::Unknown {
                hdr,
                rdata: String::new(),
            },
        };
        r.set_a(a);
        r
    }

    pub fn header(&self) -> &RrHeader {
        match self {
            Rr::Typed { hdr, .. } | Rr::Unknown { hdr, .. } => hdr,
        }
    }

    pub fn header_mut(&mut self) -> &mut RrHeader {
        match self {
            Rr::Typed { hdr, .. } | Rr::Unknown { hdr, .. } => hdr,
        }
    }

    pub fn rrtype(&self) -> u16 {
        self.header().rrtype
    }

    pub fn is_partial(&self) -> bool {
        matches!(self, Rr::Typed { partial: true, .. })
    }

    /// The typed fields (empty for RFC 3597).
    pub fn fields(&self) -> &[Val] {
        match self {
            Rr::Typed { fields, .. } => fields,
            Rr::Unknown { .. } => &[],
        }
    }

    /// The Go type (`*dns.A`, ...), `None` for RFC 3597.
    pub fn spec(&self) -> Option<&'static TypeSpec> {
        match self {
            Rr::Typed { spec, .. } => Some(spec),
            Rr::Unknown { .. } => None,
        }
    }

    /// `*dns.A`'s address (`None` when this isn't an `*dns.A`; empty = nil).
    pub fn a(&self) -> Option<&[u8]> {
        match self {
            Rr::Typed { spec, fields, .. } if spec.code == 1 => Some(ip_of(fields.first())),
            _ => None,
        }
    }

    /// Sets `*dns.A`'s address (nothing for other types).
    pub fn set_a(&mut self, a: Vec<u8>) {
        if let Rr::Typed { spec, fields, .. } = self {
            if spec.code == 1 {
                if let Some(f) = fields.first_mut() {
                    *f = Val::Ip(a);
                }
            }
        }
    }

    /// `*dns.AAAA`'s address.
    pub fn aaaa(&self) -> Option<&[u8]> {
        match self {
            Rr::Typed { spec, fields, .. } if spec.code == 28 => Some(ip_of(fields.first())),
            _ => None,
        }
    }

    /// `UnpackRR`: the record at `off` and the offset after it.
    pub(crate) fn unpack(msg: &[u8], off: usize) -> Result<(Rr, usize), String> {
        let (hdr, off, end) = unpack_header(msg, off)?;
        let msg = msg.get(..end).unwrap_or(msg);
        unpack_with_header(hdr, msg, off)
    }

    /// `rr.pack` (the rdata only).
    fn pack_rdata(
        &self,
        msg: &mut [u8],
        off: usize,
        comp: &mut PackMap,
        compress: bool,
    ) -> Result<usize, String> {
        let (spec, fields) = match self {
            Rr::Unknown { rdata, .. } => return pack_hex(rdata, msg, off),
            Rr::Typed { spec, fields, .. } => (spec, fields),
        };
        let mut off = off;
        for (i, (_, kind)) in spec.fields.iter().enumerate() {
            let v = fields.get(i);
            off = match (kind, v) {
                (Kind::U8, _) => pack_u8(low(n_of(v)), msg, off)?,
                (Kind::U16, _) => pack_u16(low(n_of(v)), msg, off)?,
                (Kind::U32, _) => pack_u32(low(n_of(v)), msg, off)?,
                (Kind::U64, _) => pack_u64(n_of(v), msg, off)?,
                (Kind::U48, _) => pack_u48(n_of(v), msg, off)?,
                (Kind::A, _) => pack_a(ip_of(v), msg, off)?,
                (Kind::Aaaa, _) => pack_aaaa(ip_of(v), msg, off)?,
                (Kind::CName, _) => pack_domain_name(s_of(v), msg, off, comp, compress)?,
                (Kind::Name, _) => pack_domain_name(s_of(v), msg, off, comp, false)?,
                (Kind::Names, Some(Val::L(l))) => pack_names(l, msg, off, comp)?,
                (Kind::Str, _) => pack_txt_string(s_of(v).as_bytes(), msg, off)?,
                (Kind::Txt, Some(Val::L(l))) => pack_txt(l, msg, off)?,
                (Kind::B64 | Kind::SizeB64(_), _) => pack_b64(s_of(v), msg, off)?,
                (Kind::Hex | Kind::SizeHex(_), _) => pack_hex(s_of(v), msg, off)?,
                (Kind::Salt(_), _) => {
                    let s = s_of(v);
                    if s == "-" {
                        off
                    } else {
                        pack_hex(s, msg, off)?
                    }
                }
                (Kind::SizeB32(_), _) => pack_b32(s_of(v), msg, off)?,
                (Kind::Any, Some(Val::B(b))) => pack_any(b, msg, off)?,
                (Kind::Octet, Some(Val::B(b))) => pack_octet_string(b, msg, off)?,
                (Kind::Nsec, Some(Val::T(t))) => pack_nsec(t, msg, off)?,
                (Kind::Opt, Some(Val::O(o))) => pack_opts(o, msg, off)?,
                (Kind::Pairs, Some(Val::P(p))) => pack_svcb(p, msg, off)?,
                (Kind::Apl, Some(Val::Ap(a))) => pack_apl(a, msg, off)?,
                (Kind::GwAddr, _) => off,
                (Kind::GwHost(gt), _) => pack_gateway(
                    ip_of(fields.get(sub(i, 1))),
                    s_of(v),
                    msg,
                    off,
                    n_of(fields.get(*gt)),
                    comp,
                )?,
                // A value of the wrong shape for its kind: never built.
                _ => off,
            };
        }
        Ok(off)
    }

    /// `rr.len(off, compression)`.
    pub(crate) fn len(&self, off: usize, comp: &mut LenMap) -> usize {
        let hdr = self.header();
        let mut l = add(domain_name_len(&hdr.name, off, comp, true), 10);
        let (spec, fields) = match self {
            Rr::Unknown { rdata, .. } => return add(l, rdata.len() / 2),
            Rr::Typed { spec, fields, .. } => (spec, fields),
        };
        if spec.code == 50 {
            // NSEC3's own len (types.go).
            let salt = s_of(fields.get(4)).len() / 2;
            let next = s_of(fields.get(6)).len();
            let bm = match fields.get(7) {
                Some(Val::T(t)) => type_bitmap_len(t),
                _ => 2,
            };
            return add(l, add(add(add(add(6, salt), 1), add(next, 1)), bm));
        }
        for (i, (_, kind)) in spec.fields.iter().enumerate() {
            let v = fields.get(i);
            let n = match (kind, v) {
                (Kind::U8, _) => 1,
                (Kind::U16, _) => 2,
                (Kind::U32, _) => 4,
                (Kind::U64, _) => 8,
                (Kind::U48, _) => 6,
                (Kind::A, _) => {
                    if ip_of(v).is_empty() {
                        0
                    } else {
                        4
                    }
                }
                (Kind::Aaaa, _) => {
                    if ip_of(v).is_empty() {
                        0
                    } else {
                        16
                    }
                }
                (Kind::CName, _) => domain_name_len(s_of(v), add(off, l), comp, true),
                (Kind::Name, _) => domain_name_len(s_of(v), add(off, l), comp, false),
                (Kind::Names, Some(Val::L(names))) => {
                    let mut t = 0usize;
                    for x in names {
                        t = add(t, domain_name_len(x, add(add(off, l), t), comp, false));
                    }
                    t
                }
                (Kind::Str, _) => add(s_of(v).len(), 1),
                (Kind::Txt, Some(Val::L(l))) => {
                    l.iter().fold(0usize, |a, x| add(a, add(x.len(), 1)))
                }
                (Kind::B64 | Kind::SizeB64(_), _) => b64_decoded_len(s_of(v).len()),
                (Kind::Hex | Kind::SizeHex(_) | Kind::Salt(_), _) => s_of(v).len() / 2,
                (Kind::SizeB32(_), _) => add(s_of(v).len(), 2),
                (Kind::Any | Kind::Octet, Some(Val::B(b))) => b.len(),
                (Kind::Nsec, Some(Val::T(t))) => type_bitmap_len(t),
                (Kind::Opt, Some(Val::O(o))) => opts_len(o),
                (Kind::Pairs, Some(Val::P(p))) => {
                    p.iter().fold(0usize, |a, x| add(a, add(4, x.len())))
                }
                (Kind::Apl, Some(Val::Ap(a))) => a.iter().fold(0usize, |t, x| {
                    add(t, add(4, add(usize::from(x.prefix), 7) / 8))
                }),
                (Kind::GwAddr, _) => 0,
                (Kind::GwHost(gt), _) => match n_of(fields.get(*gt)) {
                    1 => 4,
                    2 => 16,
                    3 => add(s_of(v).len(), 1),
                    _ => 0,
                },
                _ => 0,
            };
            l = add(l, n);
        }
        l
    }
}

/// `unpackHeader`: the header, the offset after it and the end of its
/// rdata (`truncateMsgFromRdlength`).
fn unpack_header(msg: &[u8], off: usize) -> Result<(RrHeader, usize, usize), String> {
    if off == msg.len() {
        return Ok((RrHeader::default(), off, off));
    }
    let (name, off) = unpack_domain_name(msg, off)?;
    let (rrtype, off) = unpack_u16(msg, off)?;
    let (class, off) = unpack_u16(msg, off)?;
    let (ttl, off) = unpack_u32(msg, off)?;
    let (rdlength, off) = unpack_u16(msg, off)?;
    let end = add(off, usize::from(rdlength));
    if end > msg.len() {
        return Err(derr("overflowing header size"));
    }
    Ok((
        RrHeader {
            name,
            rrtype,
            class,
            ttl,
            rdlength,
        },
        off,
        end,
    ))
}

/// `UnpackRRWithHeader` (`msg` already cut at the rdata's end).
fn unpack_with_header(hdr: RrHeader, msg: &[u8], off: usize) -> Result<(Rr, usize), String> {
    let spec = type_spec(hdr.rrtype);
    if off > msg.len() {
        return Err(derr("bad off"));
    }
    let end = add(off, usize::from(hdr.rdlength));
    if end > msg.len() {
        return Err(derr("bad rdlength"));
    }
    let Some(spec) = spec else {
        if hdr.rdlength == 0 {
            return Ok((
                Rr::Unknown {
                    hdr,
                    rdata: String::new(),
                },
                off,
            ));
        }
        let (rdata, o) = unpack_hex(msg, off, end).map_err(|e| format!("RFC3597.Rdata: {e}"))?;
        if o != end {
            return Err(derr("bad rdlength"));
        }
        return Ok((Rr::Unknown { hdr, rdata }, o));
    };
    if hdr.rdlength == 0 {
        let mut r = Rr::zero(hdr, spec);
        if let Rr::Typed { partial, .. } = &mut r {
            *partial = !spec.fields.is_empty();
        }
        return Ok((r, off));
    }
    let (fields, o, partial) = unpack_fields(spec, msg, off, end)?;
    if o != end {
        return Err(derr("bad rdlength"));
    }
    Ok((
        Rr::Typed {
            hdr,
            spec,
            fields,
            partial,
        },
        o,
    ))
}

/// The generated `unpack` of `spec`'s type.
fn unpack_fields(
    spec: &'static TypeSpec,
    msg: &[u8],
    off: usize,
    rd_end: usize,
) -> Result<(Vec<Val>, usize, bool), String> {
    let mut fields: Vec<Val> = spec.fields.iter().map(|(_, k)| k.zero()).collect();
    let last = sub(spec.fields.len(), 1);
    let mut off = off;
    for (i, (fname, kind)) in spec.fields.iter().enumerate() {
        let wrap = |e: String| {
            if spec.name == *fname {
                format!("{}: {e}", spec.name)
            } else {
                format!("{}.{fname}: {e}", spec.name)
            }
        };
        let size_of = |r: usize, f: &[Val]| usize::try_from(n_of(f.get(r))).unwrap_or(0);
        let val = match kind {
            Kind::SizeHex(r) | Kind::Salt(r) => {
                let (s, o) = unpack_hex(msg, off, add(off, size_of(*r, &fields)))?;
                off = o;
                set(&mut fields, i, Val::S(s));
                continue;
            }
            Kind::SizeB32(r) => {
                let (s, o) = unpack_b32(msg, off, add(off, size_of(*r, &fields)))?;
                off = o;
                set(&mut fields, i, Val::S(s));
                continue;
            }
            Kind::SizeB64(r) => {
                let (s, o) = unpack_b64(msg, off, add(off, size_of(*r, &fields)))?;
                off = o;
                set(&mut fields, i, Val::S(s));
                continue;
            }
            Kind::U8 => unpack_u8(msg, off).map(|(n, o)| (Val::N(u64::from(n)), o)),
            Kind::U16 => unpack_u16(msg, off).map(|(n, o)| (Val::N(u64::from(n)), o)),
            Kind::U32 => unpack_u32(msg, off).map(|(n, o)| (Val::N(u64::from(n)), o)),
            Kind::U64 => unpack_u64(msg, off).map(|(n, o)| (Val::N(n), o)),
            Kind::U48 => unpack_u48(msg, off).map(|(n, o)| (Val::N(n), o)),
            Kind::A => unpack_a(msg, off).map(|(a, o)| (Val::Ip(a), o)),
            Kind::Aaaa => unpack_aaaa(msg, off).map(|(a, o)| (Val::Ip(a), o)),
            Kind::CName | Kind::Name => unpack_domain_name(msg, off).map(|(s, o)| (Val::S(s), o)),
            Kind::Names => unpack_names(msg, off, rd_end).map(|(l, o)| (Val::L(l), o)),
            Kind::Str => unpack_string(msg, off).map(|(s, o)| (Val::S(s), o)),
            Kind::Txt => unpack_txt(msg, off).map(|(l, o)| (Val::L(l), o)),
            Kind::B64 => unpack_b64(msg, off, rd_end).map(|(s, o)| (Val::S(s), o)),
            Kind::Hex => unpack_hex(msg, off, rd_end).map(|(s, o)| (Val::S(s), o)),
            Kind::Any => unpack_any(msg, off, rd_end).map(|(b, o)| (Val::B(b), o)),
            Kind::Octet => Ok((
                Val::B(msg.get(off..).unwrap_or_default().to_vec()),
                msg.len(),
            )),
            Kind::Nsec => unpack_nsec(msg, off).map(|(t, o)| (Val::T(t), o)),
            Kind::Opt => unpack_opts(msg, off).map(|(t, o)| (Val::O(t), o)),
            Kind::Pairs => unpack_svcb(msg, off).map(|(t, o)| (Val::P(t), o)),
            Kind::Apl => unpack_apl(msg, off).map(|(t, o)| (Val::Ap(t), o)),
            Kind::GwAddr => Ok((Val::Ip(Vec::new()), off)),
            Kind::GwHost(gt) => {
                let r = unpack_gateway(msg, off, n_of(fields.get(*gt)));
                match r {
                    Ok((addr, host, o)) => {
                        set(&mut fields, sub(i, 1), Val::Ip(addr));
                        Ok((Val::S(host), o))
                    }
                    Err(e) => Err(e),
                }
            }
        };
        let (v, o) = val.map_err(wrap)?;
        set(&mut fields, i, v);
        off = o;
        if kind.is_slice() {
            continue;
        }
        if i < last && off == msg.len() {
            return Ok((fields, off, true));
        }
    }
    Ok((fields, off, false))
}

fn set(fields: &mut [Val], i: usize, v: Val) {
    if let Some(f) = fields.get_mut(i) {
        *f = v;
    }
}

/// `packRR`: the record at `off`; the offset after it.
pub(crate) fn pack_rr(
    rr: &Rr,
    msg: &mut [u8],
    off: usize,
    comp: &mut PackMap,
    compress: bool,
) -> Result<usize, String> {
    let header_end = pack_header(rr.header(), msg, off, comp, compress)?;
    let off1 = rr.pack_rdata(msg, header_end, comp, compress)?;
    let rdlength = sub(off1, header_end);
    let Ok(rdl) = u16::try_from(rdlength) else {
        return Err(derr(ERR_RDATA));
    };
    // Go's PutUint16(msg[headerEnd-2:]): with headerEnd < 2 it panics,
    // which no packed header can reach (12 header bytes come first).
    put(msg, sub(header_end, 2), &rdl.to_be_bytes());
    Ok(off1)
}

/// `RR_Header.packHeader`.
fn pack_header(
    hdr: &RrHeader,
    msg: &mut [u8],
    off: usize,
    comp: &mut PackMap,
    compress: bool,
) -> Result<usize, String> {
    if off == msg.len() {
        return Ok(off);
    }
    let off = pack_domain_name(&hdr.name, msg, off, comp, compress)?;
    let off = pack_u16(hdr.rrtype, msg, off)?;
    let off = pack_u16(hdr.class, msg, off)?;
    let off = pack_u32(hdr.ttl, msg, off)?;
    pack_u16(0, msg, off)
}

/// `Len(rr)` = `rr.len(0, nil)`.
pub(crate) fn rr_len(rr: &Rr) -> usize {
    let mut none: LenMap = None;
    rr.len(0, &mut none)
}
