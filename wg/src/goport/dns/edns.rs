//! EDNS0 options (edns.go of miekg/dns v1.1.74): `makeDataOpt`, each
//! option's `unpack` / `pack` / `String`, and the OPT pseudo-record's
//! accessors and `String`.

use super::compress::{pack_domain_name, unpack_domain_name, PackMap};
use super::rdata::{hex_encode, mask_ip, put, to4};
use super::rr::RrHeader;
use super::string::{algorithm_to_string, ede_to_string, go_ip_string, hash_to_string};
use super::{add, derr, fqdn, ERR_BUF};

/// One EDNS0 option as miekg holds it (`EDNS0_*`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EdnsOpt {
    Llq {
        version: u16,
        opcode: u16,
        error: u16,
        id: u64,
        lease_life: u32,
    },
    Ul {
        lease: u32,
        key_lease: u32,
    },
    /// The bytes (Go keeps them hex-encoded).
    Nsid(Vec<u8>),
    Esu(Vec<u8>),
    Dau(Vec<u8>),
    Dhu(Vec<u8>),
    N3u(Vec<u8>),
    Subnet {
        family: u16,
        source_netmask: u8,
        source_scope: u8,
        /// 16 bytes after unpack (family 0 / 1 IPv4-mapped).
        address: Vec<u8>,
    },
    Expire {
        expire: u32,
        empty: bool,
    },
    /// The bytes (Go keeps them hex-encoded).
    Cookie(Vec<u8>),
    TcpKeepalive {
        timeout: u16,
    },
    Padding(Vec<u8>),
    Ede {
        info_code: u16,
        extra_text: Vec<u8>,
    },
    Reporting(String),
    ZoneVersion {
        label_count: u8,
        typ: u8,
        version: Vec<u8>,
    },
    Local {
        code: u16,
        data: Vec<u8>,
    },
}

fn be16(b: &[u8], at: usize) -> u16 {
    let x = |i: usize| b.get(add(at, i)).copied().unwrap_or(0);
    u16::from_be_bytes([x(0), x(1)])
}

fn be32(b: &[u8], at: usize) -> u32 {
    let x = |i: usize| b.get(add(at, i)).copied().unwrap_or(0);
    u32::from_be_bytes([x(0), x(1), x(2), x(3)])
}

fn be64(b: &[u8], at: usize) -> u64 {
    u64::from(be32(b, at)) << 32 | u64::from(be32(b, add(at, 4)))
}

impl EdnsOpt {
    /// `Option()`.
    pub fn code(&self) -> u16 {
        match self {
            EdnsOpt::Llq { .. } => 1,
            EdnsOpt::Ul { .. } => 2,
            EdnsOpt::Nsid(_) => 3,
            EdnsOpt::Esu(_) => 4,
            EdnsOpt::Dau(_) => 5,
            EdnsOpt::Dhu(_) => 6,
            EdnsOpt::N3u(_) => 7,
            EdnsOpt::Subnet { .. } => 8,
            EdnsOpt::Expire { .. } => 9,
            EdnsOpt::Cookie(_) => 10,
            EdnsOpt::TcpKeepalive { .. } => 11,
            EdnsOpt::Padding(_) => 12,
            EdnsOpt::Ede { .. } => 15,
            EdnsOpt::Reporting(_) => 18,
            EdnsOpt::ZoneVersion { .. } => 19,
            EdnsOpt::Local { code, .. } => *code,
        }
    }

    /// `makeDataOpt(code).unpack(b)`.
    pub(crate) fn unpack(code: u16, b: &[u8]) -> Result<EdnsOpt, String> {
        let short = |n: usize| {
            if b.len() < n {
                Err(derr(ERR_BUF))
            } else {
                Ok(())
            }
        };
        Ok(match code {
            1 => {
                short(18)?;
                EdnsOpt::Llq {
                    version: be16(b, 0),
                    opcode: be16(b, 2),
                    error: be16(b, 4),
                    id: be64(b, 6),
                    lease_life: be32(b, 14),
                }
            }
            2 => match b.len() {
                4 => EdnsOpt::Ul {
                    lease: be32(b, 0),
                    key_lease: 0,
                },
                8 => EdnsOpt::Ul {
                    lease: be32(b, 0),
                    key_lease: be32(b, 4),
                },
                _ => return Err(derr(ERR_BUF)),
            },
            3 => EdnsOpt::Nsid(b.to_vec()),
            4 => EdnsOpt::Esu(b.to_vec()),
            5 => EdnsOpt::Dau(b.to_vec()),
            6 => EdnsOpt::Dhu(b.to_vec()),
            7 => EdnsOpt::N3u(b.to_vec()),
            8 => {
                short(4)?;
                let family = be16(b, 0);
                let source_netmask = b.get(2).copied().unwrap_or(0);
                let source_scope = b.get(3).copied().unwrap_or(0);
                let rest = b.get(4..).unwrap_or_default();
                let address = match family {
                    0 => {
                        if source_netmask != 0 {
                            return Err("bad address family".to_string());
                        }
                        let mut a = vec![0u8; 16];
                        put(&mut a, 10, &[0xff, 0xff]);
                        a
                    }
                    1 => {
                        if source_netmask > 32 || source_scope > 32 {
                            return Err("bad netmask".to_string());
                        }
                        let mut a = vec![0u8; 16];
                        put(&mut a, 10, &[0xff, 0xff]);
                        let n = rest.len().min(4);
                        put(&mut a, 12, rest.get(..n).unwrap_or_default());
                        a
                    }
                    2 => {
                        if source_netmask > 128 || source_scope > 128 {
                            return Err("bad netmask".to_string());
                        }
                        let mut a = vec![0u8; 16];
                        let n = rest.len().min(16);
                        put(&mut a, 0, rest.get(..n).unwrap_or_default());
                        a
                    }
                    _ => return Err("bad address family".to_string()),
                };
                EdnsOpt::Subnet {
                    family,
                    source_netmask,
                    source_scope,
                    address,
                }
            }
            9 => {
                if b.is_empty() {
                    EdnsOpt::Expire {
                        expire: 0,
                        empty: true,
                    }
                } else {
                    short(4)?;
                    EdnsOpt::Expire {
                        expire: be32(b, 0),
                        empty: false,
                    }
                }
            }
            10 => EdnsOpt::Cookie(b.to_vec()),
            11 => match b.len() {
                0 => EdnsOpt::TcpKeepalive { timeout: 0 },
                2 => EdnsOpt::TcpKeepalive {
                    timeout: be16(b, 0),
                },
                n => return Err(format!("length mismatch, want 0/2 but got {n}")),
            },
            12 => EdnsOpt::Padding(b.to_vec()),
            15 => {
                short(2)?;
                EdnsOpt::Ede {
                    info_code: be16(b, 0),
                    extra_text: b.get(2..).unwrap_or_default().to_vec(),
                }
            }
            18 => match unpack_domain_name(b, 0) {
                Ok((d, _)) => EdnsOpt::Reporting(d),
                Err(e) => return Err(format!("bad agent domain: {e}")),
            },
            19 => {
                short(2)?;
                EdnsOpt::ZoneVersion {
                    label_count: b.first().copied().unwrap_or(0),
                    typ: b.get(1).copied().unwrap_or(0),
                    version: b.get(2..).unwrap_or_default().to_vec(),
                }
            }
            code => EdnsOpt::Local {
                code,
                data: b.to_vec(),
            },
        })
    }

    /// The option's `pack()`.
    pub(crate) fn pack(&self) -> Result<Vec<u8>, String> {
        Ok(match self {
            EdnsOpt::Llq {
                version,
                opcode,
                error,
                id,
                lease_life,
            } => {
                let mut b = Vec::with_capacity(18);
                b.extend_from_slice(&version.to_be_bytes());
                b.extend_from_slice(&opcode.to_be_bytes());
                b.extend_from_slice(&error.to_be_bytes());
                b.extend_from_slice(&id.to_be_bytes());
                b.extend_from_slice(&lease_life.to_be_bytes());
                b
            }
            EdnsOpt::Ul { lease, key_lease } => {
                let mut b = lease.to_be_bytes().to_vec();
                if *key_lease != 0 {
                    b.extend_from_slice(&key_lease.to_be_bytes());
                }
                b
            }
            EdnsOpt::Nsid(b)
            | EdnsOpt::Esu(b)
            | EdnsOpt::Dau(b)
            | EdnsOpt::Dhu(b)
            | EdnsOpt::N3u(b)
            | EdnsOpt::Cookie(b)
            | EdnsOpt::Padding(b)
            | EdnsOpt::Local { data: b, .. } => b.clone(),
            EdnsOpt::Subnet {
                family,
                source_netmask,
                source_scope,
                address,
            } => {
                let mask = *source_netmask;
                match family {
                    0 => {
                        if mask != 0 {
                            return Err("bad address family".to_string());
                        }
                        vec![0, 0, 0, *source_scope]
                    }
                    1 | 2 => {
                        let ip: Vec<u8> = if *family == 1 {
                            if mask > 32 {
                                return Err("bad netmask".to_string());
                            }
                            match to4(address) {
                                Some(v4) => v4.to_vec(),
                                None => return Err("bad address".to_string()),
                            }
                        } else {
                            if mask > 128 {
                                return Err("bad netmask".to_string());
                            }
                            if address.len() != 16 {
                                return Err("bad address".to_string());
                            }
                            address.clone()
                        };
                        let need = usize::from(mask).div_ceil(8);
                        let mut b = family.to_be_bytes().to_vec();
                        b.push(mask);
                        b.push(*source_scope);
                        let masked = mask_ip(&ip, usize::from(mask));
                        b.extend_from_slice(masked.get(..need).unwrap_or_default());
                        b
                    }
                    _ => return Err("bad address family".to_string()),
                }
            }
            EdnsOpt::Expire { expire, empty } => {
                if *empty {
                    Vec::new()
                } else {
                    expire.to_be_bytes().to_vec()
                }
            }
            EdnsOpt::TcpKeepalive { timeout } => {
                if *timeout > 0 {
                    timeout.to_be_bytes().to_vec()
                } else {
                    Vec::new()
                }
            }
            EdnsOpt::Ede {
                info_code,
                extra_text,
            } => {
                let mut b = info_code.to_be_bytes().to_vec();
                b.extend_from_slice(extra_text);
                b
            }
            EdnsOpt::Reporting(d) => {
                let mut b = vec![0u8; 255];
                let mut none: PackMap = None;
                match pack_domain_name(&fqdn(d), &mut b, 0, &mut none, false) {
                    Ok(n) => {
                        b.truncate(n);
                        b
                    }
                    Err(e) => return Err(format!("bad agent domain: {e}")),
                }
            }
            EdnsOpt::ZoneVersion {
                label_count,
                typ,
                version,
            } => {
                let mut b = vec![*label_count, *typ];
                b.extend_from_slice(version);
                b
            }
        })
    }

    /// The option's `String()`, as Go's bytes.
    pub(crate) fn string_bytes(&self) -> Vec<u8> {
        match self {
            EdnsOpt::Llq {
                version,
                opcode,
                error,
                id,
                lease_life,
            } => format!("{version} {opcode} {error} {id} {lease_life}").into_bytes(),
            EdnsOpt::Ul { lease, key_lease } => format!("{lease} {key_lease}").into_bytes(),
            EdnsOpt::Nsid(b) | EdnsOpt::Cookie(b) => hex_encode(b).into_bytes(),
            EdnsOpt::Esu(b) => b.clone(),
            EdnsOpt::Dau(b) => alg_list(b, algorithm_to_string),
            EdnsOpt::Dhu(b) | EdnsOpt::N3u(b) => alg_list(b, hash_to_string),
            EdnsOpt::Subnet {
                source_netmask,
                source_scope,
                address,
                ..
            } => {
                let a = if address.is_empty() {
                    "<nil>".to_string()
                } else if to4(address).is_some() {
                    go_ip_string(address)
                } else {
                    format!("[{}]", go_ip_string(address))
                };
                format!("{a}/{source_netmask}/{source_scope}").into_bytes()
            }
            EdnsOpt::Expire { expire, empty } => {
                if *empty {
                    Vec::new()
                } else {
                    expire.to_string().into_bytes()
                }
            }
            EdnsOpt::TcpKeepalive { timeout } => {
                if *timeout == 0 {
                    b"use tcp keep-alive, timeout omitted".to_vec()
                } else {
                    format!(
                        "use tcp keep-alive, timeout {}ms",
                        timeout.wrapping_mul(100)
                    )
                    .into_bytes()
                }
            }
            EdnsOpt::Padding(b) => hex_encode(b).to_ascii_uppercase().into_bytes(),
            EdnsOpt::Ede {
                info_code,
                extra_text,
            } => {
                let mut s = info_code.to_string();
                if let Some(n) = ede_to_string(*info_code) {
                    s.push_str(&format!(" ({n})"));
                }
                let mut out = format!("{s}: (").into_bytes();
                out.extend_from_slice(extra_text);
                out.push(b')');
                out
            }
            EdnsOpt::Reporting(d) => d.clone().into_bytes(),
            EdnsOpt::ZoneVersion { version, .. } => version.clone(),
            EdnsOpt::Local { code, data } => format!("{code}:0x{}", hex_encode(data)).into_bytes(),
        }
    }
}

fn alg_list(b: &[u8], name: fn(u8) -> Option<&'static str>) -> Vec<u8> {
    let mut s = String::new();
    for &a in b {
        s.push(' ');
        match name(a) {
            Some(n) => s.push_str(n),
            None => s.push_str(&a.to_string()),
        }
    }
    s.into_bytes()
}

/// `unpackDataOpt`.
pub(crate) fn unpack_opts(msg: &[u8], off: usize) -> Result<(Vec<EdnsOpt>, usize), String> {
    let mut out = Vec::new();
    let mut off = off;
    while off < msg.len() {
        if add(off, 4) > msg.len() {
            return Err(derr("overflow unpacking opt"));
        }
        let code = be16(msg, off);
        let optlen = usize::from(be16(msg, add(off, 2)));
        off = add(off, 4);
        let Some(b) = msg.get(off..add(off, optlen)) else {
            return Err(derr("overflow unpacking opt"));
        };
        out.push(EdnsOpt::unpack(code, b)?);
        off = add(off, optlen);
    }
    Ok((out, off))
}

/// `packDataOpt`.
pub(crate) fn pack_opts(opts: &[EdnsOpt], msg: &mut [u8], off: usize) -> Result<usize, String> {
    let mut off = off;
    for el in opts {
        let b = match el.pack() {
            Ok(b) if add(off, 4) <= msg.len() => b,
            _ => return Err(derr("overflow packing opt")),
        };
        let l = u16::try_from(b.len()).unwrap_or(u16::MAX);
        put(msg, off, &el.code().to_be_bytes());
        put(msg, add(off, 2), &l.to_be_bytes());
        off = add(off, 4);
        if !put(msg, off, &b) {
            return Err(derr("overflow packing opt"));
        }
        off = add(off, b.len());
    }
    Ok(off)
}

/// OPT's `len` contribution of the options (pack errors count 0).
pub(crate) fn opts_len(opts: &[EdnsOpt]) -> usize {
    opts.iter().fold(0usize, |l, o| {
        add(l, add(4, o.pack().map(|b| b.len()).unwrap_or(0)))
    })
}

/// A view of the OPT pseudo-record ([`super::Msg::is_edns0`]).
#[derive(Debug, Clone, Copy)]
pub struct Opt<'a> {
    pub hdr: &'a RrHeader,
    pub options: &'a [EdnsOpt],
}

impl Opt<'_> {
    /// `UDPSize`: the class.
    pub fn udp_size(&self) -> u16 {
        self.hdr.class
    }

    pub fn version(&self) -> u8 {
        self.hdr.ttl.to_be_bytes().get(1).copied().unwrap_or(0)
    }

    /// `ExtendedRcode`: the TTL's top byte, shifted 4.
    pub fn extended_rcode(&self) -> u16 {
        u16::from(self.hdr.ttl.to_be_bytes().first().copied().unwrap_or(0)) << 4
    }

    pub fn do_bit(&self) -> bool {
        self.hdr.ttl & 0x8000 != 0
    }

    pub fn co_bit(&self) -> bool {
        self.hdr.ttl & 0x4000 != 0
    }

    pub fn z(&self) -> u16 {
        u16::try_from(self.hdr.ttl & 0x3FFF).unwrap_or(0)
    }

    /// `OPT.String()`: no record header.
    pub(crate) fn string_bytes(&self) -> Vec<u8> {
        let mut s = format!(
            "\n;; OPT PSEUDOSECTION:\n; EDNS: version {}; flags:",
            self.version()
        )
        .into_bytes();
        if self.do_bit() {
            s.extend_from_slice(b" do");
        }
        if self.co_bit() {
            s.extend_from_slice(b" co");
        }
        s.extend_from_slice(b"; ");
        let z = self.z();
        if z != 0 {
            s.extend_from_slice(format!("MBZ: 0x{z:04x}, ").as_bytes());
        }
        s.extend_from_slice(format!("udp: {}", self.udp_size()).as_bytes());
        for o in self.options {
            let label: &[u8] = match o {
                EdnsOpt::Nsid(_) => b"\n; NSID: ",
                EdnsOpt::Subnet { .. } => b"\n; SUBNET: ",
                EdnsOpt::Cookie(_) => b"\n; COOKIE: ",
                EdnsOpt::Expire { .. } => b"\n; EXPIRE: ",
                EdnsOpt::TcpKeepalive { .. } => b"\n; KEEPALIVE: ",
                EdnsOpt::Ul { .. } => b"\n; UPDATE LEASE: ",
                EdnsOpt::Llq { .. } => b"\n; LONG LIVED QUERIES: ",
                EdnsOpt::Dau(_) => b"\n; DNSSEC ALGORITHM UNDERSTOOD: ",
                EdnsOpt::Dhu(_) => b"\n; DS HASH UNDERSTOOD: ",
                EdnsOpt::N3u(_) => b"\n; NSEC3 HASH UNDERSTOOD: ",
                EdnsOpt::Local { .. } => b"\n; LOCAL OPT: ",
                EdnsOpt::Padding(_) => b"\n; PADDING: ",
                EdnsOpt::Ede { .. } => b"\n; EDE: ",
                EdnsOpt::Esu(_) => b"\n; ESU: ",
                EdnsOpt::Reporting(_) => b"\n; REPORT-CHANNEL: ",
                EdnsOpt::ZoneVersion { .. } => b"\n; ZONEVERSION: ",
            };
            s.extend_from_slice(label);
            s.extend_from_slice(&o.string_bytes());
            if let EdnsOpt::Nsid(b) = o {
                let mut r = String::new();
                for &c in b {
                    r.push('(');
                    r.push(char::from(c));
                    r.push(')');
                }
                s.extend_from_slice(b"  ");
                s.extend_from_slice(r.as_bytes());
            }
        }
        s
    }
}
