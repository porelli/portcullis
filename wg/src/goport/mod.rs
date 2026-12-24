//! Go-semantics ports only wg needs (the rest is in gocompat): the
//! miekg/dns codec (Task 12), the client_golang registry with promhttp
//! (Task 14), expfmt, Go's HTTP/1 response reader and compress/flate +
//! gzip (Task 16), and (Task 7) qrterminal's renderer, Go's PKCS#8 and CSR
//! bytes and the encoding/asn1 subset the PKCS#8 parse needs.

pub mod asn1;
pub mod csr;
pub mod dns;
pub mod expfmt;
pub mod flate;
pub mod http1;
pub mod pkcs8;
pub mod prom;
pub mod qr;
