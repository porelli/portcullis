//! internal/accesslog: the gate's access log (contract §15.8) and the log
//! port's reads (§20.10).
//!
//! - [`wire`]: `Line`, its wire form, redaction and clipping, `ParseLine`.
//! - [`log`]: the [`Log`] (queue, writer, reservations, pruning, the
//!   generation file).
//! - [`read`]: `Read`, the generation file's reader, the time search.
//! - [`cursor`]: the log port's opaque cursor.

pub mod cursor;
pub mod log;
pub mod read;
pub mod wire;

pub use cursor::{parse_cursor, Cursor, ERR_MALFORMED_CURSOR};
pub use log::{Log, LogError, Options, Reservation};
pub use read::{gen_path, read, read_gen, write_gen, Page, ReadError};
pub use wire::{encode, parse_line, Line};
