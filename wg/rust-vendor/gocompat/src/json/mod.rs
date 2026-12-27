//! json — Go 1.27.4's `encoding/json` as enroll uses it.
//!
//! Go 1.27's `encoding/json` is the v1 API implemented over
//! `encoding/json/v2` and `encoding/json/jsontext` (the jsonv2 experiment
//! is the default), so this port follows `v2_*.go`, `jsontext/` and
//! `internal/jsonwire/`, not the pre-1.25 scanner. Pinned by
//! `tests/vectors/json_decode.json` and `json_encode.json` (enroll's
//! oracle, `oracle_json_test.go`), which replay enroll's decode paths over
//! every request struct it decodes and encode every answer it writes.
//!
//! - [`Decoder`]: `json.NewDecoder(r)` (+ `DisallowUnknownFields` via
//!   [`DecodeOpts`]), `Decode`, `More`; [`DecodeError::text`] = Go's
//!   `err.Error()`.
//! - [`GoDecode`] / [`GoEncode`]: the Go types, implemented for `String`
//!   (Go `string`), `i64` (Go `int`), `bool`, [`Slice`] (Go `[]T`),
//!   `Option<T>` (Go `*T`), [`Value`] (Go `any`, numbers as text),
//!   [`GoMap`] (Go `map[string]V`), [`GoTime`] (Go `time.Time`);
//!   [`go_struct!`] implements them for a struct.
//! - [`marshal`] / [`encode`]: `json.Marshal` / `Encoder.Encode`.

mod decode;
mod encode;
mod value;
mod wire;

pub use decode::{
    unmarshal_bytes, Any, DecodeError, DecodeOpts, Decoder, Float32, GoDecode, Int32, Int64,
    ReaderDecoder, Tok, Token, Unmarshaler,
};
pub use encode::{encode, marshal, Bytes, Encoder, GoEncode, GoStr, GoString};
pub use value::{grow_cap, GoElem, GoMap, GoTime, Number, Slice, Value, GO_ZERO_TIME_UNIX};

/// A struct with Go's `encoding/json` behaviour: its fields in Go's order,
/// each with its JSON tag (`"name"` or `"name,omitempty"`), and the Go
/// type's `reflect.Type.String()` and `Name()` for the error texts (an
/// anonymous struct: its literal, e.g. `struct { User string
/// "json:\"user\"" }`, and `""`).
///
/// ```
/// gocompat::go_struct! {
///     both:
///     #[derive(Debug, Default)]
///     pub struct Revoke: "main.revoke", "revoke" {
///         pub user: String => "user",
///         pub serial: String => "serial,omitempty",
///     }
/// }
/// ```
///
/// `decode:` implements [`GoDecode`], `encode:` [`GoEncode`], `both:`
/// both.
#[macro_export]
macro_rules! go_struct {
    (decode: $(#[$m:meta])* $vis:vis struct $name:ident : $gotype:literal, $goname:literal { $($fvis:vis $field:ident : $ty:ty => $tag:literal),* $(,)? }) => {
        $(#[$m])* $vis struct $name { $($fvis $field: $ty),* }
        $crate::go_struct!(@decode $name, $gotype, $goname, $($field => $tag),*);
    };
    (encode: $(#[$m:meta])* $vis:vis struct $name:ident : $gotype:literal, $goname:literal { $($fvis:vis $field:ident : $ty:ty => $tag:literal),* $(,)? }) => {
        $(#[$m])* $vis struct $name { $($fvis $field: $ty),* }
        $crate::go_struct!(@encode $name, $($field => $tag),*);
    };
    (both: $(#[$m:meta])* $vis:vis struct $name:ident : $gotype:literal, $goname:literal { $($fvis:vis $field:ident : $ty:ty => $tag:literal),* $(,)? }) => {
        $(#[$m])* $vis struct $name { $($fvis $field: $ty),* }
        $crate::go_struct!(@decode $name, $gotype, $goname, $($field => $tag),*);
        $crate::go_struct!(@encode $name, $($field => $tag),*);
    };
    (@decode $name:ident, $gotype:literal, $goname:literal, $($field:ident => $tag:literal),*) => {
        impl $crate::json::GoDecode for $name {
            fn go_type() -> ::std::string::String {
                ::std::string::String::from($gotype)
            }
            fn go_name() -> &'static str {
                $goname
            }
            fn decode_go(&mut self, u: &mut $crate::json::Unmarshaler<'_>) {
                const TAGS: &[&str] = &[$($tag),*];
                u.decode_struct($gotype, TAGS, |u, tag| match tag {
                    $($tag => $crate::json::GoDecode::decode_go(&mut self.$field, u),)*
                    _ => {}
                });
            }
        }
    };
    (@encode $name:ident, $($field:ident => $tag:literal),*) => {
        impl $crate::json::GoEncode for $name {
            #[allow(unused_mut, unused_variables)]
            fn encode_go(&self, e: &mut $crate::json::Encoder) {
                e.begin_object();
                let mut first = true;
                $(e.field(&mut first, $tag, &self.$field);)*
                e.end_object();
            }
        }
    };
}
