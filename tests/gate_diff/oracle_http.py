"""http.client / urllib answers for the CRL fetch (Task 9 fix round 3).

Each vector is a raw HTTP answer (and, for redirects, the answer at
`/next`) served over a real socket to exactly what group-gate's
`CrlSource.refresh` does: `_CRL_OPENER.open(url, timeout=5)` (the gate's
own opener: a 3xx answer is an HTTPError, never followed — PR #165) then
`resp.read(16 MiB)`. The outcome recorded is urllib's: the body read, or the
exception's `Type: message`. The CRL parse that follows isn't part of it.

Raw answers are written as segments `[text, count]` (latin-1 text repeated
`count` times) so long lines stay small in the JSON.
"""

import hashlib
import socket
import threading

BODY_MAX = 16 * 1024 * 1024


def _opener():
    """group-gate.py's `_CRL_OPENER`."""
    import oracle_certs
    return oracle_certs._load()._CRL_OPENER
NOT_FOUND = [["HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n", 1]]


def raw_bytes(segments):
    return b"".join(text.encode("latin-1") * count for text, count in segments)


def _serve(listener, answers, stop, keep_open=False):
    """Answers each request once. Normally the server then half-closes
    (SHUT_WR); with `keep_open` it doesn't, and the connection stays open
    until the client closes it (or 10 s pass)."""
    while not stop.is_set():
        try:
            conn, _ = listener.accept()
        except OSError:
            return
        with conn:
            conn.settimeout(5)
            request = b""
            while b"\r\n\r\n" not in request:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                request += chunk
            line = request.split(b"\r\n", 1)[0].decode("latin-1")
            parts = line.split(" ")
            path = parts[1] if len(parts) > 1 else ""
            try:
                conn.sendall(answers.get(path, raw_bytes(NOT_FOUND)))
                if keep_open:
                    conn.settimeout(10)
                else:
                    conn.shutdown(socket.SHUT_WR)
                while conn.recv(65536):
                    pass
            except OSError:
                pass


def run(segments, next_segments=None, keep_open=False):
    """urlopen + read(16 MiB) of the answer; ("ok", body) or ("fails", text)."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)
    port = listener.getsockname()[1]
    answers = {"/": raw_bytes(segments)}
    if next_segments is not None:
        answers["/next"] = raw_bytes(next_segments)
    stop = threading.Event()
    thread = threading.Thread(target=_serve, args=(listener, answers, stop, keep_open), daemon=True)
    thread.start()
    try:
        with _opener().open(f"http://127.0.0.1:{port}/", timeout=5) as resp:
            data = resp.read(BODY_MAX)
        return ("ok", data)
    except Exception as e:  # noqa: BLE001 — the outcome is the exception
        return ("fails", f"{type(e).__name__}: {e}")
    finally:
        stop.set()
        listener.close()
        thread.join(5)


def _body_json(data):
    if len(data) <= 256:
        return {"text": data.decode("latin-1")}
    return {"len": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def H(*lines, body="", end="\r\n"):
    """A head of `lines` joined by `end`, a blank line, then `body`."""
    return [[end.join(lines) + end + end + body, 1]]


OK = "HTTP/1.1 200 OK"
CL4 = "Content-Length: 4"
CHUNKED = "Transfer-Encoding: chunked"


def chunked(framing):
    return [[OK + "\r\n" + CHUNKED + "\r\n\r\n" + framing, 1]]


def vectors():
    v = {}
    # ── Status line ──
    v["status_ok"] = H(OK, CL4, body="BODY")
    v["status_line_65536"] = [["HTTP/1.1 200 ", 1], ["R", 65536 - 15], ["\r\n" + CL4 + "\r\n\r\nBODY", 1]]
    v["status_line_65537"] = [["HTTP/1.1 200 ", 1], ["R", 65537 - 15], ["\r\n" + CL4 + "\r\n\r\nBODY", 1]]
    v["status_empty"] = [["", 1]]
    v["status_leading_crlf"] = [["\r\n", 1]] + H(OK, CL4, body="BODY")
    v["status_not_http"] = H("HTTX/1.1 200 OK", CL4, body="BODY")
    v["status_http2"] = H("HTTP/2.0 200 OK", CL4, body="BODY")
    v["status_http15"] = H("HTTP/1.5 200 OK", CL4, body="BODY")
    v["status_http10"] = H("HTTP/1.0 200 OK", CL4, body="BODY")
    v["status_http09"] = H("HTTP/0.9 200 OK", CL4, body="BODY")
    v["status_plus"] = H("HTTP/1.1 +200 OK", CL4, body="BODY")
    v["status_underscore"] = H("HTTP/1.1 2_00 OK", CL4, body="BODY")
    v["status_099"] = H("HTTP/1.1 099 Low", CL4, body="BODY")
    v["status_1000"] = H("HTTP/1.1 1000 High", CL4, body="BODY")
    v["status_no_reason"] = H("HTTP/1.1 200", CL4, body="BODY")
    v["status_no_reason_space"] = H("HTTP/1.1 200 ", CL4, body="BODY")
    v["status_two_spaces"] = H("HTTP/1.1  200  OK", CL4, body="BODY")
    v["status_tabs"] = H("HTTP/1.1\t200\tOK", CL4, body="BODY")
    v["status_lf_only"] = H(OK, CL4, body="BODY", end="\n")
    v["status_eof_mid_line"] = [[OK, 1]]
    v["status_eof_mid_head"] = [[OK + "\r\n" + CL4 + "\r\n", 1]]
    v["status_404"] = H("HTTP/1.1 404 Not Found", "Content-Length: 0")
    v["status_204"] = H("HTTP/1.1 204 No Content")
    v["status_299"] = H("HTTP/1.1 299 Odd", CL4, body="BODY")
    # ── Interim answers ──
    cont = "HTTP/1.1 100 Continue\r\n\r\n"
    v["interim_100"] = [[cont, 1]] + H(OK, CL4, body="BODY")
    v["interim_103"] = [["HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n", 1]] + H(OK, CL4, body="BODY")
    v["interim_101"] = H("HTTP/1.1 101 Switching Protocols", "Upgrade: x", "Connection: upgrade")
    v["interim_100_x99"] = [[cont, 99]] + H(OK, CL4, body="BODY")
    v["interim_100_x100"] = [[cont, 100]] + H(OK, CL4, body="BODY")
    v["interim_100_long_header"] = [["HTTP/1.1 100 Continue\r\nX: ", 1], ["a", 70000], ["\r\n\r\n", 1]] + H(
        OK, CL4, body="BODY")
    v["interim_100_101_headers"] = [["HTTP/1.1 100 Continue\r\n", 1], ["X: a\r\n", 101], ["\r\n", 1]] + H(
        OK, CL4, body="BODY")
    # ── Header lines ──
    v["header_line_65536"] = [[OK + "\r\n" + CL4 + "\r\nX: ", 1], ["a", 65536 - 5], ["\r\n\r\nBODY", 1]]
    v["header_line_65537"] = [[OK + "\r\n" + CL4 + "\r\nX: ", 1], ["a", 65537 - 5], ["\r\n\r\nBODY", 1]]
    v["header_line_70000"] = [[OK + "\r\n" + CL4 + "\r\nX: ", 1], ["a", 70000], ["\r\n\r\nBODY", 1]]
    v["headers_100"] = [[OK + "\r\n" + CL4 + "\r\n", 1], ["X: a\r\n", 99], ["\r\nBODY", 1]]
    v["headers_101"] = [[OK + "\r\n" + CL4 + "\r\n", 1], ["X: a\r\n", 100], ["\r\nBODY", 1]]
    v["head_600k"] = [[OK + "\r\n" + CL4 + "\r\n", 1], ["X: " + "a" * 60000 + "\r\n", 10], ["\r\nBODY", 1]]
    v["header_obs_fold"] = H(OK, CL4, "X: a", " b", body="BODY")
    v["header_space_in_name"] = H(OK, "X Y: a", CL4, body="BODY")
    v["header_no_colon"] = H(OK, CL4, "garbage", body="BODY")
    v["header_bare_cr_value"] = H(OK, CL4, "X: a\rb", body="BODY")
    v["header_bare_cr_line"] = [[OK + "\r\n" + CL4 + "\r\nX: a\r\r\n\r\nBODY", 1]]
    v["header_nul_value"] = H(OK, CL4, "X: a\x00b", body="BODY")
    v["header_latin1_value"] = H(OK, CL4, "X: caf\xe9", body="BODY")
    v["header_empty_name"] = H(OK, ": a", CL4, body="BODY")
    # ── Content-Length ──
    v["cl_short"] = H(OK, "Content-Length: 10", body="BODY")
    v["cl_long"] = H(OK, "Content-Length: 2", body="BODY")
    v["cl_list_equal"] = H(OK, "Content-Length: 4, 4", body="BODYEXTRA")
    v["cl_two_equal"] = H(OK, CL4, CL4, body="BODY")
    v["cl_two_differ"] = H(OK, CL4, "Content-Length: 9", body="BODYEXTRA")
    v["cl_plus"] = H(OK, "Content-Length: +4", body="BODYEXTRA")
    v["cl_negative"] = H(OK, "Content-Length: -1", body="BODYEXTRA")
    v["cl_space_tab"] = H(OK, "Content-Length: \t4\t ", body="BODYEXTRA")
    v["cl_hex"] = H(OK, "Content-Length: 0x4", body="BODYEXTRA")
    v["cl_leading_zero"] = H(OK, "Content-Length: 0004", body="BODYEXTRA")
    v["cl_huge"] = H(OK, "Content-Length: 99999999999999999999999", body="BODY")
    v["cl_empty"] = H(OK, "Content-Length:", body="BODYEXTRA")
    # int(length): CPython 3.15.2's grammar (sign, underscores, Unicode
    # whitespace, the 4300-digit limit), the production image's http.client.
    v["cl_minus_zero"] = H(OK, "Content-Length: -0", body="BODYEXTRA")
    v["cl_plus_zero"] = H(OK, "Content-Length: +0", body="BODYEXTRA")
    v["cl_underscore"] = H(OK, "Content-Length: 0_4", body="BODYEXTRA")
    v["cl_underscore_double"] = H(OK, "Content-Length: 0__4", body="BODYEXTRA")
    v["cl_underscore_lead"] = H(OK, "Content-Length: _4", body="BODYEXTRA")
    v["cl_underscore_trail"] = H(OK, "Content-Length: 4_", body="BODYEXTRA")
    v["cl_sign_space"] = H(OK, "Content-Length: + 4", body="BODYEXTRA")
    v["cl_sign_two"] = H(OK, "Content-Length: ++4", body="BODYEXTRA")
    v["cl_sign_only"] = H(OK, "Content-Length: +", body="BODYEXTRA")
    v["cl_nbsp"] = H(OK, "Content-Length: 4\xa0", body="BODYEXTRA")
    v["cl_nel"] = H(OK, "Content-Length: \x854", body="BODYEXTRA")
    v["cl_fs"] = H(OK, "Content-Length: 4\x1c", body="BODYEXTRA")
    v["cl_vt_ff"] = H(OK, "Content-Length: \x0b4\x0c", body="BODYEXTRA")
    v["cl_superscript"] = H(OK, "Content-Length: \xb2", body="BODYEXTRA")
    v["cl_4300_digits"] = H(OK, "Content-Length: " + "0" * 4299 + "4", body="BODYEXTRA")
    v["cl_4301_digits"] = H(OK, "Content-Length: " + "0" * 4300 + "4", body="BODYEXTRA")
    v["cl_4301_digits_underscores"] = H(OK, "Content-Length: " + "0_" * 4300 + "4", body="BODYEXTRA")
    v["cl_2151_digits_4301_chars"] = H(OK, "Content-Length: " + "0_" * 2150 + "4", body="BODYEXTRA")
    v["cl_inner_space"] = H(OK, "Content-Length: 4 4", body="BODYEXTRA")
    v["cl_us"] = H(OK, "Content-Length: 4\x1f", body="BODYEXTRA")
    v["cl_lead_nbsp"] = H(OK, "Content-Length: \xa04", body="BODYEXTRA")
    v["cl_none"] = H(OK, body="BODYEXTRA")
    v["cl_none_http10"] = H("HTTP/1.0 200 OK", body="BODYEXTRA")
    # ── Transfer-Encoding ──
    v["te_chunked"] = chunked("4\r\nBODY\r\n0\r\n\r\n")
    v["te_chunked_upper"] = H(OK, "Transfer-Encoding: CHUNKED", body="4\r\nBODY\r\n0\r\n\r\n")
    v["te_chunked_trailing_space"] = H(OK, "Transfer-Encoding: chunked ", body="4\r\nBODY\r\n0\r\n\r\n")
    v["te_identity_chunked"] = H(OK, "Transfer-Encoding: identity, chunked", body="4\r\nBODY\r\n0\r\n\r\n")
    v["te_gzip"] = H(OK, "Transfer-Encoding: gzip", body="BODY")
    v["te_chunked_and_cl"] = H(OK, CHUNKED, "Content-Length: 2", body="4\r\nBODY\r\n0\r\n\r\n")
    v["te_http10_chunked"] = H("HTTP/1.0 200 OK", CHUNKED, body="4\r\nBODY\r\n0\r\n\r\n")
    # ── Chunked framing ──
    v["chunk_ext"] = chunked("4;x=y\r\nBODY\r\n0\r\n\r\n")
    v["chunk_upper_hex"] = chunked("A\r\nBODYBODYBO\r\n0\r\n\r\n")
    v["chunk_leading_space"] = chunked(" 4\r\nBODY\r\n0\r\n\r\n")
    v["chunk_trailing_space"] = chunked("4 \r\nBODY\r\n0\r\n\r\n")
    v["chunk_trailing_tab"] = chunked("4\t\r\nBODY\r\n0\r\n\r\n")
    v["chunk_trailing_vt"] = chunked("4\x0b\r\nBODY\r\n0\r\n\r\n")
    v["chunk_0x"] = chunked("0x4\r\nBODY\r\n0\r\n\r\n")
    v["chunk_plus"] = chunked("+4\r\nBODY\r\n0\r\n\r\n")
    v["chunk_underscore"] = chunked("0_4\r\nBODY\r\n0\r\n\r\n")
    v["chunk_empty_size"] = chunked("\r\nBODY\r\n0\r\n\r\n")
    # int(line, 16): CPython 3.15.2's grammar (the production image).
    v["chunk_0X"] = chunked("0X4\r\nBODY\r\n0\r\n\r\n")
    v["chunk_0x_underscore"] = chunked("0x_4\r\nBODY\r\n0\r\n\r\n")
    v["chunk_0x_only"] = chunked("0x\r\nBODY\r\n0\r\n\r\n")
    v["chunk_underscore_double"] = chunked("0__4\r\nBODY\r\n0\r\n\r\n")
    v["chunk_underscore_lead"] = chunked("_4\r\nBODY\r\n0\r\n\r\n")
    v["chunk_underscore_trail"] = chunked("4_\r\nBODY\r\n0\r\n\r\n")
    v["chunk_minus"] = chunked("-4\r\nBODY\r\n0\r\n\r\n")
    v["chunk_minus_zero"] = chunked("-0\r\nBODY\r\n0\r\n\r\n")
    v["chunk_minus_one"] = chunked("-1\r\nBODY\r\n0\r\n\r\n")
    v["chunk_minus_one_hex"] = chunked("-0x1\r\nBODY\r\n0\r\n\r\n")
    v["chunk_minus_one_second"] = chunked("4\r\nBODY\r\n-1\r\nMORE")
    v["chunk_plus_0x"] = chunked("+0x4\r\nBODY\r\n0\r\n\r\n")
    v["chunk_sign_space"] = chunked("+ 4\r\nBODY\r\n0\r\n\r\n")
    v["chunk_leading_tab_ff"] = chunked("\t\x0c4\r\nBODY\r\n0\r\n\r\n")
    v["chunk_inner_space"] = chunked("4 4\r\nBODY\r\n0\r\n\r\n")
    v["chunk_nbsp"] = chunked("4\xa0\r\nBODY\r\n0\r\n\r\n")
    v["chunk_zero_hex_prefix_last"] = chunked("4\r\nBODY\r\n0x0\r\n\r\n")
    v["chunk_space_before_ext"] = chunked(" 4 ;x\r\nBODY\r\n0\r\n\r\n")
    v["chunk_size_line_65536"] = [[OK + "\r\n" + CHUNKED + "\r\n\r\n", 1], ["0", 65536 - 3],
                                  ["4\r\nBODY\r\n0\r\n\r\n", 1]]
    v["chunk_size_line_65537"] = [[OK + "\r\n" + CHUNKED + "\r\n\r\n", 1], ["0", 65537 - 3],
                                  ["4\r\nBODY\r\n0\r\n\r\n", 1]]
    v["chunk_ext_70000"] = [[OK + "\r\n" + CHUNKED + "\r\n\r\n4;", 1], ["x", 70000], ["\r\nBODY\r\n0\r\n\r\n", 1]]
    v["chunk_lf_only"] = chunked("4\nBODY\n0\n\n")
    v["chunk_data_end_not_crlf"] = chunked("4\r\nBODYXX0\r\n\r\n")
    v["chunk_short_data"] = chunked("8\r\nBODY")
    v["chunk_no_last"] = chunked("4\r\nBODY\r\n")
    v["chunk_last_no_trailer_end"] = chunked("4\r\nBODY\r\n0\r\n")
    v["chunk_trailer"] = chunked("4\r\nBODY\r\n0\r\nX: y\r\n\r\n")
    v["chunk_trailer_garbage"] = chunked("4\r\nBODY\r\n0\r\nnot a header\r\n\r\n")
    v["chunk_trailer_65537"] = [[OK + "\r\n" + CHUNKED + "\r\n\r\n4\r\nBODY\r\n0\r\nX: ", 1], ["a", 65537 - 5],
                                ["\r\n\r\n", 1]]
    v["chunk_trailers_100"] = [[OK + "\r\n" + CHUNKED + "\r\n\r\n4\r\nBODY\r\n0\r\n", 1], ["X: a\r\n", 100],
                               ["\r\n", 1]]
    v["chunk_trailers_101"] = [[OK + "\r\n" + CHUNKED + "\r\n\r\n4\r\nBODY\r\n0\r\n", 1], ["X: a\r\n", 101],
                               ["\r\n", 1]]
    v["chunk_huge_size"] = chunked("FFFFFFFFFFFFFFFFFFFF\r\nBODY")
    v["chunk_16mib_then_garbage"] = [[OK + "\r\n" + CHUNKED + "\r\n\r\n1000000\r\n", 1], ["A", BODY_MAX],
                                     ["\r\nGARBAGE", 1]]
    v["chunk_over_16mib_split"] = [[OK + "\r\n" + CHUNKED + "\r\n\r\nFFFFFF\r\n", 1], ["A", 0xFFFFFF],
                                   ["\r\n2\r\nBC\r\nZZ\r\n", 1]]
    return v


def redirect_vectors():
    nxt = H(OK, CL4, body="NEXT")
    r = {}
    r["redirect_ok"] = (H("HTTP/1.1 302 Found", "Location: /next", "Content-Length: 0"), nxt)
    r["redirect_body_cl_short"] = (H("HTTP/1.1 302 Found", "Location: /next", "Content-Length: 10",
                                     body="BODY"), nxt)
    r["redirect_body_chunked_ok"] = (H("HTTP/1.1 302 Found", "Location: /next", CHUNKED,
                                       body="4\r\nBODY\r\n0\r\n\r\n"), nxt)
    r["redirect_body_chunked_bad"] = (H("HTTP/1.1 302 Found", "Location: /next", CHUNKED,
                                        body="Z\r\nBODY\r\n0\r\n\r\n"), nxt)
    r["redirect_body_chunk_line_65537"] = (
        [["HTTP/1.1 302 Found\r\nLocation: /next\r\n" + CHUNKED + "\r\n\r\n", 1], ["0", 65537 - 3],
         ["4\r\nBODY\r\n0\r\n\r\n", 1]], nxt)
    r["redirect_body_to_eof"] = (H("HTTP/1.1 302 Found", "Location: /next", body="BODY"), nxt)
    r["redirect_location_trailing_space"] = (H("HTTP/1.1 302 Found", "Location: /next ", "Content-Length: 0"),
                                             nxt)
    r["redirect_location_trailing_tab"] = (H("HTTP/1.1 302 Found", "Location: /next\t", "Content-Length: 0"),
                                           nxt)
    r["redirect_uri_header"] = (H("HTTP/1.1 301 Moved", "URI: /next", "Content-Length: 0"), nxt)
    r["redirect_two_locations"] = (H("HTTP/1.1 302 Found", "Location: /next", "Location: /other",
                                     "Content-Length: 0"), nxt)
    r["redirect_no_location"] = (H("HTTP/1.1 302 Found", "Content-Length: 0"), nxt)
    r["redirect_location_after_garbage"] = (H("HTTP/1.1 302 Found", "Content-Length: 0", "garbage",
                                              "Location: /next"), nxt)
    for code, reason in ((301, "Moved Permanently"), (303, "See Other"), (307, "Temporary Redirect"),
                         (308, "Permanent Redirect")):
        r[f"redirect_{code}"] = (H(f"HTTP/1.1 {code} {reason}", "Location: /next", "Content-Length: 0"), nxt)
    r["redirect_absolute_url"] = (H("HTTP/1.1 302 Found", "Location: http://127.0.0.1:1/next",
                                    "Content-Length: 0"), nxt)
    r["redirect_scheme_not_allowed"] = (H("HTTP/1.1 302 Found", "Location: file:///etc/passwd",
                                          "Content-Length: 0"), nxt)
    r["redirect_body_crl_like"] = (H("HTTP/1.1 302 Found", "Location: /next", CL4, body="BODY"), nxt)
    r["redirect_300"] = (H("HTTP/1.1 300 Multiple Choices", "Location: /next", "Content-Length: 0"), nxt)
    r["redirect_304"] = (H("HTTP/1.1 304 Not Modified", "Location: /next", "Content-Length: 0"), nxt)
    return r


def keep_open_vectors():
    """Served without the half-close (fix round 4): http.client stops where
    its own framing ends; a reader that frames the body otherwise waits for
    the end of a stream that never comes."""
    nxt = H(OK, CL4, body="NEXT")
    te_identity = "Transfer-Encoding: identity"
    two_te = (CHUNKED, "Transfer-Encoding: gzip")
    k = {}
    k["keep_open_status_ok"] = (H(OK, CL4, body="BODY"), None)
    k["keep_open_te_chunked"] = (chunked("4\r\nBODY\r\n0\r\n\r\n"), None)
    k["keep_open_cl_te_identity"] = (H(OK, CL4, te_identity, body="BODY"), None)
    k["keep_open_te_chunked_te_gzip"] = (H(OK, *two_te, body="4\r\nBODY\r\n0\r\n\r\n"), None)
    # Read to EOF by both: urllib's socket timeout too.
    k["keep_open_cl_none"] = (H(OK, body="BODY"), None)
    k["keep_open_redirect_ok"] = (H("HTTP/1.1 302 Found", "Location: /next", "Content-Length: 0"), nxt)
    k["keep_open_redirect_cl_te_identity"] = (
        H("HTTP/1.1 302 Found", "Location: /next", CL4, te_identity, body="BODY"), nxt)
    k["keep_open_redirect_te_chunked_te_gzip"] = (
        H("HTTP/1.1 302 Found", "Location: /next", *two_te, body="4\r\nBODY\r\n0\r\n\r\n"), nxt)
    return k


def generate_http_client_vectors():
    out = []
    for name, segments in vectors().items():
        kind, value = run(segments)
        out.append(_vector(name, segments, None, kind, value))
    for name, (segments, next_segments) in redirect_vectors().items():
        kind, value = run(segments, next_segments)
        out.append(_vector(name, segments, next_segments, kind, value))
    for name, (segments, next_segments) in keep_open_vectors().items():
        kind, value = run(segments, next_segments, keep_open=True)
        out.append(_vector(name, segments, next_segments, kind, value, keep_open=True))
    return {"body_max": BODY_MAX, "vectors": out}


def _vector(name, segments, next_segments, kind, value, keep_open=False):
    vec = {"name": name, "raw": segments}
    if keep_open:
        vec["keep_open"] = True
    if next_segments is not None:
        vec["next"] = next_segments
    if kind == "ok":
        vec["python"] = {"ok": _body_json(value)}
    else:
        vec["python"] = {"fails": value}
    return vec
