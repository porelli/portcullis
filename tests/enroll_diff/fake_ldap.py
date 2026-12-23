"""The harness's recording fake LDAP (stdlib BER) on 127.0.0.1:LDAP_PORT.

A port of enroll/tests/support/fake_ldap.rs `answer()` (the oracle's
ldServer, LLDAP v0.6.4 as probed): simple bind against the fixture bind
DN / password; searches under ou=people with an (uid=<v>) equality
filter, uid matched case-insensitively, the asked attributes (uid, mail,
givenName, sn, memberOf); searches under ou=groups with
(member=uid=<v>,ou=people,<base>), the value matched literally (one
holding '=' finds nothing); anything else 32 "No such object", another
filter 53. The directory is a dict the scenario changes between steps
(set_directory: a membership flipping), and `down` makes every new
connection close at once. Every message is recorded per connection as a
summary (op, base, filter, attributes, bind DN, password present), never
the password.
"""
import socket
import threading

from fixtures import LDAP_PORT, BIND_DN, LDAP_PW, BASE_DN


# ------------------------------------------------------------------ BER

def _len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def tlv(tag, content):
    return bytes([tag]) + _len(len(content)) + content


def ber_int(tag, v):
    b = v.to_bytes(max(1, (v.bit_length() + 8) // 8), "big", signed=True)
    return tlv(tag, b)


def octets(s):
    return tlv(0x04, s)


def parse(b, at=0):
    """One element at b[at:]: (tag byte, content bytes, children or None, end) or None."""
    if at + 2 > len(b):
        return None
    tag = b[at]
    n = b[at + 1]
    at += 2
    if n & 0x80:
        k = n & 0x7F
        if k == 0 or k > 4 or at + k > len(b):
            return None
        n = int.from_bytes(b[at:at + k], "big")
        at += k
    if at + n > len(b):
        return None
    content = b[at:at + n]
    kids = None
    if tag & 0x20:
        kids, i = [], 0
        while i < len(content):
            e = parse(content, i)
            if e is None:
                kids = None
                break
            kids.append(e)
            i = e[3]
    return tag, content, kids, at + n


def _msg(mid, op):
    return tlv(0x30, ber_int(0x02, mid) + op)


def _result(app, mid, code, matched=b"", diag=b""):
    return _msg(mid, tlv(app, tlv(0x0A, bytes([code])) + octets(matched) + octets(diag)))


def _attr(name, vals):
    return tlv(0x30, octets(name) + tlv(0x31, b"".join(octets(v) for v in vals)))


def _entry(mid, dn, attrs):
    return _msg(mid, tlv(0x64, octets(dn) + tlv(0x30, b"".join(attrs))))


def _fold(a, b):
    return a.lower() == b.lower()


# ------------------------------------------------------------------ the directory

def default_directory():
    """LLDAP-like people and groups (bytes)."""
    return {
        "people": {
            b"alice": (b"alice@example.org", b"Alice", b"Liddell"),
            b"bob": (b"bob@example.org", b"Bob", b"Builder"),
            b"a_b": (b"a_b@example.org", b"", b""),
            b"admin": (b"admin@example.org", b"", b""),
            b"carl": (b"carl@example.org", b"Carl", b""),
        },
        "groups": {
            b"lldap_admin": [b"admin"],
            b"users_photos": [b"alice", b"bob"],
        },
    }


def _b(v):
    return v.encode("utf-8", "surrogateescape") if isinstance(v, str) else bytes(v)


def directory_bytes(d):
    """A directory in default_directory()'s bytes form (from either form)."""
    return {
        "people": {_b(u): tuple(_b(x) for x in v) for u, v in (d.get("people") or {}).items()},
        "groups": {_b(g): [_b(m) for m in v] for g, v in (d.get("groups") or {}).items()},
        "errors": [_b(u) for u in (d.get("errors") or [])],
    }


class FakeLdap:
    def __init__(self, port=LDAP_PORT, bind_dn=BIND_DN.encode(), bind_pw=LDAP_PW.encode(), base=BASE_DN.encode()):
        self.bind_dn, self.bind_pw, self.base = bind_dn, bind_pw, base
        self.lock = threading.Lock()
        self.dir = default_directory()
        self.down = False
        self.log = []
        self.conns = 0
        self.closed = 0
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", port))
        self.sock.listen(64)
        self.stopped = False
        threading.Thread(target=self._accept, daemon=True).start()

    def set_directory(self, d=None, down=False):
        """d: default_directory()'s form (bytes), or its JSON form (str:
        {"people": {uid: [mail, givenName, sn]}, "groups": {cn: [uid]},
        "errors": [uid]}): a group search for a uid in "errors" answers
        resultCode 1 (operationsError), the oracle's failing userGroups."""
        if d is not None:
            d = directory_bytes(d)
        with self.lock:
            self.dir = d if d is not None else default_directory()
            self.down = down

    def take(self):
        with self.lock:
            out, self.log = self.log, []
        return out

    def close(self):
        self.stopped = True
        try:
            self.sock.close()
        except OSError:
            pass

    def _accept(self):
        while not self.stopped:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            with self.lock:
                self.conns += 1
                n = self.conns
                down = self.down
            if down:
                with self.lock:
                    self.log.append({"conn": n, "op": "refused"})
                threading.Thread(target=self._refuse, args=(c,), daemon=True).start()
                continue
            threading.Thread(target=self._serve, args=(c, n), daemon=True).start()

    @staticmethod
    def _refuse(c):
        """Down: the client's first message is read whole, then the
        connection is closed with nothing unread, so the client always
        sees a clean EOF (a close with its bind still unread would be an
        RST or an EOF depending on timing)."""
        buf = b""
        c.settimeout(2)
        try:
            while parse(buf) is None:
                d = c.recv(65536)
                if not d:
                    break
                buf += d
        except OSError:
            pass
        try:
            c.close()
        except OSError:
            pass

    def _serve(self, c, n):
        buf = b""
        c.settimeout(60)
        try:
            while True:
                e = parse(buf)
                while e is None:
                    d = c.recv(65536)
                    if not d:
                        self._rec(n, {"op": "eof"})
                        return
                    buf += d
                    e = parse(buf)
                raw, buf = buf[:e[3]], buf[e[3]:]
                out, rec = self.answer(raw)
                self._rec(n, rec)
                if rec.get("op") == "unbind":
                    return
                if out:
                    c.sendall(out)
        except OSError:
            self._rec(n, {"op": "reset"})
        finally:
            try:
                c.close()
            except OSError:
                pass

    def _rec(self, n, rec):
        with self.lock:
            rec = dict(rec, conn=n)
            self.log.append(rec)

    def answer(self, raw):
        """(reply bytes, transcript record) of one LDAPMessage."""
        e = parse(raw)
        if e is None or not e[2] or len(e[2]) < 2:
            return b"", {"op": "garbage", "len": len(raw)}
        mid = int.from_bytes(e[2][0][1], "big", signed=True) if e[2][0][1] else 0
        op = e[2][1]
        tag, kids = op[0], op[2] or []
        ctrls = len(e[2]) > 2
        if tag == 0x42:
            return b"", {"op": "unbind", "id": mid}
        if tag == 0x60 and len(kids) == 3:
            dn, pw = kids[1][1], kids[2][1]
            rec = {"op": "bind", "id": mid, "dn": dn.decode("latin-1"), "password": bool(pw),
                   "password_ok": pw == self.bind_pw, "controls": ctrls}
            if _fold(dn, self.bind_dn) and pw == self.bind_pw:
                return _result(0x61, mid, 0), rec
            return _result(0x61, mid, 49, diag=b"Invalid credentials"), rec
        if not (tag == 0x63 and len(kids) == 8):
            return b"", {"op": "other", "tag": tag, "id": mid}
        sbase = kids[0][1]
        f = kids[6]
        attrs = [a[1] for a in (kids[7][2] or [])]
        rec = {"op": "search", "id": mid, "base": sbase.decode("latin-1"), "scope": kids[1][1].hex(),
               "deref": kids[2][1].hex(), "size": kids[3][1].hex(), "time": kids[4][1].hex(),
               "types_only": kids[5][1].hex(), "filter": f[1].hex(),
               "attrs": [a.decode("latin-1") for a in attrs], "controls": ctrls}
        if f[0] != 0xA3 or not f[2] or len(f[2]) != 2:
            return _result(0x65, mid, 53, diag=b"unsupported filter"), rec
        fattr, fval = f[2][0][1], f[2][1][1]
        with self.lock:
            people = dict(self.dir["people"])
            groups = {k: list(v) for k, v in self.dir["groups"].items()}
            errors = list(self.dir.get("errors") or [])
        out, count = b"", 0
        base = self.base
        if _fold(sbase, b"ou=people," + base) and _fold(fattr, b"uid"):
            for uid, (mail, given, sn) in sorted(people.items()):
                if not _fold(uid, fval):
                    continue
                al = []
                for a in attrs:
                    if _fold(a, b"memberOf"):
                        of = [b"cn=" + cn + b",ou=groups," + base for cn, m in sorted(groups.items())
                              if any(_fold(x, uid) for x in m)]
                        al.append(_attr(a, of))
                        continue
                    v = {b"uid": uid, b"mail": mail, b"givenname": given, b"sn": sn}.get(a.lower(), b"")
                    if v:
                        al.append(_attr(a, [v]))
                out += _entry(mid, b"uid=" + uid + b",ou=people," + base, al)
                count += 1
        elif _fold(sbase, b"ou=groups," + base) and _fold(fattr, b"member"):
            suffix = b",ou=people," + base
            ok = len(fval) > len(suffix) + 4 and _fold(fval[:4], b"uid=") and _fold(fval[-len(suffix):], suffix)
            uid = fval[4:-len(suffix)] if ok else b""
            ok = ok and b"=" not in uid
            if ok and any(_fold(x, uid) for x in errors):
                rec["error"] = 1
                return _result(0x65, mid, 1, diag=b"operations error"), rec
            for cn, m in sorted(groups.items()):
                if ok and any(_fold(x, uid) for x in m):
                    out += _entry(mid, b"cn=" + cn + b",ou=groups," + base, [_attr(b"cn", [cn])])
                    count += 1
        else:
            return _result(0x65, mid, 32, diag=b"No such object"), rec
        rec["entries"] = count
        return out + _result(0x65, mid, 0), rec
