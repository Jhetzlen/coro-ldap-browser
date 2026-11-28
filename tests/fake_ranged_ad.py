"""A tiny fake Active Directory for tests/ranged_server_tests.cpp: anonymous
bind, base and subtree searches (objectClass=* only), and AD's ranged
retrieval (MS-ADTS 3.1.1.3.1.3.3) with MaxValRange 1500: a group of 3200
members comes back as member;range=0-1499 (next to a value-less member for
"*"), member;range=1500-2999 and member;range=3000-*.

    python tests/fake_ranged_ad.py PORT
    BROWSER_TEST_RANGED_HOST=127.0.0.1 BROWSER_TEST_RANGED_PORT=PORT browser_tests "[ranged-server]"
"""
import asyncio
import re
import sys

BASE = "DC=corp,DC=example,DC=com"
MAX_VAL_RANGE = 1500
BIG = 3200

# ---- BER -----------------------------------------------------------------


def enc_len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def tlv(tag, content):
    return bytes([tag]) + enc_len(len(content)) + content


def enc_int(tag, v):
    n = max(1, (v.bit_length() + 8) // 8)
    return tlv(tag, v.to_bytes(n, "big", signed=True))


def enc_str(s, tag=0x04):
    return tlv(tag, s.encode() if isinstance(s, str) else s)


def seq(*parts, tag=0x30):
    return tlv(tag, b"".join(parts))


def dec(buf, i):
    tag = buf[i]
    i += 1
    length = buf[i]
    i += 1
    if length & 0x80:
        n = length & 0x7F
        length = int.from_bytes(buf[i:i + n], "big")
        i += n
    return tag, buf[i:i + length], i + length


def children(content):
    out, i = [], 0
    while i < len(content):
        t, c, i = dec(content, i)
        out.append((t, c))
    return out


def as_int(c):
    return int.from_bytes(c, "big", signed=True) if c else 0


# ---- the directory -------------------------------------------------------
entries = {}  # lower dn -> (dn, {attr: [values]})


def add(dn, **attrs):
    entries[dn.lower()] = (dn, {k: v if isinstance(v, list) else [v] for k, v in attrs.items()})


def user(i):
    return f"CN=User {i:04},OU=Staff,{BASE}"


def build():
    add(BASE, objectClass=["top", "domain", "domainDNS"], dc="corp")
    add(f"OU=Staff,{BASE}", objectClass=["top", "organizationalUnit"], ou="Staff")
    add(f"OU=Groups,{BASE}", objectClass=["top", "organizationalUnit"], ou="Groups")
    for i in range(BIG):
        add(user(i), objectClass=["top", "person", "organizationalPerson", "user"], cn=f"User {i:04}",
            sAMAccountName=f"user{i:04}")
    add(f"CN=Everyone,OU=Groups,{BASE}", objectClass=["top", "group"], cn="Everyone", sAMAccountName="Everyone",
        member=[user(i) for i in range(BIG)])
    add(f"CN=Few,OU=Groups,{BASE}", objectClass=["top", "group"], cn="Few", member=[user(i) for i in range(3)])


def root_dse():
    return {"namingContexts": [BASE], "defaultNamingContext": [BASE], "supportedLDAPVersion": ["3"],
            "supportedCapabilities": ["1.2.840.113556.1.4.800"], "vendorName": ["fake_ranged_ad.py"],
            "objectClass": ["top"]}


RANGE = re.compile(r"^(.*);range=(\d+)-(\d+|\*)$", re.IGNORECASE)


def window(name, values, low, high):
    """AD's answer for values[low..high] (high None: to the end), at most MAX_VAL_RANGE of them."""
    end = len(values) if high is None else min(len(values), high + 1)
    end = min(end, low + MAX_VAL_RANGE)
    last = end >= len(values)
    return f"{name};range={low}-{'*' if last else end - 1}", values[low:end]


def attribute_parts(attrs, wanted):
    """(description, values) pairs: plain attributes, or a window past MAX_VAL_RANGE values."""
    want = [w.lower() for w in wanted]
    every = not want or "*" in want
    out = []
    for k, v in attrs.items():
        if every or k.lower() in want:
            if len(v) > MAX_VAL_RANGE:
                if every:
                    out.append((k, []))  # AD's value-less companion
                out.append(window(k, v, 0, None))
            else:
                out.append((k, v))
    for w in wanted:
        m = RANGE.match(w)
        if not m:
            continue
        name, low, high = m.group(1), int(m.group(2)), None if m.group(3) == "*" else int(m.group(3))
        for k, v in attrs.items():
            if k.lower() == name.lower() and low <= len(v):
                out.append(window(k, v, low, high))
    return out


def entry_msg(mid, dn, attrs, wanted):
    parts = [seq(enc_str(k), seq(*[enc_str(x) for x in v], tag=0x31)) for k, v in attribute_parts(attrs, wanted)]
    return seq(enc_int(0x02, mid), seq(enc_str(dn), seq(*parts), tag=0x64))


def done(mid, tag, code=0, msg=""):
    return seq(enc_int(0x02, mid), seq(enc_int(0x0A, code), enc_str(""), enc_str(msg), tag=tag))


def search(mid, op):
    parts = children(op)
    base = parts[0][1].decode()
    scope = as_int(parts[1][1])
    wanted = [c.decode() for _, c in children(parts[7][1])]
    print(f"search base={base!r} scope={scope} attrs={wanted}", file=sys.stderr, flush=True)
    if base == "" and scope == 0:
        return [entry_msg(mid, "", root_dse(), wanted), done(mid, 0x65)]
    low = base.lower()
    if low not in entries:
        return [done(mid, 0x65, 32, "0000208D: NameErr: DSID-03100241, problem 2001 (NO_OBJECT)")]
    out = []
    for k, (dn, attrs) in entries.items():
        if (scope == 0 and k == low) or (scope == 1 and k.split(",", 1)[-1] == low) or \
                (scope == 2 and (k == low or k.endswith("," + low))):
            out.append(entry_msg(mid, dn, attrs, wanted))
    return out + [done(mid, 0x65)]


async def handle(reader, writer):
    buf = b""
    try:
        while True:
            data = await reader.read(65536)
            if not data:
                break
            buf += data
            while len(buf) >= 2:
                try:
                    _, msg, end = dec(buf, 0)
                except IndexError:
                    break
                if end > len(buf):
                    break
                buf = buf[end:]
                parts = children(msg)
                mid = as_int(parts[0][1])
                tag, op = parts[1]
                if tag == 0x60:
                    writer.write(done(mid, 0x61))
                elif tag == 0x42:
                    writer.close()
                    return
                elif tag == 0x63:
                    for m in search(mid, op):
                        writer.write(m)
                elif tag == 0x50:
                    pass
                elif tag == 0x77:
                    writer.write(seq(enc_int(0x02, mid),
                                     seq(enc_int(0x0A, 2), enc_str(""), enc_str("unsupported"), tag=0x78)))
                else:
                    print(f"unhandled op {tag:#x}", file=sys.stderr, flush=True)
                    writer.write(done(mid, tag + 1, 53, "00000057: unwilling"))
                await writer.drain()
    except (ConnectionError, asyncio.IncompleteReadError):
        pass
    finally:
        writer.close()


async def main(port):
    build()
    server = await asyncio.start_server(handle, "127.0.0.1", port)
    print(f"listening on {port}", file=sys.stderr, flush=True)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main(int(sys.argv[1])))
