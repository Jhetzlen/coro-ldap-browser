"""A tiny fake Active Directory for tests/ranged_server_tests.cpp: anonymous
bind, base and subtree searches (equality, presence, AND, OR and NOT filters;
distinguishedName as an attribute), memberOf kept from member, adds, modifies
and deletes (a leaf only; refused for an entry whose RDN value starts with
"Locked"), a busy answer to a search whose base or filter says "Busy", tokenGroups
on a base read that asks for it (the security groups an account is in,
nesting resolved, its primary group's SID included), LDAP_MATCHING_RULE_IN_CHAIN
on member and memberOf, a count of searches in the root DSE's fakeSearches
(the root DSE reads left out), and AD's ranged
retrieval (MS-ADTS 3.1.1.3.1.3.3) with MaxValRange 1500: a group of 3200
members comes back as member;range=0-1499 (next to a value-less member for
"*"), member;range=1500-2999 and member;range=3000-*. Deep User is in 13
groups of OU=Deep that are in 37 more, over 4 levels; User 0002 is in a
distribution group (itself in another one).

    python tests/fake_ranged_ad.py PORT
    BROWSER_TEST_RANGED_HOST=127.0.0.1 BROWSER_TEST_RANGED_PORT=PORT browser_tests "[ranged-server]"
"""
import asyncio
import re
import sys

BASE = "DC=corp,DC=example,DC=com"
MAX_VAL_RANGE = 1500
BIG = 3200
IN_CHAIN = "1.2.840.113556.1.4.1941"
SECURITY_GLOBAL = "-2147483646"
DISTRIBUTION_GLOBAL = "2"
DEEP = [13, 13, 12, 12]  # groups per nesting level: 50
searches = 0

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
        member=[user(i) for i in range(BIG)], objectSid=sid(1001), groupType=SECURITY_GLOBAL)
    add(f"CN=Few,OU=Groups,{BASE}", objectClass=["top", "group"], cn="Few", member=[user(i) for i in range(3)],
        objectSid=sid(1002), groupType=SECURITY_GLOBAL)
    # Few is in Nested; every user's primary group is Domain Users (RID 513), listed in no member.
    add(f"CN=Nested,OU=Groups,{BASE}", objectClass=["top", "group"], cn="Nested", member=[f"CN=Few,OU=Groups,{BASE}"],
        objectSid=sid(1003), groupType=SECURITY_GLOBAL)
    add(f"CN=Domain Users,OU=Groups,{BASE}", objectClass=["top", "group"], cn="Domain Users", objectSid=sid(513),
        groupType=SECURITY_GLOBAL)
    build_deep()
    for i in range(3):
        _, attrs = entries[user(i).lower()]
        attrs["objectSid"] = [sid(1100 + i)]
        attrs["primaryGroupID"] = ["513"]
    for _, (dn, attrs) in list(entries.items()):
        for m in attrs.get("member", []):
            entries[m.lower()][1].setdefault("memberOf", []).append(dn)


def deep_group(level, i):
    return f"CN=Tier {level}-{i:02},OU=Deep,{BASE}"


def build_deep():
    """Deep User: directly in the 13 groups of level 0, each level's groups in
    the next level's (two parents each, so some are reached twice), 50 in all.
    User 0002 is in a distribution group, which is in another one."""
    add(f"OU=Deep,{BASE}", objectClass=["top", "organizationalUnit"], ou="Deep")
    user_dn = f"CN=Deep User,OU=Deep,{BASE}"
    add(user_dn, objectClass=["top", "person", "organizationalPerson", "user"], cn="Deep User",
        objectSid=sid(1500), primaryGroupID="513")
    rid = 2000
    for level, count in enumerate(DEEP):
        for i in range(count):
            if level == 0:
                members = [user_dn]
            else:
                below = DEEP[level - 1]
                members = sorted({deep_group(level - 1, i % below), deep_group(level - 1, (i + 1) % below)})
            add(deep_group(level, i), objectClass=["top", "group"], cn=f"Tier {level}-{i:02}", member=members,
                objectSid=sid(rid), groupType=SECURITY_GLOBAL)
            rid += 1
    add(f"CN=Deep Mail,OU=Deep,{BASE}", objectClass=["top", "group"], cn="Deep Mail", member=[user(2)],
        objectSid=sid(rid), groupType=DISTRIBUTION_GLOBAL)
    add(f"CN=Deep Mail All,OU=Deep,{BASE}", objectClass=["top", "group"], cn="Deep Mail All",
        member=[f"CN=Deep Mail,OU=Deep,{BASE}"], objectSid=sid(rid + 1), groupType=DISTRIBUTION_GLOBAL)


def security(attrs):
    return any(int(t) < 0 for t in attrs.get("groupType", []))


def token_groups(attrs):
    """The SIDs of the security groups an account is in, nested ones included, and its primary group's."""
    out, seen = [], set()
    frontier = list(attrs.get("memberOf", []))
    while frontier:
        dn = frontier.pop(0)
        if dn.lower() in seen or dn.lower() not in entries:
            continue
        seen.add(dn.lower())
        group = entries[dn.lower()][1]
        if not security(group):
            continue  # nor what a distribution group is in
        out.extend(group.get("objectSid", []))
        frontier.extend(group.get("memberOf", []))
    if attrs.get("primaryGroupID") and attrs.get("objectSid"):
        primary = attrs["objectSid"][0][:-4] + int(attrs["primaryGroupID"][0]).to_bytes(4, "little")
        if primary not in out:
            out.append(primary)
    return out


def in_chain(attrs, name, target):
    """`target` (lower case) among the DNs `name` leads to, followed transitively."""
    seen, frontier = set(), list(attrs.get(name, []))
    while frontier:
        dn = frontier.pop(0).lower()
        if dn == target:
            return True
        if dn in seen or dn not in entries:
            continue
        seen.add(dn)
        frontier.extend(entries[dn][1].get(name, []))
    return False


def sid(rid):
    """S-1-5-21-1-2-3-rid in binary form."""
    subs = [21, 1, 2, 3, rid]
    return bytes([1, len(subs)]) + (5).to_bytes(6, "big") + b"".join(s.to_bytes(4, "little") for s in subs)


def root_dse():
    return {"namingContexts": [BASE], "defaultNamingContext": [BASE], "supportedLDAPVersion": ["3"],
            "supportedCapabilities": ["1.2.840.113556.1.4.800"], "vendorName": ["fake_ranged_ad.py"],
            "objectClass": ["top"], "fakeSearches": [str(searches)]}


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


def as_bytes(v):
    return v.lower().encode() if isinstance(v, str) else v


def matches(tag, content, dn, attrs):
    """RFC 4511 filters: and, or, not, equalityMatch, present; anything else matches."""
    if tag in (0xA0, 0xA1):
        results = [matches(t, c, dn, attrs) for t, c in children(content)]
        return all(results) if tag == 0xA0 else any(results)
    if tag == 0xA2:
        t, c, _ = dec(content, 0)
        return not matches(t, c, dn, attrs)
    if tag == 0x87:
        name = content.decode().lower()
        return name == "objectclass" or any(k.lower() == name for k in attrs)
    if tag == 0xA3:
        (_, name), (_, value) = children(content)
        name = name.decode().lower()
        values = [dn] if name == "distinguishedname" else \
            [v for k, vs in attrs.items() if k.lower() == name for v in vs]
        return any(as_bytes(v) == value.lower() if isinstance(v, str) else v == value for v in values)
    if tag == 0xA9:
        parts = {t: c for t, c in children(content)}
        rule = parts.get(0x81, b"").decode()
        name = parts.get(0x82, b"").decode()
        value = parts.get(0x83, b"").decode().lower()
        if rule == IN_CHAIN and name.lower() in ("member", "memberof"):
            key = "member" if name.lower() == "member" else "memberOf"
            return in_chain(attrs, key, value)
    return True


def search(mid, op):
    parts = children(op)
    base = parts[0][1].decode()
    scope = as_int(parts[1][1])
    wanted = [c.decode() for _, c in children(parts[7][1])]
    print(f"search base={base!r} scope={scope} attrs={wanted}", file=sys.stderr, flush=True)
    if b"busy" in base.lower().encode() or b"busy" in parts[6][1].lower():
        return [done(mid, 0x65, 51, "00002024: SvcErr: DSID-02080490, problem 5001 (BUSY)")]
    if base == "" and scope == 0:
        return [entry_msg(mid, "", root_dse(), wanted), done(mid, 0x65)]
    global searches
    searches += 1
    low = base.lower()
    if low not in entries:
        return [done(mid, 0x65, 32, "0000208D: NameErr: DSID-03100241, problem 2001 (NO_OBJECT)")]
    tag, content = parts[6]
    out = []
    for k, (dn, attrs) in entries.items():
        if ((scope == 0 and k == low) or (scope == 1 and k.split(",", 1)[-1] == low) or
                (scope == 2 and (k == low or k.endswith("," + low)))) and matches(tag, content, dn, attrs):
            if scope == 0 and "tokengroups" in (w.lower() for w in wanted) and "objectSid" in attrs:
                attrs = dict(attrs, tokenGroups=token_groups(attrs))
            out.append(entry_msg(mid, dn, attrs, wanted))
    return out + [done(mid, 0x65)]


def attributes_of(content):
    """A SEQUENCE OF {type, SET OF value} as {type: [values]}."""
    out = {}
    for _, a in children(content):
        (_, name), (_, values) = children(a)
        out[name.decode()] = [v.decode() for _, v in children(values)]
    return out


def locked(dn):
    return dn.split(",", 1)[0].split("=", 1)[-1].startswith("Locked")


def has_children(low):
    return any(k.endswith("," + low) for k in entries)


def set_member_of(group_dn, member, present):
    target = entries.get(member.lower())
    if target is None:
        return
    values = target[1].setdefault("memberOf", [])
    if present and group_dn not in values:
        values.append(group_dn)
    elif not present and group_dn in values:
        values.remove(group_dn)


def add_op(op):
    (_, dn), (_, attrs) = children(op)
    dn = dn.decode()
    print(f"add {dn!r}", file=sys.stderr, flush=True)
    low = dn.lower()
    if low in entries:
        return 68, "00000524: UpdErr: DSID-031A11E2, problem 6005 (ENTRY_EXISTS)"
    if low.split(",", 1)[-1] not in entries:
        return 32, "0000208D: NameErr: DSID-03100241, problem 2001 (NO_OBJECT)"
    entries[low] = (dn, attributes_of(attrs))
    for m in entries[low][1].get("member", []):
        set_member_of(dn, m, True)
    return 0, ""


def modify_op(op):
    (_, dn), (_, changes) = children(op)
    dn = dn.decode()
    print(f"modify {dn!r}", file=sys.stderr, flush=True)
    low = dn.lower()
    if low not in entries:
        return 32, "0000208D: NameErr: DSID-03100241, problem 2001 (NO_OBJECT)"
    if locked(dn):
        return 50, "00002098: SecErr: DSID-03150F94, problem 4003 (INSUFF_ACCESS_RIGHTS)"
    attrs = entries[low][1]
    for _, change in children(changes):
        (_, operation), (_, partial) = children(change)
        (_, name), (_, values) = children(partial)
        name = name.decode()
        values = [v.decode() for _, v in children(values)]
        key = next((k for k in attrs if k.lower() == name.lower()), name)
        current = attrs.setdefault(key, [])
        operation = as_int(operation)
        if operation == 0:
            current.extend(v for v in values if v not in current)
        elif operation == 1:
            for v in values or list(current):
                if v in current:
                    current.remove(v)
        else:
            current[:] = values
        if key.lower() == "member":
            for v in values:
                set_member_of(dn, v, operation != 1)
    return 0, ""


def delete_op(op):
    dn = op.decode()
    print(f"delete {dn!r}", file=sys.stderr, flush=True)
    low = dn.lower()
    if low not in entries:
        return 32, "0000208D: NameErr: DSID-03100241, problem 2001 (NO_OBJECT)"
    if locked(dn):
        return 50, "00002098: SecErr: DSID-03150F94, problem 4003 (INSUFF_ACCESS_RIGHTS)"
    if has_children(low):
        return 66, "00002015: UpdErr: DSID-030A0AF3, problem 6003 (CANT_ON_NON_LEAF)"
    del entries[low]
    return 0, ""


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
                elif tag in (0x68, 0x66, 0x4A):
                    code, why = {0x68: add_op, 0x66: modify_op, 0x4A: delete_op}[tag](op)
                    writer.write(done(mid, {0x68: 0x69, 0x66: 0x67, 0x4A: 0x6B}[tag], code, why))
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
