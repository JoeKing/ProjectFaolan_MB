r"""clean_capture.py - repair DAMAGED network frames of a recording before the decoder reads it (Slave job lower-floor-map-and-nine-item-keys, owner YES 30 Nov 2026).

PLAIN WORDS: now and then a network packet reaches the PC broken (its TCP checksum is wrong). The game asks for it again and gets a good copy; Wireshark saves BOTH.
The decoder unpacks one long compressed stream per map, so ONE broken packet stopped it and the rest of that map was lost (NecT3_9DYW2, 30 Nov 2026: 156 broken frames, 94 % of the messages never read).
THIS writes a working COPY of the recording in which every server -> game connection that holds a broken frame carries each byte once, in order, taken from the good copies.
  * EVERY frame stays where it was, with its number and time, so the rows the loaders already stored keep the same frame and time. A broken frame carries the good bytes (with the
    headers of a good frame: a broken header can hold a wrong flag that would end the connection); a frame with nothing left to carry (a re-sent one) is made invisible to the decoder.
  * A connection without a broken frame is copied byte for byte. A recording without any broken frame gets no copy at all: the decoder reads the original.
  * The recording itself is only read, never changed. Only server -> client frames (source port 7000-7999) are looked at: the PC's own frames carry no checksum in a capture.
  * Bytes that exist only in a broken frame (no good copy at all) are kept as they are and counted; nothing is thrown away.
Reads pcapng, little endian, Ethernet, IPv4 (what Wireshark writes here). Anything else is left alone.

Used by tshark_dump.py. By hand:  python -I clean_capture.py <recording.pcapng> [cleaned.pcapng]      (no output name = only count the damaged frames)
"""
import json, os, struct, sys

CLEANER_VERSION = 1
MAX_CHUNK = 60000          # most bytes one rebuilt frame may carry (an IPv4 packet holds under 65,536)
MAX_JUNK_FRAMES = 8        # a "connection" made only of broken frames with a broken address is never longer than this (seen: 1 to 3)
SHB = 0x0A0D0D0A
EPB = 6


def _blocks(path):
    """(block type, whole block bytes) of a pcapng file; ValueError when it is not a little-endian pcapng"""
    with open(path, "rb") as f:
        first = True
        while True:
            head = f.read(8)
            if len(head) < 8: return
            kind, length = struct.unpack("<II", head)
            if first:
                magic = f.read(4); f.seek(-4, 1)
                if kind != SHB or magic != b"\x4d\x3c\x2b\x1a": raise ValueError("not a little-endian pcapng file")
                first = False
            if length < 12: return
            rest = f.read(length - 8)
            if len(rest) < length - 8: return          # a cut-off last block (Wireshark still writing): left out, as tshark leaves it out
            yield kind, head + rest


def _sum16(data):
    """the 16-bit ones' complement sum of data (0xFFFF for a correct TCP segment with its checksum inside). 2^16 = 1 (mod 65535), so one big number does it."""
    if len(data) % 2: data += b"\x00"
    n = int.from_bytes(data, "big")
    return 0 if n == 0 else (n % 0xFFFF or 0xFFFF)


def _server_frame(block):
    """the parts of a server -> client TCP frame, or None. dict(frame, ihl, thl, key, seq, flags, payload, ok, broken)
    broken = a length field of the frame itself is damaged (the IP or TCP header says more or less than a frame can be): its bytes cannot be placed, only emptied."""
    captured, original = struct.unpack_from("<II", block, 20)
    frame = block[28:28 + captured]
    if captured < original: return None                          # cut short by the capture settings, not damaged: left alone
    if len(frame) < 54 or frame[12:14] != b"\x08\x00" or frame[23] != 6: return None
    ihl = (frame[14] & 15) * 4
    if ihl < 20 or 14 + ihl + 20 > len(frame): return None
    sport, dport = struct.unpack_from(">HH", frame, 14 + ihl)
    if not 7000 <= sport <= 7999: return None
    total = struct.unpack_from(">H", frame, 16)[0]
    broken = total < ihl + 20 or total > len(frame) - 14
    segment = frame[14 + ihl:] if broken else frame[14 + ihl:14 + total]
    thl = (segment[12] >> 4) * 4
    if thl < 20 or thl > len(segment): broken = True; thl = 20
    ok = not broken and _sum16(frame[26:34] + struct.pack(">BBH", 0, 6, len(segment)) + segment) == 0xFFFF
    return dict(frame=frame, ihl=ihl, thl=thl, key=(frame[26:34], sport, dport), seq=struct.unpack_from(">I", segment, 4)[0], flags=segment[13], payload=segment[thl:], ok=ok, broken=broken)


def _signed(a, b):
    """a - b of two TCP sequence numbers, wrap-around taken into account"""
    return ((a - b + 0x80000000) & 0xFFFFFFFF) - 0x80000000


def _survey(path):
    """pass 1 -> (connections, damaged frame count). connections[key] = dict(syn, first, low, good_end, good, frames, damaged)"""
    flows = {}; damaged = 0
    for kind, block in _blocks(path):
        if kind != EPB: continue
        p = _server_frame(block)
        if not p: continue
        f = flows.setdefault(p["key"], dict(syn=None, first=None, low=0, good_end=0, good=0, frames=0, damaged=0))
        if p["flags"] & 2:
            if p["ok"] or f["syn"] is None: f["syn"] = (p["seq"] + 1) & 0xFFFFFFFF
            continue
        if not p["payload"]: continue                    # a broken frame without data harms nothing and is not counted
        f["frames"] += 1
        if not p["ok"]: damaged += 1; f["damaged"] += 1
        if p["ok"]:
            if f["first"] is None: f["first"] = p["seq"]
            off = _signed(p["seq"], f["first"]); f["good"] += 1
            f["low"] = min(f["low"], off); f["good_end"] = max(f["good_end"], off + len(p["payload"]))
    for f in flows.values():
        if f["syn"] is not None:                       # offsets are counted from the first byte after the handshake
            f["base"] = f["syn"]
            if f["first"] is not None: f["good_end"] += _signed(f["first"], f["syn"])
        elif f["first"] is not None:                   # a recording that starts mid-connection: from the lowest byte seen
            f["base"] = (f["first"] + f["low"]) & 0xFFFFFFFF
            f["good_end"] -= f["low"]
        else: f["base"] = None
    return flows, damaged


def count_damaged(path):
    """number of damaged server -> client frames that carry data (0 = the decoder may read the file as it is)"""
    try: return _survey(path)[1]
    except ValueError: return 0


def _offset(flow, p):
    """where the payload of this frame belongs in its connection, or None when it cannot be placed (a damaged frame with a damaged number or length)"""
    if p["broken"]: return None
    a = _signed(p["seq"], flow["base"])
    if a < 0: return None
    if not p["ok"] and a > flow["good_end"]: return None
    return a


def _inert(block):
    """the same pcapng block, same time, but the frame is no longer an internet packet (Ethernet type 0x88B5, free for local use): the decoder passes over it"""
    return block[:40] + b"\x88\xb5" + block[42:]


def _rebuilt(block, head, seq, payload):
    """the same pcapng block (same time) with the headers of the frame `head`, this TCP sequence number and this payload (checksums made right)"""
    ihl, thl, frame = head["ihl"], head["thl"], head["frame"]
    ip = bytearray(frame[14:14 + ihl]); tcp = bytearray(frame[14 + ihl:14 + ihl + thl])
    struct.pack_into(">H", ip, 2, ihl + thl + len(payload))
    ip[10:12] = b"\x00\x00"; struct.pack_into(">H", ip, 10, 0xFFFF - _sum16(bytes(ip)))
    struct.pack_into(">I", tcp, 4, seq); tcp[16:18] = b"\x00\x00"
    segment = bytes(tcp) + payload
    struct.pack_into(">H", tcp, 16, 0xFFFF - _sum16(bytes(ip[12:20]) + struct.pack(">BBH", 0, 6, len(segment)) + segment))
    new = bytes(frame[:14]) + bytes(ip) + bytes(tcp) + payload
    old_captured = struct.unpack_from("<I", block, 20)[0]
    options = block[28 + old_captured + (-old_captured % 4):-4]
    body = block[8:20] + struct.pack("<II", len(new), len(new)) + new + b"\x00" * (-len(new) % 4) + options
    length = len(body) + 12
    return struct.pack("<II", EPB, length) + body + struct.pack("<I", length)


def clean(src, dst):
    """write the repaired copy dst. -> dict(damaged_frames, connections_repaired, frames_rewritten, bytes_without_good_copy, bytes_never_captured) or None when nothing is damaged (no file written)"""
    try: flows, damaged = _survey(src)
    except ValueError: return None
    if not damaged: return None
    repair = {k: f for k, f in flows.items() if f["damaged"] and f["base"] is not None}
    # a damaged frame whose address itself is broken looks like a tiny connection of its own: no handshake, no good frame. It is emptied.
    junk = {k for k, f in flows.items() if f["damaged"] and f["syn"] is None and not f["good"] and f["frames"] <= MAX_JUNK_FRAMES}
    data = {k: bytearray() for k in repair}; have = {k: bytearray() for k in repair}      # have: 0 nothing, 1 from a damaged frame, 2 from a good frame
    good_head = {}                                                                          # per connection: one good data frame, whose headers a broken frame takes over
    for kind, block in _blocks(src):                                                      # pass 2: the bytes of every repaired connection
        if kind != EPB: continue
        p = _server_frame(block)
        if not p or p["key"] not in repair or p["flags"] & 2 or not p["payload"]: continue
        if p["ok"] and p["key"] not in good_head: good_head[p["key"]] = p
        a = _offset(repair[p["key"]], p)
        if a is None: continue
        buf, mark = data[p["key"]], have[p["key"]]; pl = p["payload"]; b = a + len(pl)
        if b > len(buf): grow = b - len(buf); buf.extend(bytes(grow)); mark.extend(bytes(grow))
        if p["ok"]: buf[a:b] = pl; mark[a:b] = b"\x02" * len(pl)
        elif mark.find(2, a, b) < 0: buf[a:b] = pl; mark[a:b] = b"\x01" * len(pl)
        else:
            for i in range(len(pl)):
                if mark[a + i] != 2: buf[a + i] = pl[i]; mark[a + i] = 1
    result = dict(damaged_frames=damaged, connections_repaired=len(repair), frames_rewritten=0,
                  bytes_without_good_copy=sum(m.count(1) for m in have.values()), bytes_never_captured=sum(m.count(0) for m in have.values()))
    sent = {k: 0 for k in repair}; seen = {k: 0 for k in repair}
    with open(dst, "wb") as out:                                                          # pass 3: same frames, repaired payloads
        for kind, block in _blocks(src):
            p = _server_frame(block) if kind == EPB else None
            if not p: out.write(block); continue
            k = p["key"]
            if p["ok"]:
                if k not in repair or p["flags"] & 2 or not p["payload"]: out.write(block); continue
            else:
                handshake = p["flags"] & 2 and flows[k]["syn"] == (p["seq"] + 1) & 0xFFFFFFFF      # the only copy of a connection's start is kept
                if k in junk or handshake is False and (not p["payload"] or p["flags"] & 2):       # a broken frame without data (or a false "start"): invisible
                    out.write(_inert(block)); result["frames_rewritten"] += 1; continue
                if handshake or k not in repair or k not in good_head: out.write(block); continue
            flow = repair[k]; a = _offset(flow, p)
            if a is not None: seen[k] = max(seen[k], a + len(p["payload"]))
            buf, mark = data[k], have[k]; start = sent[k]
            while start < seen[k] and not mark[start]: start += 1                          # bytes the capture never had are skipped
            end = min(seen[k], start + MAX_CHUNK)
            hole = mark.find(0, start, end)
            if hole >= 0: end = hole
            chunk = bytes(buf[start:end]); sent[k] = max(sent[k], end)
            seq = (flow["base"] + start) & 0xFFFFFFFF
            if p["ok"] and seq == p["seq"] and chunk == p["payload"]: out.write(block); continue      # untouched
            out.write(_rebuilt(block, p if p["ok"] else good_head[k], seq, chunk) if chunk else _inert(block)); result["frames_rewritten"] += 1
    result["bytes_not_sent"] = sum(len(data[k]) - sent[k] for k in repair)
    return result


def info_path(dump): return dump[:-len(".json")] + ".info.json"


def write_info(dump, damaged_frames, stopped_early=()):
    """a small note next to a dump: which repair rule read it (a dump without it was made before 30 Nov 2026) and the connections whose messages stop early (early_stop_check.py)"""
    with open(info_path(dump), "w", encoding="utf-8") as f: json.dump(dict(cleaner_version=CLEANER_VERSION, damaged_frames=damaged_frames, stopped_early=list(stopped_early)), f)


def dump_needs_redo(capture, dump):
    """True when an existing dump was made without the repair and the recording holds damaged frames (so messages are probably missing). Looks at the recording once, then remembers."""
    if os.path.exists(info_path(dump)): return False
    n = count_damaged(capture)
    if n: return True
    write_info(dump, 0)
    return False


if __name__ == "__main__":
    if len(sys.argv) < 2: print(__doc__); sys.exit(1)
    if len(sys.argv) == 2: print("damaged network frames: %d" % count_damaged(sys.argv[1])); sys.exit(0)
    r = clean(sys.argv[1], sys.argv[2])
    print("no damaged frames: no copy written" if r is None else json.dumps(r))
