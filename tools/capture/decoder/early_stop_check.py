r"""early_stop_check.py - do a map's server messages stop early? (owner YES 30 Nov 2026)
PLAIN WORDS: every map has its own connection to the game server. When the reader stops understanding one (a damaged packet, or a recording that starts in the middle of a connection),
packets keep arriving but no more messages come out. This compares, for every connection, the time of the last message read with the time of the last packet that carried data.
More than STOP_SECONDS apart, with at least MIN_UNREAD_BYTES of data in between, = a warning. The chat connection is left out (it is not a map). tshark_dump.py stores the result in <name>.tshark.info.json; ingest_capture.py, ingest_all.py and ingest_remerge.py show it.
By hand:  python -I early_stop_check.py <recording.tshark.json>      (shows the stored warnings of that dump)
"""
import calendar, json, os, struct, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import clean_capture as C  # noqa: E402

STOP_SECONDS = 60   # packets arriving this much longer than the last message read = stopped early (a healthy connection is read to within a few seconds of its end)
MIN_UNREAD_BYTES = 1000   # and at least this much data after it: a lone keep-alive of a few bytes at the end of a connection carries no message (seen: 9 bytes, 2 minutes late)
CHAT_PORT = 7001          # server port of the chat connection (every chat message of our recordings comes from it)
IDB = 1             # pcapng block that describes the network card, with the unit of the packet times


def _unit(block):
    """seconds per time tick of an interface block (option 9; microseconds when it is not there)"""
    at = 16
    while at + 4 <= len(block) - 4:
        code, length = struct.unpack_from("<HH", block, at)
        if code == 0: break
        if code == 9 and length >= 1:
            v = block[at + 4]
            return 2.0 ** -(v & 0x7F) if v & 0x80 else 10.0 ** -v
        at += 4 + length + (-length % 4)
    return 1e-6


def data_times(capture, read):
    """read: connection -> time (epoch seconds) of its last message read; a connection = (server address, server port, PC port).
    -> connection: [first time, last time, bytes that arrived more than a second after the last message] of the good server packets that carry data. {} when the file is not a pcapng."""
    units = []; out = {}
    try:
        for kind, block in C._blocks(capture):
            if kind == IDB: units.append(_unit(block)); continue
            if kind != C.EPB: continue
            p = C._server_frame(block)
            if not p or not p["ok"] or not p["payload"] or p["flags"] & 2: continue
            card, high, low = struct.unpack_from("<III", block, 8)
            t = ((high << 32) | low) * (units[card] if card < len(units) else 1e-6)
            addresses, server_port, pc_port = p["key"]
            key = (".".join(str(b) for b in addresses[:4]), server_port, pc_port)
            e = out.setdefault(key, [t, t, 0]); e[1] = max(e[1], t)
            if key not in read or t > read[key] + 1: e[2] += len(p["payload"])
    except ValueError:
        return {}
    return out


def seconds(text):
    """a message time of the dump ("2026-11-29T19:56:59.815Z", or plain epoch seconds) as epoch seconds"""
    if "T" not in text: return float(text)
    return calendar.timegm(time.strptime(text[:19], "%Y-%m-%dT%H:%M:%S")) + float("0" + text[19:].rstrip("Z"))


def _utc(t): return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(t))


def stopped_early(capture, last_read):
    """last_read: (server address, server port, PC port) -> time text of the last server message read.
    -> [dict(server_port, pc_port, last_message_utc (None = nothing read), last_data_utc, seconds_not_read)], in the order the connections began"""
    out = []; read = {k: seconds(v) for k, v in last_read.items()}
    for key, (first, last, unread) in sorted(data_times(capture, read).items(), key=lambda kv: kv[1][0]):
        gap = last - read.get(key, first)
        if key[1] != CHAT_PORT and gap > STOP_SECONDS and unread >= MIN_UNREAD_BYTES:
            out.append(dict(server_port=key[1], pc_port=key[2], last_message_utc=_utc(read[key]) if key in read else None, last_data_utc=_utc(last), seconds_not_read=int(round(gap))))
    return out


def sentences(stops):
    """one plain sentence per stopped connection"""
    return ["server messages stop early on one map connection (server port %d): %s, but packets kept arriving until %s UTC, so about %d minutes were not read" % (
        s["server_port"], ("the last message read is at %s UTC" % s["last_message_utc"]) if s["last_message_utc"] else "not one message could be read", s["last_data_utc"], max(1, round(s["seconds_not_read"] / 60))) for s in stops]


def from_dump(dump):
    """the warning sentences stored beside a dump ([] when there are none, or the dump is older than this check)"""
    try:
        with open(C.info_path(dump), encoding="utf-8") as f: info = json.load(f)
    except (OSError, ValueError): return []
    return sentences(info.get("stopped_early") or [])


if __name__ == "__main__":
    if len(sys.argv) != 2: print(__doc__); sys.exit(1)
    print("\n".join(from_dump(sys.argv[1])) or "no early stop stored for this dump")
