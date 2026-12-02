#!/usr/bin/env python3
# Windows-friendly, STREAMING port of tools/capture/tshark_dump.sh (our own wrapper).
#
#   python tshark_dump.py <capture.pcapng> [output.json] [--ports 6327,6329,...] [--tshark PATH]
#
# Differences from the .sh:
#  * No bash/jq/grep needed (pure Python + tshark.exe).
#  * tshark's JSON is parsed frame by frame as it is produced, and the dump is written as it goes,
#    so a 650 MB recording never sits in memory (the .sh pipes the whole JSON into the reshaper).
#  * Port binding: the .sh learns the server ports from frames the plugin already claims. A recording that
#    starts AFTER the login handoff (or whose servers listen on non-7010 ports such as local test ports) claims nothing, so the .sh would write an empty dump. Here we bind every server port (SYN-ACK
#    source port) that is not a well-known non-game port, or exactly the ports given with --ports.
#    Binding a non-game port is harmless: the plugin simply fails to validate and skips it.
#  * Damaged network frames (30 Nov 2026): when the recording holds frames with a wrong TCP checksum, tshark reads a repaired working copy made by clean_capture.py
#    (same frames, good bytes, the recording itself untouched, the copy deleted afterwards). Without damaged frames tshark reads the recording itself.
#  * Early stop (30 Nov 2026): after reading, early_stop_check.py looks for map connections whose messages end long before their packets do; the result is stored beside the dump.
# Reuses flat()/dehex() and the record shape of tshark_to_dump.py (imported from this folder).
import json, os, subprocess, sys, argparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from tshark_to_dump import flat, dehex  # noqa: E402
import clean_capture  # noqa: E402
import early_stop_check  # noqa: E402

NON_GAME = {80, 443, 8009, 7680, 5228, 11434, 8000, 1234, 53, 5353, 1900, 3389, 445, 135, 139}


def find_tshark(p):
    if p:
        return p
    for c in (r"C:\Program Files\Wireshark\tshark.exe", "tshark"):
        if c == "tshark" or os.path.exists(c):
            return c
    return "tshark"


def server_ports(tshark, cap):
    out = subprocess.run([tshark, "-r", cap, "-o", "tcp.analyze_sequence_numbers:FALSE",
                          "-Y", "tcp.flags.syn==1 && tcp.flags.ack==1", "-T", "fields", "-e", "tcp.srcport"],
                         capture_output=True, text=True).stdout
    ports = {int(x) for x in out.split() if x.isdigit()}
    # recordings that start mid-session never show the handshake of older connections: always add the known game range too
    ports |= set(range(7010, 7023))
    return sorted(ports - NON_GAME)


def records(frame):
    """Yield dump records for one tshark frame object (same fields as tshark_to_dump.reshape)."""
    layers = frame.get("_source", {}).get("layers", {})
    faolan = layers.get("faolan")
    if faolan is None:
        return
    fr = layers["frame"]; ip = layers.get("ip", {}); tcp = layers["tcp"]
    sp = int(tcp["tcp.srcport"]); dp = int(tcp["tcp.dstport"]); stream = tcp.get("tcp.stream")
    for key, value in faolan.items():
        if not (key.startswith("Conan packet") or key.startswith("Chat packet")):
            continue
        chat = key.startswith("Chat packet"); f = flat(value, {})
        yield {
            "Frame": int(fr["frame.number"]), "TimeUtc": fr["frame.time_epoch"],
            "Protocol": "ChatServer" if chat else "Conan", "IsDownload": 7000 <= sp <= 7999,
            "Stream": int(stream) if stream is not None else None,
            "Source": {"IpAddress": ip.get("ip.src", ""), "Port": sp},
            "Destination": {"IpAddress": ip.get("ip.dst", ""), "Port": dp},
            "Opcode": f.get("faolan.pkt.opcode") or f.get("faolan.chat.opcode"),
            "Method": f.get("faolan.pkt.method") or f.get("faolan.chat.method"),
            "Iir": f.get("faolan.pkt.iir"),
            "Direction": f.get("faolan.pkt.direction") or f.get("faolan.chat.direction"),
            "SenderClass": f.get("faolan.pkt.sender_class"), "SenderInstance": f.get("faolan.pkt.sender_instance"),
            "ReceiverClass": f.get("faolan.pkt.receiver_class"), "ReceiverInstance": f.get("faolan.pkt.receiver_instance"),
            "Crc32": f.get("faolan.pkt.crc"), "MethodId": f.get("faolan.pkt.method_id"),
            "BodyHex": dehex(f.get("faolan.pkt.body") or f.get("faolan.chat.body") or ""),
        }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("capture"); ap.add_argument("output", nargs="?")
    ap.add_argument("--ports"); ap.add_argument("--tshark")
    a = ap.parse_args()
    ts = find_tshark(a.tshark)
    out = a.output or os.path.splitext(a.capture)[0] + ".tshark.json"
    ports = [int(p) for p in a.ports.split(",")] if a.ports else server_ports(ts, a.capture)
    print("binding ports:", ports, file=sys.stderr)
    tmp = out + ".part"; cleaned = out + ".cleaned.pcapng"
    try:
        repair = clean_capture.clean(a.capture, cleaned)
        if repair:
            print("damaged network frames: %(damaged_frames)d, %(connections_repaired)d connections rebuilt from the good copies (%(bytes_without_good_copy)d bytes had no good copy)" % repair)
        last_read = {}                                   # per server connection: the time of the last message read
        n = decode(ts, cleaned if repair else a.capture, ports, tmp, last_read)
    finally:
        if os.path.exists(cleaned): os.remove(cleaned)
    os.replace(tmp, out)
    stops = early_stop_check.stopped_early(a.capture, last_read)
    clean_capture.write_info(out, repair["damaged_frames"] if repair else 0, stops)
    for line in early_stop_check.sentences(stops): print("WARNING: " + line, file=sys.stderr)
    print(f"{n} packets -> {out}")


def decode(ts, capture, ports, tmp, last_read):
    """tshark with the game plugin -> one JSON record per game packet, written to tmp as it comes. -> number of packets; last_read is filled per server connection"""
    cmd = [ts, "-r", capture, "-o", "tcp.analyze_sequence_numbers:FALSE"]
    for p in ports:
        cmd += ["-d", f"tcp.port=={p},faolan"]
    cmd += ["-Y", "faolan", "-J", "frame ip tcp faolan", "-T", "json"]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    dec = json.JSONDecoder(); buf = ""; n = 0; first = True
    with open(tmp, "w", encoding="utf-8") as fo:
        fo.write('{\n  "Packets": [')
        started = False
        while True:
            chunk = proc.stdout.read(1 << 20)
            if chunk:
                buf += chunk.decode("utf-8", "replace")
            elif not buf.strip(", \r\n]"):
                break
            while True:
                s = buf.lstrip(" \r\n,[")
                if not s or s[0] == "]":
                    buf = s; break
                try:
                    obj, end = dec.raw_decode(s)
                except ValueError:
                    buf = s; break  # incomplete object: read more
                buf = s[end:]
                for r in records(obj):
                    fo.write(("" if first else ",") + "\n    " + json.dumps(r)); first = False; n += 1
                    if r["IsDownload"]: last_read[(r["Source"]["IpAddress"], r["Source"]["Port"], r["Destination"]["Port"])] = r["TimeUtc"]
            if not chunk:
                break
        fo.write("\n  ]\n}\n")
    proc.wait()
    return n


if __name__ == "__main__":
    main()
