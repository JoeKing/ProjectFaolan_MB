# How to rebuild the faolan_gs_zlib.dll decoder plugin

Written 2 Dec 2026 after fixing the decoder that silently lost server data. The plugin decodes Age of Conan packets for Wireshark/tshark; the ingest (`ingest_all.bat` / `ingest_remerge.bat`) runs it through `tshark_dump.py`.

## The two bugs that were fixed
1. **TCP reassembly gave up too early.** The dissector parks out-of-order segments, but after only 16 segments it declared the gap "lost" and skipped ahead — before the retransmission (which IS in the capture) arrived. On the zlib-compressed server stream this made everything after the gap unreadable. Fixed by raising `FAOLAN_GAP_GIVEUP_SEGMENTS` (16 -> 65536) and `FAOLAN_STASH_MAX_BYTES` (4 MB -> 256 MB) in `wireshark/packet-faolan-gameserver-zlib.c`.
2. **The compressed stream gave up permanently on a zlib stall.** It flipped to a FAILED state and silently dropped all further server data. Fixed by adding a RESYNC phase that scans forward for the next compression marker `80 00 00 05` and resumes, in `src/faolan_conan_stream.c` and `src/faolan_conan_stream.h`.

## Source files changed (in D:\ReverseEngineering\AoC-Project\Faolan-fork\Faolan.Wireshark\)
- `wireshark\packet-faolan-gameserver-zlib.c` — the two `#define` thresholds.
- `src\faolan_conan_stream.c` — RESYNC phase, `reset_zlib()`, `find_marker()`.
- `src\faolan_conan_stream.h` — the `FAOLAN_PHASE_RESYNC` enum value and the `resync_count` field.

## Build environment (one-time setup on this PC)
1. **MSYS2** at `C:\msys64` (installer or `winget install MSYS2.MSYS2`).
2. **Packages** (UCRT64, via `C:\msys64\usr\bin\bash.exe` + `pacman`): `mingw-w64-ucrt-x86_64-{gcc,cmake,pkgconf,glib2,zlib,ninja,tools-git,libgcrypt,gnutls,pcre2,lua,libpcap,c-ares,brotli,lz4,zstd,snappy,opus,speexdsp,libxml2}` plus `flex` and `bison`.
3. **Wireshark headers**: `git clone --depth 1 --branch release-4.6 https://gitlab.com/wireshark/wireshark.git` into `D:\ReverseEngineering\AoC-Project\wireshark-src` (matches installed Wireshark 4.6.x).

## Rebuild (scripts live in D:\ReverseEngineering\AoC-Project\wireshark-plugin-build\)
1. `configure.sh` — runs cmake configure in `wireshark-src\wsbuild` to generate `config.h` + `ws_version.h` (needed by the plugin).
2. `genimportlib.sh` — generates MinGW import libs from the Wireshark DLLs via `gendef` + `dlltool`: `libwireshark.a`, `libwsutil.a`, `libwiretap.a`, `libglib2.a` (from `glib-2.0-0.dll`), `libzlib1.a` (from `zlib1.dll`).
3. `build.sh` — compiles the plugin with gcc (exact command in the file; links `-lwireshark -lwsutil -lglib2 -lzlib1`).
4. The generated header `faolan_opcode_names.h` sits in `wireshark-plugin-build\generated\` (made by `Faolan-fork\Faolan.Wireshark\scripts\gen_opcode_names.py` from `Opcodes.cs`).

## Install
Copy the built `faolan_gs_zlib.dll` to BOTH:
- `C:\Users\<you>\AppData\Roaming\Wireshark\plugins\4.6\epan\faolan_gs_zlib.dll` (the one Wireshark actually loads), and
- `D:\ReverseEngineering\AoC-Project\ConqsRise\tools\capture\decoder\faolan_gs_zlib.dll` (the repo copy the ingest expects).

There must be NO copy in `C:\Program Files\Wireshark\plugins\4.6\epan\` (otherwise Wireshark loads the stale one and warns "found in multiple directories").

## Verify
`tshark -G plugins` must show `faolan_gs_zlib.dll` loaded from the `AppData\Roaming` path. A recording that used to warn "server messages stop early" should now decode far more packets (e.g. the WhiteSandeCamps recording went from 5,663 to 19,212 packets).

## After a Wireshark major update (5.x)
Re-clone the matching release branch, regenerate the import libs from the new DLLs, and re-run `build.sh`. The plugin ABI only changes across major versions, so 4.6.x rebuilds are not needed.
