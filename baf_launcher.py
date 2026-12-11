#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Burst A Fever launcher with in-memory patches.

Starts baf.bin with the given command line, waits until the ASProtect
stub has unpacked the game in memory, then patches the running game:
  - English text: the Chinese strings built into the exe are replaced
    (table in baf_exe_strings.json). Strings whose English fits are
    overwritten in place; longer ones go to a new memory block and every
    reference to the old string is pointed at it.
  - Song title: the title bar during a song takes the name from the
    (translated) song list.
  - Long notes: they no longer vanish when the head reaches the judge
    line, and missed / released-early long notes disappear.
  - Web boxes: the boxes that showed the 9you web pages are left empty.
  - Tempo list: fixes songs that start with a tempo change (Super Dancer,
    ...) randomly freezing or failing ~13 s in (dangling list cursor).
  - Level tag: the [level]name tag in rooms draws 3-digit levels.
Nothing on disk is modified.

Usage:  python baf_launcher.py <arguments for baf.bin>
"""
import ctypes
import ctypes.wintypes as wt
import json
import os
import subprocess
import sys
import time

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
PROCESS_ALL = 0x1F0FFF
MEM_COMMIT_RESERVE = 0x3000
PAGE_READWRITE = 0x04
PAGE_EXECUTE_READWRITE = 0x40

k32.OpenProcess.restype = wt.HANDLE
k32.VirtualAllocEx.restype = ctypes.c_void_p
k32.VirtualAllocEx.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wt.DWORD, wt.DWORD]
k32.ReadProcessMemory.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
                                  ctypes.POINTER(ctypes.c_size_t)]
k32.WriteProcessMemory.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
                                   ctypes.POINTER(ctypes.c_size_t)]
k32.VirtualProtectEx.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wt.DWORD,
                                 ctypes.POINTER(wt.DWORD)]

HERE = os.path.dirname(os.path.abspath(sys.argv[0]))


def log(msg):
    print(msg)
    try:
        with open(os.path.join(HERE, "baf_launcher.log"), "a", encoding="utf-8") as f:
            f.write(time.strftime("[%H:%M:%S] ") + msg + "\n")
    except OSError:
        pass


def read(h, addr, n):
    buf = ctypes.create_string_buffer(n)
    got = ctypes.c_size_t()
    if not k32.ReadProcessMemory(h, ctypes.c_void_p(addr), buf, n, ctypes.byref(got)):
        return None
    return buf.raw[:got.value]


def write(h, addr, data):
    old = wt.DWORD()
    k32.VirtualProtectEx(h, ctypes.c_void_p(addr), len(data), PAGE_EXECUTE_READWRITE, ctypes.byref(old))
    n = ctypes.c_size_t()
    ok = k32.WriteProcessMemory(h, ctypes.c_void_p(addr), data, len(data), ctypes.byref(n))
    k32.VirtualProtectEx(h, ctypes.c_void_p(addr), len(data), old.value, ctypes.byref(wt.DWORD()))
    return bool(ok) and n.value == len(data)


# Title bar during a song: "[Normal][14]<title>[BPM:100]". The game formats
# it at 0x497A0A from the title stored in the chart file. We jump to a small
# routine that asks the game's own song list for the current song (the same
# lookup the room screen uses, 0x4D9A00) and uses that title instead, falling
# back to the chart's title if the song isn't found.
TITLE_SITE = 0x497A0A
TITLE_SITE_ORIG = bytes.fromhex("8d8c24d401000051")   # lea ecx,[esp+1D4h]; push ecx
TITLE_RETURN = 0x497A12
SONG_LOOKUP = 0x4D9A00
TITLE_CAVE = bytes.fromhex(
    "50"                    # push eax
    "52"                    # push edx
    "0fb60d89766600"        # movzx ecx, byte [667689h]   key mode
    "51"                    # push ecx
    "687c766600"            # push 66767Ch                 current song
    "8b0da4bb6500"          # mov ecx, [65BBA4h]           song list
    "e800000000"            # call SONG_LOOKUP             (offset 0x15)
    "85c0"                  # test eax, eax
    "740b"                  # jz fallback
    "80787000"              # cmp byte [eax+70h], 0
    "7405"                  # jz fallback
    "8d4870"                # lea ecx, [eax+70h]           list title
    "eb07"                  # jmp done
    "8d8c24dc010000"        # fallback: lea ecx, [esp+1DCh] chart title
    "5a"                    # done: pop edx
    "58"                    # pop eax
    "51"                    # push ecx
    "e900000000"            # jmp TITLE_RETURN             (offset 0x33)
)


# Long notes: when the game works out where to draw a long note it takes
# (note time - current time) as an unsigned number. Once the head has passed
# the judge line that difference wraps to about 4 billion, and the original
# code only got the right answer back because the x87 maths happened to wrap
# around exactly. With the FPU in single precision (as Direct3D sets it on
# current systems) the wrap loses the small part, the head lands at y=0 and
# the whole bar is clipped away. Treating the difference as signed puts the
# head below the judge line instead, where the existing clamp holds the
# bottom of the bar while it shrinks - the behaviour of the original game.
# Each site is "jge +6" over "fadd [2^32]"; it becomes "jmp +6".
LN_SITES = (0x4ED601, 0x4ED635, 0x4ED708, 0x4ED760)
LN_ORIG = bytes.fromhex("7d06dc05c0555400")
LN_NEW = b"\xEB"


# A long note whose tail has already been judged (head missed, or the key
# let go too early) should stop being drawn. The draw handler for long notes
# is entry 6 of the event jump table at 0x4EDFEC; we point that entry at a
# small check that skips the drawing when the tail's judgement bits
# (note data +0Eh) are set.
LN_TABLE_ENTRY = 0x4EDFEC + 5 * 4
LN_DRAW = 0x4ED5B9
LN_SKIP = 0x4EDFDD          # handler's normal "return 1"
LN_CAVE = bytes.fromhex(
    "8b44245c"              # mov eax, [esp+5Ch]       tail note data
    "83780e00"              # cmp dword [eax+0Eh], 0   judged?
    "0f8500000000"          # jne LN_SKIP              (rel at 0x0A)
    "e900000000"            # jmp LN_DRAW              (rel at 0x0F)
)


def patch_long_notes(h):
    done = 0
    for site in LN_SITES:
        if read(h, site, len(LN_ORIG)) == LN_ORIG and write(h, site, LN_NEW):
            done += 1
    log("Long note patch: %d of %d sites applied" % (done, len(LN_SITES)))

    if read(h, LN_TABLE_ENTRY, 4) != LN_DRAW.to_bytes(4, "little"):
        log("Long note hide patch skipped (code not as expected)")
        return
    cave = alloc_low(h, 0x40, PAGE_EXECUTE_READWRITE)
    if not cave:
        log("Long note hide patch skipped (no memory)")
        return
    code = bytearray(LN_CAVE)
    code[0x0A:0x0E] = ((LN_SKIP - (cave + 0x0E)) & 0xFFFFFFFF).to_bytes(4, "little")
    code[0x0F:0x13] = ((LN_DRAW - (cave + 0x13)) & 0xFFFFFFFF).to_bytes(4, "little")
    if write(h, cave, bytes(code)) and write(h, LN_TABLE_ENTRY, cave.to_bytes(4, "little")):
        log("Long note hide patch applied (missed / released long notes disappear)")
    else:
        log("Long note hide patch failed")


# Web boxes: the game's built-in browser windows (ranking, loading advert,
# login news, FAQ, ...) all point at the long-gone 9you.com site. All seven
# are made by 0x442AA0, which builds a rectangle, moves it with OffsetRect and
# creates the window there. We replace that OffsetRect call with a small
# routine that makes both the window rectangle and the copy the game keeps
# zero-sized, so the browser window is never visible.
WEB_SITE = 0x442B87
WEB_ORIG = bytes.fromhex("ff1519b76700")          # call [OffsetRect]
WEB_CAVE = bytes.fromhex(
    "8b442404"          # mov eax, [esp+4]        window rect
    "8b08894808"        # right = left
    "8b480489480c"      # bottom = top
    "8d442428"          # lea eax, [esp+28h]      the rect the game keeps
    "8b08894808"
    "8b480489480c"
    "b801000000"        # return TRUE (like OffsetRect)
    "c20c00"            # ret 0Ch
)


def patch_web_boxes(h):
    if read(h, WEB_SITE, len(WEB_ORIG)) != WEB_ORIG:
        log("Web box patch skipped (code not as expected)")
        return
    cave = alloc_low(h, 0x40, PAGE_EXECUTE_READWRITE)
    if not cave:
        log("Web box patch skipped (no memory)")
        return
    rel = (cave - (WEB_SITE + 5)) & 0xFFFFFFFF
    if write(h, cave, WEB_CAVE) and write(h, WEB_SITE, b"\xE8" + rel.to_bytes(4, "little") + b"\x90"):
        log("Web box patch applied (browser boxes hidden)")
    else:
        log("Web box patch failed")


# Tempo list: while loading a chart the game keeps a list of tempo points and
# a "cursor" into it that playback walks forward. When a tempo change lands on
# the same tick as the point already at the end of the list, the game frees
# that point and appends a new one - but if the cursor was pointing at the
# freed point it is left dangling. That happens to every chart with a tempo
# change right at the start (Super Dancer, Wedding March 7-key, ...). Whether
# it then works depends on whether Windows happens to hand the same memory
# back for the new point, so the song randomly freezes or jumps ahead
# (34 instant misses -> fail). Fix: update the existing point in place.
BPM_SITE = 0x4F5F9A
BPM_ORIG = bytes.fromhex("8bf28b068b4e04890156894804e878730100")
BPM_NEW = bytes.fromhex("8d7424088d7a08a5a5a55f5e31c04083c40cc20c00")
BPM_ORIG_FULL_LEN = len(BPM_NEW)


def patch_bpm_list(h):
    cur = read(h, BPM_SITE, BPM_ORIG_FULL_LEN) or b""
    if cur == BPM_NEW:
        log("Tempo list patch already applied")
        return
    if cur[:len(BPM_ORIG)] != BPM_ORIG:
        log("Tempo list patch skipped (code not as expected)")
        return
    if write(h, BPM_SITE, BPM_NEW):
        log("Tempo list patch applied (fixes songs that freeze or fail at the start)")
    else:
        log("Tempo list patch failed")


# Level tag in rooms: the "[NN]name" tag above each player only draws two
# digits (level 100 came out as "[:0]"). The cave handles three digits.
LVTAG_SITE = 0x4DDE69
LVTAG_ORIG = bytes.fromhex("99b90a000000")       # cdq / mov ecx,10
LVTAG_CAVE = bytes.fromhex("83f8647c495399b964000000f7f989d304308d4c241c50b8a0dd4d00ffd089d899b90a000000f7f989d304308d4c241c50b8a0dd4d00ffd080c3308d4c241c53b8a0dd4d00ffd05b688ede4d00c399b90a000000686fde4d00c3")


def patch_level_tag(h):
    if read(h, LVTAG_SITE, len(LVTAG_ORIG)) != LVTAG_ORIG:
        log("Level tag patch skipped (code not as expected)")
        return
    cave = alloc_low(h, 0x80, PAGE_EXECUTE_READWRITE)
    if not cave:
        log("Level tag patch skipped (no memory)")
        return
    rel = (cave - (LVTAG_SITE + 5)) & 0xFFFFFFFF
    if write(h, cave, LVTAG_CAVE) and write(h, LVTAG_SITE, b"\xE9" + rel.to_bytes(4, "little") + b"\x90"):
        log("Level tag patch applied (3-digit levels in rooms)")
    else:
        log("Level tag patch failed")


def alloc_low(h, size, prot):
    for hint in range(0x10000000, 0x7FFF0000, 0x00100000):
        a = k32.VirtualAllocEx(h, ctypes.c_void_p(hint), size, MEM_COMMIT_RESERVE, prot)
        if a:
            return a if a <= 0xFFFFFFFF else None
    return None


def patch_song_title(h):
    if read(h, TITLE_SITE, len(TITLE_SITE_ORIG)) != TITLE_SITE_ORIG:
        log("Song title patch skipped (code not as expected)")
        return
    cave = alloc_low(h, 0x100, PAGE_EXECUTE_READWRITE)
    if not cave:
        log("Song title patch skipped (no memory)")
        return
    code = bytearray(TITLE_CAVE)
    code[0x16:0x1A] = ((SONG_LOOKUP - (cave + 0x1A)) & 0xFFFFFFFF).to_bytes(4, "little")
    code[0x34:0x38] = ((TITLE_RETURN - (cave + 0x38)) & 0xFFFFFFFF).to_bytes(4, "little")
    if not write(h, cave, bytes(code)):
        log("Song title patch failed (write)")
        return
    jmp = b"\xE9" + ((cave - (TITLE_SITE + 5)) & 0xFFFFFFFF).to_bytes(4, "little") + b"\x90" * 3
    if write(h, TITLE_SITE, jmp):
        log("Song title patch applied (in-game title from the song list)")
    else:
        log("Song title patch failed")


def main():
    table = json.load(open(os.path.join(HERE, "baf_exe_strings.json"), encoding="utf-8"))
    exe = os.path.join(HERE, "baf.bin")
    proc = subprocess.Popen([exe] + sys.argv[1:], cwd=HERE)
    h = k32.OpenProcess(PROCESS_ALL, False, proc.pid)
    if not h:
        log("OpenProcess failed (%d) - text patch skipped" % ctypes.get_last_error())
        return 0

    check_addr = table["check_addr"]
    check = bytes.fromhex(table["check_bytes"])
    t0 = time.time()
    while True:
        if proc.poll() is not None:
            log("Game exited before it finished unpacking")
            return 0
        if read(h, check_addr, len(check)) == check:
            break
        if time.time() - t0 > 60:
            log("Timed out waiting for the game to unpack - text patch skipped")
            return 0
        time.sleep(0.005)

    strings = table["strings"]
    reloc = [s for s in strings if s[3] == "reloc"]
    blob = bytearray()
    where = {}
    for addr, orig, en, mode, refs in reloc:
        where[addr] = len(blob)
        blob += en.encode("ascii") + b"\0"
    # The game is 32-bit: the new block must sit below 4 GB, so ask for
    # explicit low addresses rather than letting Windows choose.
    base = None
    size = max(len(blob), 16)
    for hint in range(0x10000000, 0x7FFF0000, 0x00100000):
        base = k32.VirtualAllocEx(h, ctypes.c_void_p(hint), size, MEM_COMMIT_RESERVE, PAGE_READWRITE)
        if base:
            break
    if base and base > 0xFFFFFFFF:
        base = None
    if base and blob:
        write(h, base, bytes(blob))

    done = skipped = 0
    for addr, orig, en, mode, refs in strings:
        o = bytes.fromhex(orig)
        if read(h, addr, len(o)) != o:
            skipped += 1
            continue
        if mode == "inplace":
            ok = write(h, addr, en.encode("ascii") + b"\0")
        else:
            if not base:
                skipped += 1
                continue
            new = (base + where[addr]).to_bytes(4, "little")
            old = addr.to_bytes(4, "little")
            ok = False
            for site in refs:
                if read(h, site, 4) == old:
                    ok = write(h, site, new) or ok
        if ok:
            done += 1
        else:
            skipped += 1
    log("English text patch: %d strings replaced, %d skipped (%.2fs after start)"
        % (done, skipped, time.time() - t0))
    patch_song_title(h)
    patch_long_notes(h)
    patch_web_boxes(h)
    patch_bpm_list(h)
    patch_level_tag(h)
    return 0


if __name__ == "__main__":
    sys.exit(main())
