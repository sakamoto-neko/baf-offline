#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Burst A Fever - offline local server
====================================

A single-file, no-dependency Python 3 server that lets the Burst A Fever
client (baf.bin, 9you 2007 build) log in and play on your own PC.

Based on:
  * Arrowgene.Baf by sebastian-heinz (MIT) - packet crypto, packet ids and
    most handler layouts:  https://github.com/sebastian-heinz/Arrowgene.Baf
  * the old 2006 "BafEmuServer" (O2Jam Emu ChinaVer by JackChen/DevTeam) -
    extra request->reply pairs (song end / results, room leave)
  * the client's own net.log (real 9you server replies for login + channels)

Usage:
    python baf_offline_server.py            (listens on 0.0.0.0:3232)
    python baf_offline_server.py --port 3232 --name YourName

Then start the game with (from the game folder):
    baf.bin 1 127.0.0.1 o2jam/patch 127.0.0.1:15000 127.0.0.1 3232 offline
(the included Play_Offline.bat does both steps for you).

Every packet is logged to the console and to baf_server.log. If the game
hangs somewhere, look for "UNHANDLED" lines in the log - those are the
packets that still need a reply.
"""

import argparse
import datetime
import hashlib
import json
import re
import random
import os
import socket
import struct
import sys
import threading
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
VERSION = "36 (account passwords)"
ENC = "gbk"  # the Chinese client uses GBK / GB2312 strings

# --------------------------------------------------------------------------
# Logging
# --------------------------------------------------------------------------
_log_lock = threading.Lock()
_log_file = None
VERBOSE = True


def log(msg):
    line = "[%s] %s" % (datetime.datetime.now().strftime("%H:%M:%S"), msg)
    with _log_lock:
        try:
            print(line)
        except UnicodeEncodeError:
            print(line.encode("ascii", "replace").decode())
        if _log_file:
            _log_file.write(line + "\n")
            _log_file.flush()


def hexdump(data, width=16):
    out = []
    for i in range(0, len(data), width):
        chunk = data[i:i + width]
        hx = " ".join("%02X" % b for b in chunk)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        out.append("    %04X  %-*s  %s" % (i, width * 3, hx, asc))
    return "\n".join(out)


# --------------------------------------------------------------------------
# DES (pure python, CBC, no padding) - only needed to read client packets
# --------------------------------------------------------------------------
_IP = [58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4,
       62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
       57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3,
       61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7]
_FP = [40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31,
       38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29,
       36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
       34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25]
_E = [32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13,
      12, 13, 14, 15, 16, 17, 16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25,
      24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1]
_P = [16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10,
      2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25]
_PC1 = [57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18,
        10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36,
        63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22,
        14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4]
_PC2 = [14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10,
        23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2,
        41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48,
        44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32]
_SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]
_SBOX = [
    [14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7, 0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8,
     4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0, 15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13],
    [15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10, 3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5,
     0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15, 13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9],
    [10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8, 13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1,
     13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7, 1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12],
    [7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15, 13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9,
     10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4, 3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14],
    [2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9, 14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6,
     4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14, 11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3],
    [12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11, 10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8,
     9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6, 4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13],
    [4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1, 13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6,
     1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2, 6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12],
    [13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7, 1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2,
     7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8, 2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11],
]


def _permute(value, table, in_bits):
    out = 0
    for pos in table:
        out = (out << 1) | ((value >> (in_bits - pos)) & 1)
    return out


def _subkeys(key8):
    k = _permute(int.from_bytes(key8, "big"), _PC1, 64)
    c, d = k >> 28, k & 0xFFFFFFF
    keys = []
    for s in _SHIFTS:
        c = ((c << s) | (c >> (28 - s))) & 0xFFFFFFF
        d = ((d << s) | (d >> (28 - s))) & 0xFFFFFFF
        keys.append(_permute((c << 28) | d, _PC2, 56))
    return keys


def _feistel(r, k):
    x = _permute(r, _E, 32) ^ k
    out = 0
    for i in range(8):
        six = (x >> (42 - 6 * i)) & 0x3F
        row = ((six & 0x20) >> 4) | (six & 1)
        col = (six >> 1) & 0xF
        out = (out << 4) | _SBOX[i][row * 16 + col]
    return _permute(out, _P, 32)


def _des_block(block, keys):
    v = _permute(int.from_bytes(block, "big"), _IP, 64)
    l, r = v >> 32, v & 0xFFFFFFFF
    for k in keys:
        l, r = r, l ^ _feistel(r, k)
    return _permute((r << 32) | l, _FP, 64).to_bytes(8, "big")


def des_cbc_decrypt(data, key, iv):
    keys = list(reversed(_subkeys(key)))
    out = bytearray()
    prev = iv
    for i in range(0, len(data) - len(data) % 8, 8):
        blk = data[i:i + 8]
        dec = _des_block(blk, keys)
        out += bytes(a ^ b for a, b in zip(dec, prev))
        prev = blk
    return bytes(out)


def des_cbc_encrypt(data, key, iv):
    keys = _subkeys(key)
    out = bytearray()
    prev = iv
    for i in range(0, len(data), 8):
        blk = bytes(a ^ b for a, b in zip(data[i:i + 8], prev))
        prev = _des_block(blk, keys)
        out += prev
    return bytes(out)


def derive_key(password16, iterations=16):
    """PBEWithMD5AndDES-style key derivation used by the client."""
    h = password16
    for _ in range(iterations):
        h = hashlib.md5(h).digest()
    return h[8:16], h[0:8]  # key, iv


# --------------------------------------------------------------------------
# Packet XOR (client -> server stream, stateful per connection)
# --------------------------------------------------------------------------
KEY_PACKET = bytes.fromhex(
    "6b96a5e5594fc3ad58bdf0843c06467ae60f780a6384ced709321d2518c664c1a9ed27059d4b704357f54c8e7bcd6477d6d2"
    "05842d653eee0d538919bd3b99eefa7a8e703afb7339e7ae932fbc867ea64a8a3908d917dfeaa58f207c06adb3675c25810e"
    "405cb480297594cb23dac496bdcaa86b159b5514f0fcadb154c756036b291f5b1a3928322b8c9fe094900cb4c9e8116027a6"
    "7a0063a023cfbb99d54270390fc9fc835123d080a6684d828407c3533e3bb89691b56eebaa788f565f32399e2d046705ba6f"
    "0c2968774f2ec1f9a15b589f6e0e5373bf23f6c97784caaa4bc90e9f56088333af996d18cf9bb1582804372b78c079868b66"
    "122e3a4f3f9864feb8775d8c67b8a838972d6ac7ce23f0f4a72cbffbc145b147295d34b0a38780a78165ae5b24b492c02a90"
    "b8653f11c81a7c6f4966202cd1f918e20a3555152a0e963c0658affae2a72d7691733fdffece4255b223b360ab35ee453c47"
    "b11055ea15493eae9df5dcd7e310bcd9811b000b71f95f73f3407ff0c663cc05bf6e8fd42fadeffb801d0abc904aa050c25f"
    "2f67f54a013ca036609bb07c9752b2f98b6f0aeba9ac8e2d796c13063b48769458ffda3f51241185bdddf9de5641962d803c"
    "64483f16932f590169fe7b328faeaa13b59c170a920d45715d5f683893e849f4f024b6c2c8c0017e443b3a9981bf6bbade94"
    "13114e68f4a2319c47dd52f994d91d6d0e01236bc52a46a9d8f49da2e0999e9868fff67fdb619753c432b3bc23a1887db805"
    "01ee5a6e1b2d1a47c164194cb77b1e50ec44e55fe1b1f9b668b2be6ec3f71ebc103a46341bf4a59fe04ac32ae4fdd48182aa"
    "7ae2c4226fb508d6f0176b522f44c6a2f6253606352e2d136cdcd660a1e6bd86d3fe6f80873ea56d81234929125ed9e2f8c8"
    "f4448f73574d478c9275823f3125d3e2700634b9ca4129e545ef7d554c90f8bef2b81ef39c7be7d4ecddfe90cabd085e3200"
)


class StatefulXor:
    def __init__(self, key):
        self.key = key
        self.i = 0

    def apply(self, data):
        out = bytearray(data)
        k, n, i = self.key, len(self.key), self.i
        for j in range(len(out)):
            out[j] ^= k[i]
            i += 1
            if i >= n:
                i = 0
        self.i = i
        return bytes(out)



# --------------------------------------------------------------------------
# Song chart (.bfn) unlock data for packet 3033
#
# Charts in music\ are protected twice: XOR with KEY_BFM by file position
# (done by the client while reading) and a per-file stream cipher whose key
# the real server sent inside the 84-byte block of RoomStartSongRes (3033):
#   +0x08 "bafm"  +0x0C 1  +0x10 filesize+0x5B  +0x14 block key (0 = none)
#   +0x18 CRC32 of bytes 0x28..0x4F
#   +0x2C chart key  +0x30 CRC32 of the XOR'd file minus its last byte
# We recover each chart key from the known plaintext header
# (int32 song id + "bn\0\0") - no key list needed.
# --------------------------------------------------------------------------
KEY_BFM = bytes.fromhex(
    "513aa76d6e21eb6f8366ad84c296705cd463d82caa98f1e2f665c7a8a0e44fa044d5207a9ffdad7a4a4dc3e866477286"
    "e4c1b8e1c8ad65632d2459dd687d921e339438d0fe111ac69c4dfb8a9b9cdeded6368fae15b413ec81b6cd8440f2b325"
    "eb18371733bb8d4a1ff4d927534f25b035635cc5d89b6b7bbc64f88b67d48e70b127d127696a9bb68a2663de2a967d21"
    "a8449cd77aedf3b5d76b2e64e742f49fd7be6f6ccde8bfd719971a738675653061d86df7d8f64c5b204d20d1a7e5e241"
    "2822c3b357dd8c501d7912c6ad8045d5a0755cadd19cdbe4f7a43425365749a87e77453997818b8f46eddd5d9df38a14"
    "1e6385cdec635fe3624d49d5e28d1345394cb57e1ba65e1b8d6dbfed20ceba87a13594b08d7e5db5592bc419f25c4140"
    "cd349b93fbdd9e353c6559ceac9961f2778eb511c1cd819e4858a4385c24dbb930e7d7da6f64fb26bf8bc99ab38ef4f6"
    "125ba2e883dd7fcdcc225c1bbce214ce5c73ec3823f84013f7b6e3595290311b248c96e67ad8166debdbd9eeaf76d073"
    "becadec2a443f8f8fae6e679603487a0b4565ce72598e46cd940be7e7b2761751847 3f3f6a4a1fee3050a2d59199b5f1"
    "2ef53b4bb291d9b821dd19b830eccd9d3f37fc9686e250c3232c65be66ad6c5510fbfdb24ae6b5356fb8692d9c9b629c"
    "792eda54e79e7241c1e8fdd319eb55c73bfe2c61a07a5382e4cadb9d787546fc54d4e742568d63fb5f4dea38a08d3471"
    "d5ca7dcb63a88257e5532f6b287ab5548e2bd49e397cf8af61f01a4edd59bf3268507af5dd9f3d351997713bcb5616de"
    "4914cf27ced43ec292e5d6fa6fc2d8d58f971849572664 86".replace(" ", "")
)
BFN_SUFFIX = {0: "", 2: "b", 1: "m"}   # room key type -> chart file suffix
_M = 0x4CE3
_MINV = pow(_M, -1, 1 << 24)


def _bfn_find_key(x, plain):
    t = (x[0] - plain[0]) & 0xFF
    for low in range(1 << 16):
        k1 = (t << 16) | low
        k = k1
        for i in range(1, len(plain)):
            k = (k * _M) & 0xFFFFFF
            if ((x[i] - (k >> 16)) & 0xFF) != plain[i]:
                break
        else:
            return (k1 * _MINV) & 0xFFFFFF
    return None


_bfn_cache = {}


def bfn_unlock_block(path, song_id):
    """Return the 84-byte block for packet 3033, or None if not possible."""
    if path in _bfn_cache:
        return _bfn_cache[path]
    try:
        data = open(path, "rb").read()
    except OSError as ex:
        log("Chart not found: %s (%s)" % (path, ex))
        return None
    n = len(data)
    x = bytes(b ^ KEY_BFM[i % len(KEY_BFM)] for i, b in enumerate(data))
    key = _bfn_find_key(x[:8], struct.pack("<I", song_id) + b"bn\0\0")
    if key is None:
        key = _bfn_find_key(x[:8], struct.pack("<I", song_id) + b"ojn\0")
    if key is None:
        log("Could not recover the chart key for %s" % path)
        return None
    crc_src = x if Settings.crc_of_xored else data
    # The client stores these 84 bytes at S+8 (it copies from 8 bytes before
    # the packet data), so packet offset = S offset - 8.
    S = bytearray(0x5C)
    S[0x08:0x0C] = b"bafm"
    struct.pack_into("<I", S, 0x0C, 1)
    struct.pack_into("<I", S, 0x10, (n + 0x5B) & 0xFFFFFFFF)
    struct.pack_into("<I", S, 0x14, 0)          # block key 0 = not encrypted
    struct.pack_into("<I", S, 0x2C, key)
    struct.pack_into("<I", S, 0x30, zlib.crc32(crc_src[:n - 1]) & 0xFFFFFFFF)
    struct.pack_into("<I", S, 0x18, zlib.crc32(bytes(S[0x28:0x50])) & 0xFFFFFFFF)
    blk = S[8:8 + 84]
    log("Chart %s: %d bytes, key 0x%06X" % (os.path.basename(path), n, key))
    _bfn_cache[path] = bytes(blk)
    return bytes(blk)

# --------------------------------------------------------------------------
# Little binary writer / reader
# --------------------------------------------------------------------------
class W:
    def __init__(self):
        self.b = bytearray()

    def u8(self, v):
        self.b += struct.pack("<B", v & 0xFF); return self

    def i16(self, v):
        self.b += struct.pack("<h", v); return self

    def u16(self, v):
        self.b += struct.pack("<H", v & 0xFFFF); return self

    def i32(self, v):
        self.b += struct.pack("<i", v); return self

    def u32(self, v):
        self.b += struct.pack("<I", v & 0xFFFFFFFF); return self

    def i64(self, v):
        self.b += struct.pack("<q", v); return self

    def cstr(self, s):
        if isinstance(s, str):
            s = s.encode(ENC, "replace")
        self.b += s + b"\0"; return self

    def raw(self, data):
        self.b += data; return self

    def zeros(self, n):
        self.b += b"\0" * n; return self

    def bytes(self):
        return bytes(self.b)


class R:
    def __init__(self, data):
        self.d = data
        self.p = 0

    def left(self):
        return len(self.d) - self.p

    def u8(self):
        if self.left() < 1: return 0
        v = self.d[self.p]; self.p += 1; return v

    def i16(self):
        if self.left() < 2: return 0
        v = struct.unpack_from("<h", self.d, self.p)[0]; self.p += 2; return v

    def u16(self):
        if self.left() < 2: return 0
        v = struct.unpack_from("<H", self.d, self.p)[0]; self.p += 2; return v

    def i32(self):
        if self.left() < 4: return 0
        v = struct.unpack_from("<i", self.d, self.p)[0]; self.p += 4; return v

    def u32(self):
        if self.left() < 4: return 0
        v = struct.unpack_from("<I", self.d, self.p)[0]; self.p += 4; return v

    def raw_cstr(self):
        end = self.d.find(b"\0", self.p)
        if end < 0: end = len(self.d)
        s = self.d[self.p:end]; self.p = end + 1
        return s

    def cstr(self):
        end = self.d.find(b"\0", self.p)
        if end < 0: end = len(self.d)
        s = self.d[self.p:end]; self.p = end + 1
        return s.decode(ENC, "replace")


# Account passwords: {"<account>": "<password>"}. An account that is not in
# the file yet is created with the password used for its first login.
ACCOUNTS_FILE = "baf_accounts.json"


def check_password(account, pw):
    path = os.path.join(HERE, ACCOUNTS_FILE)
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            data = {}
    except (OSError, ValueError):
        data = {}
    if not account:
        return False, "no account name"
    if account in data:
        if str(data[account]) == pw:
            return True, ""
        return False, "wrong password"
    data[account] = pw
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=1, ensure_ascii=False)
        log("New account %r registered (password saved in %s)" % (account, ACCOUNTS_FILE))
    except OSError as ex:
        log("Could not save account %r: %r" % (account, ex))
    return True, ""


def deobfuscate_login(body):
    """Decode the LoginReq body: account\0 password\0 token\0.

    The client XORs every even byte with one key and every odd byte with
    another; both change from login to login and are not sent. The body
    always ends with the token's 0 terminator, which gives one key; the
    other is the only value that leaves exactly three printable,
    0-terminated strings ("Neko"/"1" arrived as 4E AD 6B A7 00 F9 00 C8,
    keys 0x00/0xC8).
    """
    if len(body) < 3:
        return "", ""
    n = len(body)
    last_key = body[-1]
    # The token is always empty, so the body ends "...password\0 \0": the
    # last two bytes are both terminators and give the two keys directly.
    if n >= 3:
        keys = (last_key, body[-2]) if (n - 1) % 2 == 0 else (body[-2], last_key)
        d = bytes(c ^ keys[i % 2] for i, c in enumerate(body))
        if d.count(0) == 3 and d[0] != 0 and d[-2:] == b"\0\0":
            parts = d.split(b"\0")
            return _txt(parts[0]), _txt(parts[1])
    best = None
    for other in range(256):
        keys = (last_key, other) if (n - 1) % 2 == 0 else (other, last_key)
        d = bytes(c ^ keys[i % 2] for i, c in enumerate(body))
        if d.count(0) != 3 or d[0] == 0:
            continue
        if not all(c == 0 or 32 <= c < 127 or c >= 0x80 for c in d):
            continue
        score = sum(chr(c).isalnum() for c in d if c < 127)
        if best is None or score > best[0]:
            best = (score, d)
    if best is None:
        return "", ""
    parts = best[1].split(b"\0")
    return _txt(parts[0]), _txt(parts[1])


def _txt(b):
    try:
        t = b.decode(ENC)
    except UnicodeDecodeError:
        t = b.decode(ENC, "replace")
    return "".join(ch for ch in t if ch.isprintable())


def client_clock():
    """Milliseconds since Windows started - the same clock the game uses."""
    try:
        import ctypes
        return ctypes.windll.winmm.timeGetTime()
    except Exception:
        import time
        return int(time.monotonic() * 1000)


# --------------------------------------------------------------------------
# Packet ids
# --------------------------------------------------------------------------
PID = {
    1000: "LoginReq", 1001: "LoginRes", 1002: "ChannelListReq", 1003: "ChannelListRes",
    1004: "JoinChannelReq", 1005: "JoinChannelRes", 1011: "InitialReq", 1012: "InitialRes",
    1014: "Req1014", 1015: "Res1015", 1029: "ProfileReq", 1030: "ProfileRes",
    1031: "Req1031", 1032: "Res1032", 1041: "MailSendReq", 1042: "MailSendRes",
    1043: "Req1043", 1044: "SaveSettingsReq", 1052: "Req1052", 1053: "Res1053",
    1063: "CreateBandReq", 1064: "CreateBandRes",
    2000: "LobbyProfileReq", 2001: "LobbyProfileRes", 2002: "RoomListReq", 2003: "RoomListRes",
    2004: "CreateRoomReq", 2005: "AnnounceRoomRes", 2006: "CreateRoomRes", 2007: "RoomRemovedRes",
    2012: "ChannelChatReq", 2013: "ChannelChatRes", 2020: "RoomStatusRes",
    3000: "RoomChangeSettingReq", 3001: "RoomChangeSettingRes", 3002: "RoomJoinReq", 3003: "RoomJoinRes",
    3005: "RoomLeaveReq", 3006: "RoomLeaveRes", 3008: "RoomModifySlotReq", 3009: "RoomModifySlotRes",
    3011: "RoomChatReq", 3012: "RoomChatRes", 3018: "RoomSelectMapReq", 3019: "RoomSelectMapRes", 3016: "RoomSelectSongReq", 3017: "RoomSelectSongRes",
    3028: "RoomChangeColorReq", 3029: "RoomChangeColorRes",
    3032: "RoomStartSongReq", 3033: "RoomStartSongRes", 3034: "InGameScoreReq",
    3036: "RoomSongEndReq", 3037: "RoomSongEndRes", 3038: "RoomResultRes",
    3039: "RoomGameLoadingReq", 3040: "RoomSlotLoadedRes", 3041: "RoomGameStartRes",
    3065: "QuitSongReq", 3066: "QuitSongRes", 3053: "RoomSpectatorReq", 3054: "RoomSpectatorRes", 3075: "RoomSelectModeReq", 3076: "RoomSelectModeRes",
    8002: "ShopBuyItemReq", 8003: "ShopBuyItemRes",
    11000: "Unknown0Req", 11001: "Unknown0Res", 11005: "Unknown1Req", 11006: "Unknown1Res",
    11010: "Unknown2Req", 11011: "Unknown2Res",
}


def pname(pid):
    return "%s(%d/0x%04X)" % (PID.get(pid, "Unknown"), pid, pid)


# --------------------------------------------------------------------------
# Server state
# --------------------------------------------------------------------------
class Settings:
    port = 3232
    name = None          # force a nickname (else the login account is used)
    gender = 0           # 0 = female, 1 = male (Arrowgene default female)
    send_song_end = True
    send_room_leave = False
    crc_of_xored = True
    music_dir = None
    start_offset = 0


class Room:
    def __init__(self, rid, name, team, key, spect, password):
        self.id = rid
        self.name = name
        self.team = team
        self.key = key
        self.allow_spectators = spect
        self.password = password
        self.status = 1  # 1 = wait, 2 = playing
        self.song_id = 0
        self.difficulty = 0


class Channel:
    MAX_ROOMS = 100

    def __init__(self, tab, number, max_load):
        self.tab = tab
        self.number = number
        self.max_load = max_load
        self.current = 0
        self.rooms = [None] * self.MAX_ROOMS
        self.lock = threading.Lock()

    def create_room(self, *args):
        with self.lock:
            for i in range(self.MAX_ROOMS):
                if self.rooms[i] is None:
                    r = Room(i, *args)
                    self.rooms[i] = r
                    return r
        return None

    def remove_room(self, room):
        with self.lock:
            if 0 <= room.id < self.MAX_ROOMS and self.rooms[room.id] is room:
                self.rooms[room.id] = None

    def get_rooms(self):
        with self.lock:
            return [r for r in self.rooms if r is not None]


# Same layout the real 9you server sent (from net.log): tab 0 = 10 x 200, tab 1 = 10 x 400
CHANNELS = {}
for _n in range(10):
    CHANNELS[(0, _n)] = Channel(0, _n, 200)
    CHANNELS[(1, _n)] = Channel(1, _n, 400)


class Character:
    def __init__(self, account, name):
        self.id = 0x00065436
        self.account = account
        self.name = name
        self.gender = Settings.gender
        self.level = 100
        self.g_coins = 1000000
        self.m_coins = 1000000
        # bag: item id -> bag slot number (>= 100); equipped: 11 slots
        # (0 head, 1 hair, 2 upper, 3 under, 4 hands, 5 shoes, 10 instrument)
        own = ITEMS_MALE if self.gender == 1 else ITEMS_FEMALE
        self.bag_items = own + ITEMS_BOTH
        self.bag_uid = dict((item, 100 + n) for n, item in enumerate(self.bag_items))
        self.equipped = load_outfit(self)
        self.trial_cleared = min(30, max(0, load_progress(self)))
        for i, item in enumerate(self.equipped):
            if item != DEFAULT_ITEM and item not in self.bag_uid:
                self.equipped[i] = DEFAULT_ITEM

    def uid_of(self, item):
        # an item that is worn sits in the bag under its slot number
        for i, v in enumerate(self.equipped):
            if v == item:
                return i
        return self.bag_uid[item]


DEFAULT_ITEM = 0x7FFFFFFF

# Everything after the nickname in a real 9you LoginRes (client net.log, 2008-01-09)
LOGIN_TAIL = bytes.fromhex(
    "0100000000000000000000000000000000000000000000000000000000000000000000000000000000000000ccecd0ab"
    "d7f90000001818b3acc0d6d0c2c8cb0001ffffff7fffffff7fffffff7fffffff7fffffff7fffffff7fffffff7fffffff"
    "7fffffff7fffffff7fffffff7f00000000010001000001010101460003487941684f53516c4a69416749416f67494341"
    "67494341674941496749546b6b4a534167494341430041673d3d000a00000000000000"
)


# Every wearable item / instrument from Item.dat (types 0-10, from DRESS.XML),
# by DRESS.XML "sex": 0 = female only, 1 = male only, 2 = both.
ITEMS_FEMALE = [
    6013, 6014, 6015, 6016, 6017, 6018, 6019, 6020, 6021, 6022, 6023, 6024, 6025, 6026, 6027, 6028,
    6029, 6030, 6031, 6032, 6033, 6034, 6035, 6036, 6037, 6038, 6039, 6040, 6041, 6042, 6043, 6044,
    6048, 6049, 6050, 6051, 6052, 6053, 6054, 6055, 6056, 6057, 6058, 6082, 6083, 6084, 6085, 6086,
    6087, 6088, 6089, 6090, 6091, 6092, 6093, 6122, 6123, 6124, 6125, 6126, 6127, 6128, 6129, 6130,
    6131, 6132, 6133, 6134, 6135, 6136, 6137, 6139, 6140, 6141, 6146, 6147, 6148, 6149, 6165, 6166,
    6167, 6173, 6174, 6175, 6180, 6181, 6182, 6183, 6184, 6185, 6186, 6187, 6188, 6189, 6190, 6191,
    6192, 6193, 6195, 6196, 6197, 6198, 6199, 6200, 6201, 6202, 6203, 6204, 6205, 6215, 6220, 6221,
    6222, 6223, 6224, 6225, 6226, 6227, 6228, 6229, 6230, 6231, 6232, 6233, 6234, 6235, 6236, 6237,
    6238, 6239, 6240, 6241, 6242, 6243, 6244, 6245, 6246, 6247, 6248, 6249, 6250, 6251, 6259, 6260,
    6262, 6263, 6264, 6266, 6267, 6268, 6269, 6272, 6273, 6275, 6279, 6286, 6306, 6307, 6308, 6309,
    6310, 6311, 6312, 6313, 6314, 6315, 6316, 6318, 6320, 6321, 6322, 6324, 6325, 6326, 6327, 6328,
    6329, 6330, 6336, 6337, 6338, 6339, 6340, 6341, 6342, 6343, 6344, 6345, 6346, 6347, 6354, 6355,
    6356, 6357, 6358, 6359, 6360, 6361, 6362, 6367, 6369, 6370, 6372, 6373, 6374, 6375, 6376, 6377,
    6378, 6379, 6380, 6403, 6404, 6405, 6406, 6407, 6408, 6409, 6410, 6412, 6413, 6414, 6415, 6416,
    6417, 6418, 6419, 6420, 6421, 6422, 6423, 6424, 6425, 6426, 6427, 6428, 6429, 6430, 6431, 6435,
    6436, 6437, 6439, 6440, 6441, 6442, 6443, 6448, 6449, 6450, 6451, 6452, 6453, 6454, 6455, 6456,
    6457, 6458, 6459, 6460, 6473, 6474, 6475, 6476, 6482, 6483, 6484, 6485, 6486, 6487, 6488, 6489,
    6490, 6491, 6496, 6501, 6510, 6511, 6512, 6513, 6514, 6515, 6516, 6517, 6518, 6523, 6524, 6525,
    6526, 6527, 6528, 6537, 6538, 6545, 6546, 6547, 6548, 6549, 6550, 6551, 6552, 6553, 6554, 6555,
    6556, 6557, 6567, 6568, 6569, 6574, 6575, 6576, 6577, 6578, 6579, 6580, 6581, 6582, 6586, 6590,
    6606, 6607, 6608, 6609, 6610, 6611, 6612, 6613, 6614, 6616, 6617, 6618, 6623, 6624, 6627, 6628,
    6629, 6630, 6634, 6635, 6636, 6637, 6653, 6654, 6657, 6658, 6659, 6660, 6661, 6662, 6663, 6676,
    6677, 6678, 6679, 6682, 6683, 6689, 6690, 6691, 6692, 6698, 6699, 6700, 6716, 6717, 6718, 6719,
    6720, 6721, 6723, 6724, 6736, 6737, 6738, 6739, 6740, 6741, 6742, 6743, 6749, 6758, 6759, 6760,
    6767, 6768, 6769, 6774, 6775, 6776, 6782, 6783, 6784, 6785, 6786, 6787, 6788, 6793, 6794, 6795,
    880002, 880004, 880006
]
ITEMS_MALE = [
    6001, 6002, 6003, 6004, 6005, 6006, 6007, 6008, 6009, 6010, 6011, 6012, 6059, 6060, 6061, 6062,
    6070, 6071, 6072, 6073, 6074, 6075, 6076, 6077, 6078, 6079, 6080, 6081, 6094, 6095, 6096, 6097,
    6098, 6099, 6100, 6101, 6102, 6103, 6104, 6105, 6110, 6111, 6112, 6114, 6115, 6116, 6117, 6154,
    6155, 6156, 6157, 6158, 6159, 6160, 6178, 6179, 6206, 6207, 6208, 6209, 6211, 6214, 6254, 6255,
    6256, 6257, 6258, 6276, 6277, 6280, 6281, 6282, 6283, 6284, 6285, 6287, 6288, 6289, 6290, 6291,
    6292, 6293, 6294, 6295, 6296, 6297, 6298, 6299, 6300, 6301, 6302, 6303, 6304, 6305, 6331, 6332,
    6333, 6334, 6335, 6348, 6349, 6351, 6352, 6353, 6381, 6382, 6383, 6384, 6385, 6386, 6387, 6388,
    6389, 6390, 6391, 6392, 6393, 6394, 6395, 6396, 6397, 6398, 6399, 6400, 6401, 6402, 6432, 6433,
    6434, 6444, 6445, 6446, 6447, 6461, 6462, 6463, 6464, 6465, 6466, 6467, 6468, 6469, 6470, 6471,
    6472, 6477, 6478, 6479, 6480, 6492, 6493, 6494, 6495, 6497, 6498, 6499, 6500, 6502, 6503, 6504,
    6505, 6506, 6507, 6508, 6509, 6529, 6530, 6531, 6532, 6533, 6534, 6535, 6536, 6541, 6542, 6543,
    6544, 6558, 6559, 6560, 6561, 6562, 6563, 6564, 6565, 6566, 6570, 6571, 6572, 6573, 6594, 6598,
    6602, 6619, 6620, 6621, 6622, 6625, 6626, 6632, 6633, 6641, 6642, 6643, 6644, 6645, 6646, 6647,
    6648, 6649, 6650, 6664, 6665, 6669, 6670, 6673, 6674, 6675, 6686, 6687, 6688, 6712, 6713, 6714,
    6715, 6744, 6745, 6746, 6747, 6748, 6757, 6770, 6771, 6772, 6773, 6789, 6790, 6791, 6792, 6796,
    6797, 6798, 6799, 6800, 6801, 6802, 880001, 880003, 880005
]
ITEMS_BOTH = [
    800001, 800002, 800003, 800004, 800005, 800006, 800007, 800008, 800009, 800010, 800014, 800015,
    800016, 800017, 800018, 800019, 800020, 800021, 800022, 800023, 800024, 800025, 800026, 800028,
    800029, 800030, 800031, 800034, 800036, 820001, 820002, 820003, 820004, 820005, 820006, 820007,
    820008, 820009, 820010, 820011, 820012, 820013, 820014, 820015, 820016, 820017, 820018, 820019,
    820020, 820021, 820022, 820023, 820024, 820025, 820026, 820027, 820028, 820029, 820030, 820031,
    820034, 840001, 840002, 840003, 840004, 840006, 840007, 840008, 840009, 840010, 840011, 840012,
    840013, 840014, 840015, 840016, 840017, 840018, 840019, 840020, 840021, 840022, 840023, 840024,
    840025, 840026, 840027, 840028, 840029, 840030, 840032, 840033, 840034, 840035, 840036, 840038,
    840039, 860001, 860002, 860003, 860004, 860005, 860006, 860007, 860008, 860009, 860010, 860011,
    860012, 860013, 860014, 860015, 860016, 860017, 860018, 860019, 860020, 860021, 860022, 860023,
    860024, 860025, 860029, 860030, 860031, 860032, 860034, 860035
]
# Equipment slot for every item whose DRESS.XML type is not already the slot
# (types 0-5 = head, hair, upper, under, hands, shoes = slots 0-5). Sets go to
# the slot of their first part (as the client's 0x4DEB40 does), instruments
# to slot 10.
ITEM_TYPE = {
    6001: 1, 6002: 2, 6003: 3, 6004: 5, 6005: 1, 6006: 2, 6007: 3, 6008: 5, 6009: 1, 6010: 2, 6011:
    3, 6012: 5, 6013: 1, 6014: 2, 6015: 3, 6016: 5, 6017: 1, 6018: 2, 6019: 3, 6020: 5, 6021: 1,
    6022: 2, 6023: 3, 6024: 5, 6025: 1, 6026: 2, 6027: 3, 6028: 5, 6029: 1, 6030: 2, 6031: 3, 6032:
    5, 6033: 1, 6034: 2, 6035: 3, 6036: 5, 6037: 1, 6038: 2, 6039: 3, 6040: 5, 6041: 1, 6042: 2,
    6043: 3, 6044: 5, 6048: 1, 6049: 2, 6050: 3, 6051: 5, 6052: 1, 6053: 2, 6054: 3, 6055: 1, 6056:
    2, 6057: 3, 6058: 5, 6059: 1, 6060: 2, 6061: 3, 6062: 5, 6070: 1, 6071: 2, 6072: 3, 6073: 5,
    6074: 1, 6075: 2, 6076: 3, 6077: 5, 6078: 1, 6079: 2, 6080: 3, 6081: 5, 6082: 1, 6083: 2, 6084:
    3, 6085: 5, 6086: 1, 6087: 2, 6088: 3, 6089: 5, 6090: 1, 6091: 2, 6092: 3, 6093: 5, 6094: 1,
    6095: 2, 6096: 3, 6097: 5, 6098: 1, 6099: 2, 6100: 3, 6101: 5, 6102: 1, 6103: 2, 6104: 3, 6105:
    5, 6110: 1, 6111: 2, 6112: 3, 6114: 1, 6115: 2, 6116: 3, 6117: 5, 6122: 1, 6123: 2, 6124: 3,
    6125: 5, 6126: 1, 6127: 2, 6128: 3, 6129: 5, 6130: 1, 6131: 2, 6132: 3, 6133: 5, 6134: 1, 6135:
    2, 6136: 3, 6137: 5, 6139: 2, 6140: 3, 6141: 5, 6146: 1, 6147: 2, 6148: 3, 6149: 5, 6154: 1,
    6155: 2, 6156: 3, 6157: 1, 6158: 2, 6159: 3, 6160: 5, 6165: 1, 6166: 2, 6167: 3, 6173: 1, 6174:
    2, 6175: 3, 6178: 1, 6179: 2, 6180: 1, 6181: 2, 6182: 5, 6183: 1, 6184: 2, 6185: 3, 6186: 5,
    6187: 1, 6188: 2, 6189: 3, 6190: 5, 6191: 1, 6192: 2, 6193: 3, 6195: 1, 6196: 2, 6197: 3, 6198:
    5, 6199: 1, 6200: 2, 6201: 5, 6202: 1, 6203: 2, 6204: 3, 6205: 5, 6206: 1, 6207: 2, 6208: 4,
    6209: 3, 6211: 1, 6214: 5, 6215: 4, 6220: 1, 6221: 2, 6222: 3, 6223: 5, 6224: 2, 6225: 2, 6226:
    2, 6227: 2, 6228: 4, 6229: 1, 6230: 2, 6231: 3, 6232: 1, 6233: 2, 6234: 3, 6235: 5, 6236: 1,
    6237: 2, 6238: 2, 6239: 2, 6240: 2, 6241: 3, 6242: 5, 6243: 3, 6244: 5, 6245: 1, 6246: 2, 6247:
    3, 6248: 5, 6249: 1, 6250: 2, 6251: 3, 6254: 2, 6255: 2, 6256: 2, 6257: 2, 6258: 2, 6259: 5,
    6260: 5, 6262: 1, 6263: 1, 6264: 4, 6266: 5, 6267: 1, 6268: 2, 6269: 3, 6272: 1, 6273: 4, 6275:
    3, 6276: 2, 6277: 4, 6279: 2, 6280: 2, 6281: 2, 6282: 1, 6283: 2, 6284: 3, 6285: 2, 6286: 5,
    6287: 1, 6288: 2, 6289: 3, 6290: 5, 6291: 1, 6292: 2, 6293: 3, 6294: 2, 6295: 1, 6296: 2, 6297:
    3, 6298: 2, 6299: 2, 6300: 3, 6301: 5, 6302: 2, 6303: 3, 6304: 5, 6305: 2, 6306: 1, 6307: 2,
    6308: 3, 6309: 1, 6310: 2, 6311: 2, 6312: 3, 6313: 2, 6314: 2, 6315: 3, 6316: 5, 6318: 2, 6320:
    5, 6321: 1, 6322: 2, 6324: 5, 6325: 1, 6326: 2, 6327: 5, 6328: 2, 6329: 5, 6330: 1, 6331: 2,
    6332: 4, 6333: 3, 6334: 1, 6335: 5, 6336: 1, 6337: 2, 6338: 4, 6339: 5, 6340: 3, 6341: 5, 6342:
    2, 6343: 1, 6344: 1, 6345: 2, 6346: 3, 6347: 5, 6348: 3, 6349: 1, 6351: 3, 6352: 4, 6353: 4,
    6354: 1, 6355: 1, 6356: 2, 6357: 3, 6358: 5, 6359: 1, 6360: 2, 6361: 3, 6362: 5, 6367: 1, 6369:
    4, 6370: 5, 6372: 4, 6373: 5, 6374: 2, 6375: 3, 6376: 2, 6377: 2, 6378: 3, 6379: 5, 6380: 3,
    6381: 4, 6382: 4, 6383: 1, 6384: 1, 6385: 1, 6386: 3, 6387: 2, 6388: 2, 6389: 2, 6390: 3, 6391:
    5, 6392: 2, 6393: 3, 6394: 5, 6395: 2, 6396: 2, 6397: 3, 6398: 5, 6399: 1, 6400: 2, 6401: 3,
    6402: 5, 6403: 1, 6404: 2, 6405: 4, 6406: 3, 6407: 5, 6408: 2, 6409: 2, 6410: 1, 6412: 1, 6413:
    2, 6414: 1, 6415: 2, 6416: 5, 6417: 2, 6418: 1, 6419: 2, 6420: 4, 6421: 5, 6422: 4, 6423: 4,
    6424: 1, 6425: 3, 6426: 5, 6427: 2, 6428: 1, 6429: 2, 6430: 3, 6431: 5, 6432: 5, 6433: 3, 6434:
    1, 6435: 1, 6436: 2, 6437: 3, 6439: 1, 6440: 1, 6441: 4, 6442: 2, 6443: 5, 6444: 4, 6445: 2,
    6446: 3, 6447: 5, 6448: 2, 6449: 3, 6450: 5, 6451: 1, 6452: 2, 6453: 3, 6454: 1, 6455: 6, 6456:
    5, 6457: 1, 6458: 2, 6459: 3, 6460: 5, 6461: 1, 6462: 2, 6463: 3, 6464: 5, 6465: 1, 6466: 2,
    6467: 3, 6468: 5, 6469: 1, 6470: 2, 6471: 3, 6472: 5, 6473: 1, 6474: 2, 6475: 3, 6476: 5, 6477:
    1, 6478: 2, 6479: 3, 6480: 5, 6482: 1, 6483: 2, 6484: 3, 6485: 5, 6486: 1, 6487: 2, 6488: 5,
    6489: 1, 6490: 2, 6491: 3, 6492: 1, 6493: 2, 6494: 3, 6495: 5, 6496: 5, 6497: 1, 6498: 2, 6499:
    3, 6500: 5, 6501: 2, 6502: 1, 6503: 2, 6504: 3, 6505: 5, 6506: 1, 6507: 2, 6508: 3, 6509: 5,
    6510: 1, 6511: 2, 6512: 3, 6513: 5, 6514: 1, 6515: 2, 6516: 3, 6517: 5, 6518: 3, 6523: 2, 6524:
    3, 6525: 1, 6526: 2, 6527: 3, 6528: 5, 6529: 1, 6530: 2, 6531: 3, 6532: 5, 6533: 1, 6534: 2,
    6535: 3, 6536: 5, 6537: 1, 6538: 6, 6541: 1, 6542: 2, 6543: 3, 6544: 5, 6545: 1, 6546: 6, 6547:
    1, 6548: 6, 6549: 1, 6550: 2, 6551: 3, 6552: 5, 6553: 2, 6554: 1, 6555: 2, 6556: 2, 6557: 3,
    6558: 1, 6559: 2, 6560: 3, 6561: 5, 6562: 2, 6563: 1, 6564: 2, 6565: 3, 6566: 5, 6567: 1, 6568:
    2, 6569: 3, 6570: 1, 6571: 2, 6572: 3, 6573: 5, 6574: 2, 6575: 3, 6576: 1, 6577: 2, 6578: 3,
    6579: 2, 6580: 3, 6581: 4, 6582: 6, 6586: 6, 6590: 6, 6594: 6, 6598: 6, 6602: 6, 6606: 6, 6607:
    2, 6608: 2, 6609: 6, 6610: 2, 6611: 6, 6612: 2, 6613: 6, 6614: 6, 6616: 1, 6617: 6, 6618: 5,
    6619: 1, 6620: 2, 6621: 3, 6622: 5, 6623: 2, 6624: 3, 6625: 2, 6626: 2, 6627: 2, 6628: 3, 6629:
    2, 6630: 3, 6632: 2, 6633: 3, 6634: 1, 6635: 2, 6636: 3, 6637: 6, 6641: 2, 6642: 2, 6643: 2,
    6644: 3, 6645: 2, 6646: 3, 6647: 2, 6648: 3, 6649: 2, 6650: 3, 6653: 2, 6654: 3, 6657: 5, 6658:
    6, 6659: 2, 6660: 3, 6661: 2, 6662: 3, 6663: 4, 6664: 2, 6665: 1, 6669: 1, 6670: 1, 6673: 1,
    6674: 2, 6675: 2, 6676: 2, 6677: 3, 6678: 6, 6679: 5, 6682: 2, 6683: 3, 6686: 2, 6687: 3, 6688:
    5, 6689: 6, 6690: 1, 6691: 6, 6692: 5, 6698: 6, 6699: 2, 6700: 3, 6712: 2, 6713: 3, 6714: 3,
    6715: 2, 6716: 6, 6717: 4, 6718: 2, 6719: 3, 6720: 2, 6721: 3, 6723: 1, 6724: 1, 6736: 1, 6737:
    6, 6738: 5, 6739: 2, 6740: 3, 6741: 5, 6742: 6, 6743: 5, 6744: 1, 6745: 2, 6746: 3, 6747: 5,
    6748: 4, 6749: 1, 6757: 1, 6758: 1, 6759: 6, 6760: 5, 6767: 1, 6768: 6, 6769: 5, 6770: 1, 6771:
    2, 6772: 3, 6773: 5, 6774: 2, 6775: 3, 6776: 5, 6782: 1, 6783: 2, 6784: 3, 6785: 5, 6786: 2,
    6787: 1, 6788: 2, 6789: 2, 6790: 3, 6791: 2, 6792: 3, 6793: 6, 6794: 2, 6795: 3, 6796: 2, 6797:
    3, 6798: 2, 6799: 3, 6800: 2, 6801: 3, 6802: 5, 800001: 7, 800002: 7, 800003: 7, 800004: 7,
    800005: 7, 800006: 7, 800007: 7, 800008: 7, 800009: 7, 800010: 7, 800014: 7, 800015: 7, 800016:
    7, 800017: 7, 800018: 7, 800019: 7, 800020: 7, 800021: 7, 800022: 7, 800023: 7, 800024: 7,
    800025: 7, 800026: 7, 800028: 7, 800029: 7, 800030: 7, 800031: 7, 800034: 7, 800036: 7, 820001:
    8, 820002: 8, 820003: 8, 820004: 8, 820005: 8, 820006: 8, 820007: 8, 820008: 8, 820009: 8,
    820010: 8, 820011: 8, 820012: 8, 820013: 8, 820014: 8, 820015: 8, 820016: 8, 820017: 8, 820018:
    8, 820019: 8, 820020: 8, 820021: 8, 820022: 8, 820023: 8, 820024: 8, 820025: 8, 820026: 8,
    820027: 8, 820028: 8, 820029: 8, 820030: 8, 820031: 8, 820034: 8, 840001: 10, 840002: 10,
    840003: 10, 840004: 10, 840006: 10, 840007: 10, 840008: 10, 840009: 10, 840010: 10, 840011: 10,
    840012: 10, 840013: 10, 840014: 10, 840015: 10, 840016: 10, 840017: 10, 840018: 10, 840019: 10,
    840020: 10, 840021: 10, 840022: 10, 840023: 10, 840024: 10, 840025: 10, 840026: 10, 840027: 10,
    840028: 10, 840029: 10, 840030: 10, 840032: 10, 840033: 10, 840034: 10, 840035: 10, 840036: 10,
    840038: 10, 840039: 10, 860001: 9, 860002: 9, 860003: 9, 860004: 9, 860005: 9, 860006: 9,
    860007: 9, 860008: 9, 860009: 9, 860010: 9, 860011: 9, 860012: 9, 860013: 9, 860014: 9, 860015:
    9, 860016: 9, 860017: 9, 860018: 9, 860019: 9, 860020: 9, 860021: 9, 860022: 9, 860023: 9,
    860024: 9, 860025: 9, 860029: 9, 860030: 9, 860031: 9, 860032: 9, 860034: 9, 860035: 9, 880001:
    6, 880002: 6, 880003: 6, 880004: 6, 880005: 6, 880006: 6
}
SPECIAL_SLOT = {
    6455: 2, 6538: 2, 6546: 2, 6548: 2, 6582: 1, 6586: 1, 6590: 1, 6594: 1, 6598: 1, 6602: 1, 6606:
    2, 6609: 2, 6611: 2, 6613: 2, 6614: 2, 6617: 2, 6637: 2, 6658: 2, 6678: 2, 6689: 2, 6691: 2,
    6698: 2, 6716: 2, 6737: 2, 6742: 2, 6759: 2, 6768: 2, 6793: 2, 800001: 10, 800002: 10, 800003:
    10, 800004: 10, 800005: 10, 800006: 10, 800007: 10, 800008: 10, 800009: 10, 800010: 10, 800014:
    10, 800015: 10, 800016: 10, 800017: 10, 800018: 10, 800019: 10, 800020: 10, 800021: 10, 800022:
    10, 800023: 10, 800024: 10, 800025: 10, 800026: 10, 800028: 10, 800029: 10, 800030: 10, 800031:
    10, 800034: 10, 800036: 10, 820001: 10, 820002: 10, 820003: 10, 820004: 10, 820005: 10, 820006:
    10, 820007: 10, 820008: 10, 820009: 10, 820010: 10, 820011: 10, 820012: 10, 820013: 10, 820014:
    10, 820015: 10, 820016: 10, 820017: 10, 820018: 10, 820019: 10, 820020: 10, 820021: 10, 820022:
    10, 820023: 10, 820024: 10, 820025: 10, 820026: 10, 820027: 10, 820028: 10, 820029: 10, 820030:
    10, 820031: 10, 820034: 10, 840001: 10, 840002: 10, 840003: 10, 840004: 10, 840006: 10, 840007:
    10, 840008: 10, 840009: 10, 840010: 10, 840011: 10, 840012: 10, 840013: 10, 840014: 10, 840015:
    10, 840016: 10, 840017: 10, 840018: 10, 840019: 10, 840020: 10, 840021: 10, 840022: 10, 840023:
    10, 840024: 10, 840025: 10, 840026: 10, 840027: 10, 840028: 10, 840029: 10, 840030: 10, 840032:
    10, 840033: 10, 840034: 10, 840035: 10, 840036: 10, 840038: 10, 840039: 10, 860001: 10, 860002:
    10, 860003: 10, 860004: 10, 860005: 10, 860006: 10, 860007: 10, 860008: 10, 860009: 10, 860010:
    10, 860011: 10, 860012: 10, 860013: 10, 860014: 10, 860015: 10, 860016: 10, 860017: 10, 860018:
    10, 860019: 10, 860020: 10, 860021: 10, 860022: 10, 860023: 10, 860024: 10, 860025: 10, 860029:
    10, 860030: 10, 860031: 10, 860032: 10, 860034: 10, 860035: 10, 880001: 1, 880002: 1, 880003: 1,
    880004: 1, 880005: 1, 880006: 1
}


# DRESS.XML 990001-990012: the bare default face/hair/top/bottom/hands/shoes
DEFAULT_PIECES = {
    False: [990001, 990003, 990005, 990007, 990009, 990011],   # female
    True: [990002, 990004, 990006, 990008, 990010, 990012],    # male
}


# Microphones (DRESS.XML type 12) - held in the instrument slot like the rest
MICROPHONES = [850001, 850003, 850004, 850005, 850006, 850009, 850010, 850011, 850012, 850013, 850014, 850015]
ITEMS_BOTH = ITEMS_BOTH + MICROPHONES
for _m in MICROPHONES:
    SPECIAL_SLOT[_m] = 10

# "None" pieces for the instrument tabs. DRESS.XML in Datas_mod has
# 990013-990017 (drum, guitar, bass, keyboard, mic); clicking one makes the
# client ask for slot 10 to be emptied. Only the guitar and keyboard ones are
# used - the drum, bass and mic ones leave visual glitches behind.
NO_INSTRUMENT = [990014, 990016]


def item_slot(item):
    return SPECIAL_SLOT.get(item, ITEM_TYPE.get(item, 0))


# Outfit kept between sessions: {"<account>/<gender>": [11 item ids]}
OUTFIT_FILE = "baf_outfit.json"
LEVEL_100_EXP = 2046000


def load_outfit(ch):
    try:
        with open(os.path.join(HERE, OUTFIT_FILE), encoding="utf-8") as f:
            data = json.load(f)
        got = data.get("%s/%d" % (ch.account, ch.gender))
        if isinstance(got, list) and len(got) == 11:
            return [int(v) for v in got]
    except (OSError, ValueError):
        pass
    return [DEFAULT_ITEM] * 11


def load_progress(ch):
    try:
        with open(os.path.join(HERE, OUTFIT_FILE), encoding="utf-8") as f:
            return int(json.load(f).get("trial/%s" % ch.account, 0))
    except (OSError, ValueError, TypeError):
        return 0


def save_progress(ch):
    path = os.path.join(HERE, OUTFIT_FILE)
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        data = {}
    data["trial/%s" % ch.account] = ch.trial_cleared
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=1)
    except OSError as ex:
        log("Could not save Game Trial progress: %r" % ex)


def save_outfit(ch):
    path = os.path.join(HERE, OUTFIT_FILE)
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        data = {}
    data["%s/%d" % (ch.account, ch.gender)] = ch.equipped
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=1)
    except OSError as ex:
        log("Could not save outfit: %r" % ex)


# --------------------------------------------------------------------------
# Client connection
# --------------------------------------------------------------------------
class Client:
    HEADER = 32

    def __init__(self, sock, addr):
        self.sock = sock
        self.addr = "%s:%d" % addr
        self.xor = StatefulXor(KEY_PACKET)
        self.buf = b""
        self.character = None
        self.channel = None
        self.room = None
        self.send_lock = threading.Lock()

    # -- send (server -> client is plain: [u16 total size][u16 id][payload])
    def send(self, pid, payload=b""):
        size = len(payload) + 4
        data = struct.pack("<HH", size, pid) + payload
        log("S->C %s %d bytes" % (pname(pid), len(payload)))
        if VERBOSE and payload:
            log("\n" + hexdump(payload))
        with self.send_lock:
            self.sock.sendall(data)

    # -- receive (client -> server is xor'd + DES encrypted)
    def feed(self, data):
        self.buf += data
        packets = []
        while len(self.buf) >= 2:
            total = struct.unpack_from("<H", self.buf, 0)[0]
            body_len = total - 2
            if body_len < self.HEADER:
                log("%s bad packet length %d - resetting buffer" % (self.addr, total))
                self.buf = b""
                break
            if len(self.buf) < 2 + body_len:
                break
            body = self.xor.apply(self.buf[2:2 + body_len])
            self.buf = self.buf[2 + body_len:]
            pkt = self.decode(body)
            if pkt:
                packets.append(pkt)
        return packets

    def decode(self, body):
        password = body[0:16]
        end_block = body[16:24]
        size, size_padded = struct.unpack_from("<II", body, 24)
        enc = body[32:]
        if size_padded != len(enc):
            log("%s size mismatch: header says %d, got %d" % (self.addr, size_padded, len(enc)))
            return None
        if enc[-8:] != end_block:
            log("%s end-block check failed (continuing anyway)" % self.addr)
        key, iv = derive_key(password)
        dec = des_cbc_decrypt(enc, key, iv)
        pid = struct.unpack_from("<H", dec, 0)[0]
        payload = dec[2:size] if size >= 2 else b""
        return pid, payload


# --------------------------------------------------------------------------
# Handlers
# --------------------------------------------------------------------------
HANDLERS = {}


def handler(pid):
    def deco(fn):
        HANDLERS[pid] = fn
        return fn
    return deco


def simple_ack(req, res, payload):
    """Register a request that just needs a fixed reply."""
    def fn(c, r):
        c.send(res, payload)
    HANDLERS[req] = fn


# Seen in net.log: the real server answered these with a single int32 0
simple_ack(1031, 1032, W().i32(0).bytes())
simple_ack(1052, 1053, W().i32(0).bytes())
# From the old BafEmuServer
simple_ack(1014, 1015, W().i32(0).bytes())


@handler(1011)  # InitialReq
def h_initial(c, r):
    c.send(1012, b"")


@handler(1000)  # LoginReq
def h_login(c, r):
    # The client obfuscates account/password: every even byte is XOR'd with
    # a key byte that follows the two strings (seen in net.log:
    # "ZdF1\x1d3\x1e" + key 0x29 -> "sdo1437").
    body = r.d[r.p:]
    account, pw = deobfuscate_login(body)
    ok, why = check_password(account, pw)
    if not ok:
        # 1001 with result -1: the client shows "Account does not exist or
        # wrong password!" and stays on the login screen
        log("Login refused for account %r: %s" % (account, why))
        c.send(1001, W().i32(-1).bytes())
        return
    name = Settings.name or account or "Player"
    # the client's nickname fields hold up to 16 bytes
    while len(name.encode(ENC, "replace")) > 16:
        name = name[:-1]
    log("Login: account=%r -> nickname %r" % (account, name))
    c.character = Character(account or "player", name)
    ch = c.character
    # Layout copied from a real 9you LoginRes (net.log, Jan 2008)
    w = W()
    w.i32(0)                 # result 0 = OK
    w.u32(0x47844C08)
    w.i32(ch.id)             # user id
    w.cstr(ch.account)
    w.cstr(ch.name)
    # The rest is the real server's reply copied byte-for-byte; only the
    # first byte (gender: 0 = female, 1 = male) is changed.
    tail = bytearray(LOGIN_TAIL)
    tail[0] = ch.gender
    # tail[2:6] = G, tail[6:10] = M (the client stores them at 65BCBCh /
    # 65BCC0h; these are the balances the shop and lobby show)
    struct.pack_into("<ii", tail, 2, ch.g_coins, ch.m_coins)
    # tail[10:14] = level, 0-based (client 65BCC4h; shown as value + 1)
    # tail[30:34] = EXP (client 65BCD8h). The client's EXP table runs to
    # level 100 (2,046,000 EXP), so this gives level 100 with a full bar.
    struct.pack_into("<i", tail, 10, ch.level - 1)
    struct.pack_into("<i", tail, 30, LEVEL_100_EXP)
    # tail[38:42] = Game Trial missions cleared (client 65BCE0h)
    struct.pack_into("<i", tail, 38, ch.trial_cleared)
    # the 11 worn items (head, hair, upper, under, hands, shoes, ..., instrument)
    at = tail.find(struct.pack("<I", DEFAULT_ITEM) * 11)
    if at >= 0:
        struct.pack_into("<11I", tail, at, *ch.equipped)
    # English instead of the GBK star sign / title from the 9you capture
    tail = tail.replace("天蝎座".encode("gbk"), b"Scorpio")
    tail = tail.replace("超乐新人".encode("gbk"), b"Newbie")
    w.raw(bytes(tail))
    c.send(1001, w.bytes())


@handler(1002)  # ChannelListReq
def h_channel_list(c, r):
    w = W().i32(len(CHANNELS))
    for (tab, num) in sorted(CHANNELS):
        ch = CHANNELS[(tab, num)]
        w.i16(ch.tab).i16(ch.number).i32(ch.max_load).i32(ch.current)
    c.send(1003, w.bytes())


@handler(1004)  # JoinChannelReq
def h_join_channel(c, r):
    tab = r.i16()
    num = r.i16()
    c.channel = CHANNELS.get((tab, num)) or CHANNELS[(0, 0)]
    log("Join channel %d-%d" % (tab, num))
    c.send(1005, W().i32(0).bytes())
    send_bag(c)


def send_bag(c):
    # 7001 BagListRes (client handler 0x42F120): i32 count, then per item
    #   u16 bag slot (0-10 = worn in that equipment slot, otherwise any
    #   number below 60000), i32 item id (Item.dat / DRESS.XML id),
    #   i32 (unused here), cstr expiry - "Forever" (the launcher's English for
    #   the client's "permanent" marker) means the item never runs out.
    # Every item for the character's gender is in the bag.
    ch = c.character or Character("player", "Player")
    items = ch.bag_items
    # The handler adds to the bag without clearing it, so the list is sent
    # in several smaller packets to stay well inside the client's buffer.
    # Plus the "Default" pieces (bag slot 60000+): clicking one of those makes
    # the client ask for that equipment slot to be emptied (7002 with 0-5).
    pieces = DEFAULT_PIECES[ch.gender == 1] + NO_INSTRUMENT
    defaults = W().i32(len(pieces))
    for n, piece in enumerate(pieces):
        defaults.u16(60000 + n).i32(piece).i32(0).cstr("Forever")
    c.send(7001, defaults.bytes())
    for start in range(0, len(items), 100):
        chunk = items[start:start + 100]
        w = W().i32(len(chunk))
        for item in chunk:
            w.u16(ch.uid_of(item)).i32(item).i32(0).cstr("Forever")
        c.send(7001, w.bytes())
    log("Bag: %d items" % len(items))


@handler(7000)  # BagListReq
def h_bag(c, r):
    send_bag(c)


@handler(7002)  # WearItemReq - click on an item picture in My House
def h_wear(c, r):
    # payload: u16 bag slot of the clicked item. Reply 2031 (client 0x431950):
    #   i32 count, per entry u16 bag slot, i32 item id (7FFFFFFFh = slot now
    #   empty), and for a real item i32 + cstr expiry. An entry with bag slot
    #   0-10 puts that item on in that equipment slot; an item moved back to a
    #   normal bag slot is taken off. Then 7003 (i32 0 = OK).
    ch = c.character or Character("player", "Player")
    uid = r.u16()
    item = None
    if uid < 11:
        item = ch.equipped[uid]
    else:
        for it, u in ch.bag_uid.items():
            if u == uid:
                item = it
                break
    if item is None or item == DEFAULT_ITEM:
        log("Wear: unknown bag slot %d" % uid)
        c.send(7003, W().i32(0).bytes())
        return
    entries = []
    if uid < 11:                       # clicked something worn -> take it off
        ch.equipped[uid] = DEFAULT_ITEM
        entries.append((ch.bag_uid[item], item))
        entries.append((uid, DEFAULT_ITEM))
        log("Take off item %d (slot %d)" % (item, uid))
    else:
        slot = item_slot(item)
        old = ch.equipped[slot]
        ch.equipped[slot] = item
        entries.append((slot, item))
        if old != DEFAULT_ITEM:
            entries.append((ch.bag_uid[old], old))
        log("Wear item %d in slot %d (was %d)" % (item, slot, old))
    w = W().i32(len(entries))
    for u, it in entries:
        w.u16(u).i32(it)
        if it != DEFAULT_ITEM:
            w.i32(0).cstr("Forever")
    c.send(2031, w.bytes())
    c.send(7003, W().i32(0).bytes())
    save_outfit(ch)


@handler(1029)  # ProfileReq (user info button)
def h_profile(c, r):
    # 1030 layout as the client reads it (0x430a70):
    #   i32 result, i32 user id (must be the id that was asked for - the
    #   client looks the player up by it, id 0 made it crash), cstr name,
    #   u8 gender, 5 x i32, cstr, cstr, u8, i32, 4 x cstr (max 20 chars),
    #   11 x i32, i32
    target = r.i32()
    ch = c.character or Character("player", "Player")
    log("Profile request for user %d" % target)
    w = W()
    w.i32(0).i32(target or ch.id).cstr(ch.name).u8(ch.gender)
    # level (0-based), Game Trial missions cleared (picks the rank icon,
    # like the lobby's 65BCE0h), then 3 x i32
    w.i32(ch.level - 1).i32(ch.trial_cleared).i32(0).i32(0).i32(0)
    w.cstr("").cstr("Offline").u8(0)
    w.i32(0)  # friends
    w.cstr("").cstr("").cstr("").cstr("")
    for _ in range(12):
        w.i32(0)
    c.send(1030, w.bytes())


@handler(1063)  # CreateBandReq
def h_create_band(c, r):
    r.i32()
    log("Create band: %r" % r.cstr())
    c.send(1064, b"")


@handler(2000)  # LobbyProfileReq
def h_lobby_profile(c, r):
    ch = c.character or Character("player", "Player")
    w = W()
    w.i32(1)
    w.cstr(ch.name)
    w.u8(ch.gender)
    w.i32(ch.g_coins)
    w.i32(ch.m_coins)
    w.i32(ch.level - 1)       # 0-based
    w.i32(20).i32(30).i32(40).i32(50)
    w.u8(0).i32(0).u8(0).u8(0)
    for _ in range(6):        # head, hair, chest, pants, hands, shoes
        w.u32(DEFAULT_ITEM)
    for _ in range(5):
        w.i32(0)
    c.send(2001, w.bytes())
    for rid in getattr(c, "removed_rooms", []):
        log("Room %d removed from the lobby list" % rid)
        c.send(2007, W().i32(rid).bytes())
    c.removed_rooms = []


@handler(2002)  # RoomListReq
def h_room_list(c, r):
    rooms = c.channel.get_rooms() if c.channel else []
    w = W().i32(len(rooms)).u8(0)
    for room in rooms:
        w.i32(room.id)
        w.i32(room.status)
        w.cstr(room.name)
        w.u8(1 if room.password else 0)
        w.u8(room.team).u8(room.key)
        w.u8(1 if room.allow_spectators else 0)
        w.i32(0)        # battery
        w.u8(0)
        w.u8(6)         # slots available
        w.u8(1)         # slots occupied
        w.i32(0)
        w.u8(1)
        w.u8(1)
        w.i32(0)
    c.send(2003, w.bytes())


@handler(2004)  # CreateRoomReq
def h_create_room(c, r):
    name = r.cstr()
    team = r.u8()
    key = r.u8()
    spect = r.u8() == 1
    has_pw = r.u8() == 1
    pw = r.cstr() if has_pw else None
    unk = r.u32()
    if c.channel is None:
        c.channel = CHANNELS[(0, 0)]
    room = c.channel.create_room(name, team, key, spect, pw)
    if room is None:
        log("Channel full!")
        return
    c.room = room
    log("Create room #%d %r team=%d key=%d spect=%s pw=%r unk=%d"
        % (room.id, name, team, key, spect, pw, unk))

    w = W()
    w.i32(room.id).cstr(room.name).u8(room.team).u8(room.key)
    w.u8(1 if room.password else 0)
    w.i32(0)
    w.u8(1 if room.allow_spectators else 0)
    w.i32(0)  # battery
    w.u8(0)
    c.send(2005, w.bytes())

    # 2007 client reads 23 bytes: i32 result, i32 room id, u8 x2,
    # u8 mode, u8 flag, u8, i32 song id, u8 difficulty, i32, u8
    w = W()
    w.i32(0).i32(room.id)
    # u8 slot, u8, u8 game mode (the request's "team" byte: the client
    # stores it at 667688h - 2 = Game Trial / challenge), u8 key type
    # (0=7key 2=5key 1=12key), u8
    w.u8(0).u8(0).u8(room.team).u8(room.key).u8(0)
    w.i32(room.song_id).u8(room.difficulty)
    w.i32(0).u8(0)
    c.send(2006, w.bytes())


@handler(2012)  # ChannelChatReq
def h_channel_chat(c, r):
    msg = r.cstr()
    log("Lobby chat: %s" % msg)
    c.send(2013, W().cstr(c.character.name if c.character else "").cstr(msg).bytes())


@handler(3002)  # RoomJoinReq
def h_join_room(c, r):
    number = r.i32()
    unk = r.i32()
    log("Join room %d (unk %d)" % (number, unk))
    if c.channel:
        rm = None
        for x in c.channel.get_rooms():
            if x.id == number:
                rm = x
        c.room = rm
    w = W()
    w.i32(0).u8(0).u8(0).i32(0).cstr("name").i32(0).i32(0)
    w.u8(0).u8(0).i32(0).u8(0).u8(0).u8(0).cstr("name 3").i32(0).i32(0)
    c.send(3003, w.bytes())


@handler(3005)  # RoomLeaveReq - back button in the room (also the 2nd "back" in a song)
def h_room_leave(c, r):
    # 2007 client reads i32 result (0 = OK) + i32, then clears the room and
    # returns to the lobby. (Do NOT also send 2007 - that crashed the client.)
    room = c.room
    log("Leave room %s" % (room.id if room else "-"))
    if room and c.channel:
        c.channel.remove_room(room)
    c.room = None
    c.send(3006, W().i32(0).i32(0).bytes())
    # The lobby keeps the room in its list (it was announced with 2005).
    # Tell it the room is gone once the client is back in the lobby - it
    # asks for its profile (2000) right after - with 2007 (i32 room id).
    if room:
        c.removed_rooms = getattr(c, "removed_rooms", []) + [room.id]


@handler(3065)  # quit the song early (back button during play)
def h_quit_song(c, r):
    # 3066: i32 result, i32 count, count x i32; result 0 = client goes
    # straight back to the room, as in the original game.
    if c.room:
        c.room.status = 1
    log("Quit song")
    c.send(3066, W().i32(0).i32(0).bytes())


@handler(3018)  # select stage/map (payload = MapID, e.g. 1029 from Favorite.ini)
def h_select_map(c, r):
    map_id = r.i32()
    log("Select map %d" % map_id)
    c.send(3019, W().i32(0).i32(map_id).bytes())


@handler(3011)  # RoomChatReq
def h_room_chat(c, r):
    msg = r.cstr()
    log("Room chat: %s" % msg)
    c.send(3012, W().cstr(c.character.name if c.character else "").cstr(msg).bytes())


@handler(3016)  # RoomSelectSongReq
def h_select_song(c, r):
    song = r.i32()
    diff = r.u8()
    log("Select song %d difficulty %d" % (song, diff))
    if c.room:
        c.room.song_id, c.room.difficulty = song, diff
    # 2007 client reads: i32 result (0 = OK), i32 song id, u8 difficulty
    c.send(3017, W().i32(0).i32(song).u8(diff).bytes())


@handler(3032)  # RoomStartSongReq
def h_start_song(c, r):
    log("Start song")
    if c.room:
        c.room.status = 2
    # 2007 client reads i32 result + an 84-byte chart unlock block
    blk = None
    if c.room and c.room.song_id:
        name = "bafm%d%s.bfn" % (c.room.song_id, BFN_SUFFIX.get(c.room.key, ""))
        blk = bfn_unlock_block(os.path.join(Settings.music_dir, name), c.room.song_id)
    c.send(3033, W().i32(0).raw(blk or bytes(84)).bytes())


@handler(3039)  # RoomGameLoadingReq (client finished loading)
def h_loading(c, r):
    # 3040 = "player in slot N finished loading" (client marks the slot as
    # ready; without it the song ends instantly). We are always slot 0.
    c.send(3040, W().u8(0).bytes())
    # 3041 = start playing. The client does  elapsed = timeGetTime() - value
    # and uses that to sync the song, so the value must be the *client's*
    # clock. Server and game run on the same PC, so we read the same clock.
    t = (client_clock() + Settings.start_offset) & 0xFFFFFFFF
    log("Start time sent: %d (Windows timeGetTime)" % t)
    c.send(3041, W().u32(t).u32(0).bytes())


@handler(3034)  # in-game score/state update sent during play - no reply needed
def h_ingame(c, r):
    # 24 bytes: u16 max combo, u16 combo, u16 max fever, u16 fever,
    # u32 score, u16 hp, u16 ?, u16 perfect, u16 ?, u16 ?, u16 miss
    d = r.d[r.p:]
    if len(d) >= 24:
        c.last_play = struct.unpack_from("<HHHHIHHHHHH", d, 0)


@handler(1044)  # sent when leaving the game (profile/settings save) - no reply
def h_1044(c, r):
    pass


@handler(3036)  # song finished - client sends its own result
def h_song_end(c, r, trial=False):
    # 3036 layout (26 bytes), from the client's sender at 0x49ebf4:
    #   u16 cool, u16 good, u16 bad, u16 miss, u16 max combo,
    #   u16 fever level at end, u16 max fever level, u32 score,
    #   u16 hp, u16 perfect, u32 accuracy %
    # (on a game over the client sends zeros except the miss count)
    cool = r.u16(); good = r.u16(); bad = r.u16(); miss = r.u16()
    combo = r.u16(); fever_end = r.u16(); fever = r.u16()
    score = r.u32(); hp = r.u16(); perfect = r.u16(); acc = r.u32()
    log("Song end: perfect %d cool %d good %d bad %d miss %d max combo %d "
        "max fever %d score %d hp %d acc %d%%"
        % (perfect, cool, good, bad, miss, combo, fever, score, hp, acc))
    if c.room:
        c.room.status = 1
    if not Settings.send_song_end:
        return
    if trial:
        send_trial_result(c, cool, good, bad, miss, combo, fever, hp, acc)
    c.send(3037, b"\x00")
    g = 0               # G / M are fixed at their starting amount, so no G reward
    exp = score // 2000
    # 3038 layout as the client reads it (0x430180):
    #   i32 n + n*i32, i32 player count, then per player:
    #   u8 slot, u16 cool, u16 good, u16 bad, u16 miss, u16 max combo,
    #   u16 max fever, u32 score, u16 hp, u16 perfect, u32 accuracy,
    #   u16, u32, i32 G, u32 EXP, u8 bonus flag (1 = two doubles follow),
    #   u8, i32 play minutes
    w = W()
    w.i32(0)            # no extra ints
    w.i32(1)            # one player
    w.u8(0)             # slot
    w.u16(cool).u16(good).u16(bad).u16(miss)
    w.u16(combo).u16(fever)
    w.u32(score)
    w.u16(hp)
    w.u16(perfect)
    w.u32(acc)
    w.u16(0).u32(0)
    w.i32(g).u32(exp)
    w.u8(0)             # no bonus doubles
    w.u8(0).i32(0)
    c.send(3038, w.bytes())


@handler(3069)  # Game Trial song finished - same 26 bytes as 3036
def h_trial_song_end(c, r):
    h_song_end(c, r, trial=True)


def trial_passed(level, cool, good, bad, miss, combo, fever, hp, acc):
    """Mission conditions from MISSIONINFO.XML (level = mission 1-30).
    "Completion" is the accuracy % the client reports; full HP is 1000."""
    clear = hp > 0
    mb = miss + bad
    full = hp >= 1000
    allc = miss == 0 and bad == 0
    rules = {
        1: True, 2: acc > 70, 3: acc > 90,
        4: combo >= 100, 5: combo >= 150, 6: combo >= 200,
        7: acc > 110, 8: acc > 120, 9: acc > 130,
        10: full and mb <= 4, 11: full and mb <= 3, 12: full and mb <= 2,
        13: acc > 130, 14: acc > 135, 15: acc > 140,
        16: acc > 140 and mb <= 4, 17: acc > 145 and mb <= 3,
        18: acc > 150 and mb <= 2, 19: acc > 150 and mb <= 2,
        20: acc > 155 and mb <= 1, 21: acc > 160 and allc,
        22: acc > 170, 23: acc < 60, 24: fever == 0,
        25: acc > 155 and allc, 26: acc > 165 and allc, 27: acc > 175 and allc,
        28: acc > 180, 29: acc == 100, 30: acc > 180 and allc,
    }
    return clear and rules.get(level, True)


def send_trial_result(c, cool, good, bad, miss, combo, fever, hp, acc):
    # 3052 (gameplay scene 0x49C24C): i32 0, u8 0 = mission passed / 1 =
    # failed, and when passed i32 = missions cleared so far (client 65BCE0h;
    # the next mission is that + 1, at most 30).
    ch = c.character or Character("player", "Player")
    level = ch.trial_cleared + 1
    ok = trial_passed(level, cool, good, bad, miss, combo, fever, hp, acc)
    log("Game Trial mission %d: %s" % (level, "passed" if ok else "failed"))
    w = W().i32(0).u8(0 if ok else 1)
    if ok:
        ch.trial_cleared = min(30, ch.trial_cleared + 1)
        w.i32(ch.trial_cleared)
        save_progress(ch)
    c.send(3052, w.bytes())


@handler(8002)  # ShopBuyItemReq
def h_shop_buy(c, r):
    item = r.i32()
    log("Buy shop item %d" % item)
    c.send(8003, W().i32(0).bytes())   # 0 = bought
    # 2030 MoneyUpdate: i32 G, i32 M - keep both at the fixed amount
    ch = c.character or Character("player", "Player")
    c.send(2030, W().i32(ch.g_coins).i32(ch.m_coins).bytes())


def send_room_status(c, room):
    # 2020 RoomStatusRes, as the client reads it (0x432610):
    #   i32 room id, i32 status (1 wait / 2 playing), u8 team mode,
    #   u8 key mode (0 = 7-key, 1 = mouse, 2 = 5-key), u8 spectators allowed
    # For the player's own room the client takes the key mode from here.
    w = W().i32(room.id).i32(room.status)
    w.u8(room.team).u8(room.key).u8(1 if room.allow_spectators else 0)
    c.send(2020, w.bytes())


KEY_NAMES = {0: "7-key", 1: "mouse", 2: "5-key"}


# --- Game Trial ------------------------------------------------------------
_CHARTS = None


def load_charts():
    """(song id, file suffix, (level easy, normal, hard)) for every chart in
    music\\BfnList.dat whose .bfn file exists. Records are 0x2F0 bytes after
    a u16 count: +0 file name, +1C4h song id, +1D8h three u16 levels."""
    global _CHARTS
    if _CHARTS is not None:
        return _CHARTS
    _CHARTS = []
    try:
        d = open(os.path.join(Settings.music_dir, "BfnList.dat"), "rb").read()
        n = struct.unpack_from("<H", d, 0)[0]
        for i in range(n):
            rec = d[2 + i * 0x2F0:2 + (i + 1) * 0x2F0]
            if len(rec) < 0x2F0:
                break
            fn = rec[:32].split(b"\0")[0].decode("latin-1")
            m = re.match(r"bafm(\d+)([a-z]?)\.bn$", fn, re.I)
            if not m:
                continue
            bfn = os.path.join(Settings.music_dir, fn[:-3] + ".bfn")
            if not os.path.exists(bfn):
                continue
            levels = struct.unpack_from("<3H", rec, 0x1D8)
            _CHARTS.append((int(m.group(1)), m.group(2).lower(), levels))
    except (OSError, struct.error) as ex:
        log("Could not read BfnList.dat: %r" % ex)
    log("Game Trial: %d charts available" % len(_CHARTS))
    return _CHARTS


@handler(3050)  # Game Trial: start mission (after the trial room is created)
def h_trial_start(c, r):
    # payload: i32 room id, u8 1 = "Trial" button / 2 = "Battle" button.
    # The server picks the song: a chart for the room's key mode whose level
    # is in the mission's note level range (MISSIONINFO.XML, 1-3 for the first
    # missions). Reply 3051: i32 0, i32 room id, i32 song id, u8 difficulty;
    # the client then asks to start the song (3032) as in a normal room.
    room_id = r.i32()
    kind = r.u8()
    ch = c.character or Character("player", "Player")
    # missions come in threes with the same note level range: 1-3, 4-6, ...
    lo = (ch.trial_cleared // 3) * 3 + 1
    hi = lo + 2
    suffix = BFN_SUFFIX.get(c.room.key if c.room else 0, "")
    picks = [(sid, diff) for sid, suf, levels in load_charts() if suf == suffix
             for diff, lv in enumerate(levels) if lo <= lv <= hi]
    if not picks or c.room is None:
        log("Game Trial: no song found for levels %d-%d" % (lo, hi))
        c.send(3051, W().i32(1).bytes())
        return
    song, diff = random.choice(picks)
    c.room.song_id, c.room.difficulty = song, diff
    log("Game Trial (%s): song %d difficulty %d"
        % ("battle" if kind == 2 else "trial", song, diff))
    c.send(3051, W().i32(0).i32(c.room.id).i32(song).u8(diff).bytes())


@handler(3075)  # RoomSelectModeReq - change key mode (7-key / 5-key / mouse)
def h_select_mode(c, r):
    key = r.u8()
    log("Change key mode to %d (%s)" % (key, KEY_NAMES.get(key, "?")))
    if key not in KEY_NAMES:
        c.send(3076, W().i32(1).bytes())
        return
    # 3076 (0x42e6e0): i32 result, then u8 key mode if result == 0
    c.send(3076, W().i32(0).u8(key).bytes())
    if c.room:
        c.room.key = key
        send_room_status(c, c.room)


# Requests the Arrowgene server deliberately left without an answer
for _pid in (3000, 3008, 3028, 3053, 11000, 11005, 11010):
    HANDLERS.setdefault(_pid, lambda c, r: None)


# --------------------------------------------------------------------------
# Network loop
# --------------------------------------------------------------------------
def serve_client(sock, addr):
    c = Client(sock, addr)
    log("Client connected %s" % c.addr)
    try:
        while True:
            data = sock.recv(65536)
            if not data:
                break
            for pid, payload in c.feed(data):
                log("C->S %s %d bytes" % (pname(pid), len(payload)))
                if VERBOSE and payload:
                    log("\n" + hexdump(payload))
                fn = HANDLERS.get(pid)
                if fn is None:
                    log("UNHANDLED %s - no reply sent" % pname(pid))
                    continue
                try:
                    fn(c, R(payload))
                except Exception as ex:  # keep the connection alive
                    log("Handler error for %s: %r" % (pname(pid), ex))
    except (ConnectionResetError, ConnectionAbortedError, OSError) as ex:
        log("Connection error %s: %r" % (c.addr, ex))
    finally:
        if c.room and c.channel:
            c.channel.remove_room(c.room)
        try:
            sock.close()
        except OSError:
            pass
        log("Client disconnected %s" % c.addr)


def main():
    global _log_file, VERBOSE
    ap = argparse.ArgumentParser(description="Burst A Fever offline server")
    ap.add_argument("--port", type=int, default=3232)
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--name", default=None, help="nickname to use (default: login account)")
    ap.add_argument("--male", action="store_true", help="male character (default female)")
    ap.add_argument("--quiet", action="store_true", help="do not hex-dump packets")
    ap.add_argument("--no-song-end", action="store_true", help="don't answer the song-end packet (3036)")
    ap.add_argument("--room-leave", action="store_true", help="answer 3005 like the old 2006 emulator (crashes 2007 client)")
    ap.add_argument("--start-offset", type=int, default=0,
                    help="ms added to the start time in packet 3041 (try e.g. 500 or -500)")
    ap.add_argument("--music", default=None, help="music folder (default: music next to this script)")
    ap.add_argument("--crc-raw", action="store_true", help="checksum the raw .bfn instead of the XOR'd one")
    ap.add_argument("--selftest", action="store_true", help=argparse.SUPPRESS)
    a = ap.parse_args()

    if a.selftest:
        return selftest()

    Settings.port = a.port
    Settings.name = a.name
    Settings.gender = 1 if a.male else 0
    Settings.send_song_end = not a.no_song_end
    Settings.send_room_leave = a.room_leave
    Settings.start_offset = a.start_offset
    VERBOSE = not a.quiet
    Settings.crc_of_xored = not a.crc_raw

    here = os.path.dirname(os.path.abspath(sys.argv[0]))
    Settings.music_dir = a.music or os.path.join(here, "music")
    _log_file = open(os.path.join(here, "baf_server.log"), "a", encoding="utf-8")

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
        # Windows: refuse to share the port with an older server still running
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
    else:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        srv.bind((a.bind, a.port))
    except OSError as ex:
        log("Cannot listen on port %d: %s" % (a.port, ex))
        log("Another server is already running - close its window and try again.")
        return 1
    srv.listen(8)
    log("=" * 60)
    log("Server version %s" % VERSION)
    log("Burst A Fever offline server listening on %s:%d" % (a.bind, a.port))
    log("Start the game with:  baf.bin 1 127.0.0.1 o2jam/patch 127.0.0.1:15000 127.0.0.1 %d offline" % a.port)
    log("Press Ctrl+C to stop.")
    try:
        while True:
            s, addr = srv.accept()
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            threading.Thread(target=serve_client, args=(s, addr), daemon=True).start()
    except KeyboardInterrupt:
        log("Stopping.")
    finally:
        srv.close()
    return 0


def selftest():
    """Build a fake client packet the way the client does and parse it back."""
    import random
    # DES known-answer test (FIPS 81 / classic vector)
    k = bytes.fromhex("133457799BBCDFF1")
    assert des_cbc_encrypt(bytes.fromhex("0123456789ABCDEF"), k, b"\0" * 8).hex() == "85e813540f0ab405"
    xor = StatefulXor(KEY_PACKET)
    stream = b""
    msgs = [(1011, b""), (1000, b"acc\0pw\0pin\0"), (2012, "你好".encode(ENC) + b"\0")]
    for pid, payload in msgs:
        body = struct.pack("<H", pid) + payload
        padded = body + b"\x4D" * ((8 - len(body) % 8) % 8)
        pw = bytes(random.getrandbits(8) for _ in range(16))
        key, iv = derive_key(pw)
        enc = des_cbc_encrypt(padded, key, iv)
        inner = pw + enc[-8:] + struct.pack("<II", len(body), len(enc)) + enc
        stream += struct.pack("<H", len(inner) + 2) + xor.apply(inner)
    c = Client.__new__(Client)
    c.xor = StatefulXor(KEY_PACKET); c.buf = b""; c.addr = "test"
    out = []
    for i in range(0, len(stream), 7):           # feed in small pieces
        out += c.feed(stream[i:i + 7])
    assert out == msgs, out
    print("selftest OK:", [pname(p) for p, _ in out])
    return 0


if __name__ == "__main__":
    sys.exit(main())
