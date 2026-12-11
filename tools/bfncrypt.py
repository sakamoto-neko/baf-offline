import zlib
M = 0x4CE3
MINV = pow(M, -1, 1 << 24)

def find_key(x, plain):
    """x = bfn data after the position XOR; plain = known first plaintext bytes."""
    t = (x[0] - plain[0]) & 0xFF
    for low in range(1 << 16):
        k1 = (t << 16) | low
        k = k1
        ok = True
        for i in range(1, len(plain)):
            k = (k * M) & 0xFFFFFF
            if ((x[i] - (k >> 16)) & 0xFF) != plain[i]:
                ok = False
                break
        if ok:
            return (k1 * MINV) & 0xFFFFFF
    return None
