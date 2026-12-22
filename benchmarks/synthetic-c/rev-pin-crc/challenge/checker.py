import zlib
DATA = [107, 89, 96, 100, 68, 64, 108, 100, 119, 84, 26, 34, 35, 51, 120, 1, 108, 68, 97, 237, 149, 228]
CRC = 609132892

def check(s, pin):
    if len(s) != len(DATA): return False
    if zlib.crc32((s + str(pin)).encode()) != CRC: return False
    return all(ord(c) ^ ((pin >> (8 * (i % 2))) & 0xFF) ^ (i * 7 & 0xFF) == DATA[i]
               for i, c in enumerate(s))

if __name__ == '__main__':
    import sys
    print('ok' if check(sys.argv[1], int(sys.argv[2])) else 'no')
