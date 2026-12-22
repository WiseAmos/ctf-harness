DATA = [25, 51, 50, 250, 252, 244, 196, 217, 171, 161, 187, 182, 157, 102, 105, 66, 79, 15, 115, 100, 107, 95, 27, 231, 239]

def check(s):
    if len(s) != len(DATA): return False
    return all(ord(c) ^ ((0x5A + i*13) & 0xFF) == DATA[i] for i, c in enumerate(s))

if __name__ == '__main__':
    import sys
    print('ok' if check(sys.argv[1]) else 'no')
