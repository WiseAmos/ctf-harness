STATES = [372, 649, 249, 863, 946, 529, 544, 31, 65, 116, 724, 607, 979, 546, 72, 340, 623, 470, 661, 608, 951, 665, 773, 160]

def check(s):
    if len(s) != len(STATES): return False
    state = 42
    for i, c in enumerate(s):
        state = (state * 31 + ord(c)) % 997
        if state != STATES[i]: return False
    return True

if __name__ == '__main__':
    import sys
    print('ok' if check(sys.argv[1]) else 'no')
