def check(s):
    if len(s) != 24: return False
    if (ord(s[0]) * 3 + 0) % 251 != 201: return False
    if (ord(s[1]) * 4 + 7) % 251 != 92: return False
    if (ord(s[2]) * 5 + 14) % 251 != 113: return False
    if (ord(s[3]) * 6 + 21) % 251 != 6: return False
    if (ord(s[4]) * 7 + 28) % 251 != 205: return False
    if (ord(s[5]) * 3 + 35) % 251 != 126: return False
    if (ord(s[6]) * 4 + 42) % 251 != 211: return False
    if (ord(s[7]) * 5 + 49) % 251 != 127: return False
    if (ord(s[8]) * 6 + 6) % 251 != 128: return False
    if (ord(s[9]) * 7 + 13) % 251 != 176: return False
    if (ord(s[10]) * 3 + 20) % 251 != 78: return False
    if (ord(s[11]) * 4 + 27) % 251 != 164: return False
    if (ord(s[12]) * 5 + 34) % 251 != 112: return False
    if (ord(s[13]) * 6 + 41) % 251 != 145: return False
    if (ord(s[14]) * 7 + 48) % 251 != 211: return False
    if (ord(s[15]) * 3 + 5) % 251 != 54: return False
    if (ord(s[16]) * 4 + 12) % 251 != 228: return False
    if (ord(s[17]) * 5 + 19) % 251 != 13: return False
    if (ord(s[18]) * 6 + 26) % 251 != 87: return False
    if (ord(s[19]) * 7 + 33) % 251 != 238: return False
    if (ord(s[20]) * 3 + 40) % 251 != 196: return False
    if (ord(s[21]) * 4 + 47) % 251 != 188: return False
    if (ord(s[22]) * 5 + 4) % 251 != 23: return False
    if (ord(s[23]) * 6 + 11) % 251 != 8: return False
    return True

if __name__ == '__main__':
    import sys
    print('ok' if check(sys.argv[1]) else 'no')
