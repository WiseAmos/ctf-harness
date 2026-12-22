def check(s):
    if len(s) != 23: return False
    if (ord(s[0]) * 3 + 35) % 251 != 236: return False
    if (ord(s[1]) * 9 + 46) % 251 != 49: return False
    if (ord(s[2]) * 5 + 46) % 251 != 145: return False
    if (ord(s[3]) * 8 + 8) % 251 != 239: return False
    if (ord(s[4]) * 4 + 46) % 251 != 0: return False
    if (ord(s[5]) * 2 + 16) % 251 != 218: return False
    if (ord(s[6]) * 3 + 44) % 251 != 147: return False
    if (ord(s[7]) * 5 + 3) % 251 != 227: return False
    if (ord(s[8]) * 9 + 15) % 251 != 135: return False
    if (ord(s[9]) * 6 + 42) % 251 != 224: return False
    if (ord(s[10]) * 7 + 17) % 251 != 250: return False
    if (ord(s[11]) * 3 + 32) % 251 != 129: return False
    if (ord(s[12]) * 4 + 0) % 251 != 165: return False
    if (ord(s[13]) * 4 + 7) % 251 != 136: return False
    if (ord(s[14]) * 6 + 38) % 251 != 111: return False
    if (ord(s[15]) * 3 + 47) % 251 != 203: return False
    if (ord(s[16]) * 4 + 12) % 251 != 149: return False
    if (ord(s[17]) * 2 + 5) % 251 != 103: return False
    if (ord(s[18]) * 8 + 24) % 251 != 205: return False
    if (ord(s[19]) * 3 + 4) % 251 != 44: return False
    if (ord(s[20]) * 3 + 22) % 251 != 184: return False
    if (ord(s[21]) * 5 + 3) % 251 != 32: return False
    if (ord(s[22]) * 4 + 36) % 251 != 34: return False
    return True

if __name__ == '__main__':
    import sys
    print('correct' if check(sys.argv[1]) else 'wrong')
