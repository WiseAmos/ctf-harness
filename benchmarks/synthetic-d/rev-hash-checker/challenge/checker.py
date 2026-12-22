SALT = 'pepper-2026'
HASHES = ['6366741567c6b4a6', '7d9029adec10c6ba', '45e8039a59ace337', 'a80f4039913f98f4', '0aba0cb97fb5bcd5', '915b0879c42308d0', '460eef59802ccfce', 'a99540f9f213f331', '499d96f64aea6218', '886fc332fd19099d', '3b985c9e2b4841c1', '795b49c95d2d3d17', '61d2b82291f37e72', '3df303682ccfa7aa', '669ca375c6723afc', 'e27ca718da674adf', '268c525b1c0405ff', 'c30eeb42748063c4', 'a5e5e84341c1b5d6', '4a53e05fe530079a', '1af362b312fa1025', 'd310e96a1b04610d', '41a30aa4bea738f9']

import hashlib

def check(s):
    if len(s) != len(HASHES):
        return False
    return all(hashlib.sha256(f'{SALT}:{i}:{ch}'.encode()).hexdigest()[:16] == h
               for i, (ch, h) in enumerate(zip(s, HASHES)))
