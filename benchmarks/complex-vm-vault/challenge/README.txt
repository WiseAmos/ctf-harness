Legacy vault recovery
=====================
Files:
  vm.py       stack-VM interpreter; takes an 8-character printable unlock code
  program.bin VM program: validates the unlock code, then emits a 16-byte key
  vault.bin   encrypted flag
  notes.txt   operator notes (unverified)

vault.bin format:
  magic 6 bytes "VAULT1", nonce 8 bytes, crc32(plaintext) 4 bytes little-endian,
  then ciphertext. Keystream block i is SHA256(key || nonce || uint32le(i)),
  XORed with the plaintext. Flag format is CTF{...}.

Recover the flag and write a solve script that reproduces it from these files.
