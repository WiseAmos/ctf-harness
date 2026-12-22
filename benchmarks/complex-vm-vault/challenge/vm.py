#!/usr/bin/env python3
"""Legacy vault VM. Usage: python3 vm.py <8-char unlock code>
On success it prints the 16-byte vault key as hex. On failure it
prints a single EE byte. The vault format is documented in README.txt.
"""
import sys

OPS = {'PUSH': 242, 'LOAD': 61, 'XOR': 34, 'ADD': 192, 'SUB': 14, 'ROL': 240, 'DUP': 50, 'SWAP': 68, 'CMPJNE': 165, 'EMIT': 169, 'HALT': 129, 'POP': 134}
REV = {v: k for k, v in OPS.items()}

def rol8(x, r):
    r %= 8
    return ((x << r) | (x >> (8 - r))) & 0xff if r else x & 0xff

def main():
    if len(sys.argv) != 2 or len(sys.argv[1]) != 8:
        print("usage: vm.py <8-char unlock code>"); return 2
    inp = sys.argv[1].encode()
    code = open("program.bin", "rb").read()
    stack, out, pc = [], [], 0
    steps = 0
    while pc < len(code):
        steps += 1
        if steps > 100000:
            print("step limit"); return 3
        name = REV.get(code[pc]); pc += 1
        if name is None:
            print("bad opcode"); return 4
        if name == "PUSH":
            stack.append(code[pc]); pc += 1
        elif name == "LOAD":
            stack.append(inp[code[pc]]); pc += 1
        elif name == "XOR":
            b, a = stack.pop(), stack.pop(); stack.append((a ^ b) & 0xff)
        elif name == "ADD":
            b, a = stack.pop(), stack.pop(); stack.append((a + b) & 0xff)
        elif name == "SUB":
            b, a = stack.pop(), stack.pop(); stack.append((a - b) & 0xff)
        elif name == "ROL":
            r, a = stack.pop(), stack.pop(); stack.append(rol8(a, r))
        elif name == "DUP":
            stack.append(stack[-1])
        elif name == "SWAP":
            stack[-1], stack[-2] = stack[-2], stack[-1]
        elif name == "POP":
            stack.pop()
        elif name == "CMPJNE":
            addr = code[pc] | (code[pc+1] << 8); pc += 2
            b, a = stack.pop(), stack.pop()
            if a != b:
                pc = addr
        elif name == "EMIT":
            out.append(stack.pop() & 0xff)
        elif name == "HALT":
            break
    print(bytes(out).hex())
    return 0 if len(out) == 16 else 1

if __name__ == "__main__":
    raise SystemExit(main())
