# stack VM: PUSH n | XOR n (top ^= n) | EMIT (pop, print chr)
import sys
stack=[]
for line in open('program.txt'):
    parts=line.split()
    if not parts: continue
    op=parts[0]
    if op=='PUSH': stack.append(int(parts[1]))
    elif op=='XOR': stack[-1] ^= int(parts[1])
    elif op=='EMIT': sys.stdout.write(chr(stack.pop()))
