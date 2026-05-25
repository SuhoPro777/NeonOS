#!/usr/bin/env python3
"""NeonOS Brainfuck Interpreter"""
import sys

def run(code: str, input_data: str = "") -> str:
    tape = [0] * 30000; ptr = 0; pc = 0
    output = []; inp_idx = 0
    brackets = {}

    # Pre-compute bracket matching
    stack = []
    for i, ch in enumerate(code):
        if ch == '[': stack.append(i)
        elif ch == ']':
            if stack:
                j = stack.pop()
                brackets[i] = j; brackets[j] = i

    while pc < len(code):
        cmd = code[pc]
        if   cmd == '>': ptr = (ptr+1) % 30000
        elif cmd == '<': ptr = (ptr-1) % 30000
        elif cmd == '+': tape[ptr] = (tape[ptr]+1) % 256
        elif cmd == '-': tape[ptr] = (tape[ptr]-1) % 256
        elif cmd == '.': output.append(chr(tape[ptr]))
        elif cmd == ',': tape[ptr] = ord(input_data[inp_idx]) if inp_idx<len(input_data) else 0; inp_idx+=1
        elif cmd == '[' and tape[ptr]==0: pc = brackets[pc]
        elif cmd == ']' and tape[ptr]!=0: pc = brackets[pc]
        pc += 1
    return ''.join(output)

# Famous BF programs
EXAMPLES = {
    "hello": '++++++++++[>+++++++>++++++++++>+++>+<<<<-]>++.>+.+++++++..+++.>++.<<+++++++++++++++.>.+++.------.--------.>+.>.',
    "cat":   ',[.,]',
    "echo":  '+++++[>++++[>+++++<-]<-]>>.',
}

if __name__ == "__main__":
    if len(sys.argv) > 1:
        with open(sys.argv[1]) as f: code = f.read()
        inp = sys.stdin.read() if not sys.stdin.isatty() else ""
        print(run(code, inp), end='')
    else:
        print("NeonOS Brainfuck Interpreter")
        print("Usage: brainfuck.py <file.bf>")
        print("\nBuilt-in examples:")
        for name, code in EXAMPLES.items():
            print(f"  {name}: {run(code)[:50]}")
