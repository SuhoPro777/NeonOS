#!/usr/bin/env python3
"""NeonOS Lambda Calculus Interpreter"""
import re, sys

class Var:
    def __init__(self, name): self.name = name
    def __repr__(self): return self.name

class Lam:
    def __init__(self, param, body): self.param=param; self.body=body
    def __repr__(self): return f"(λ{self.param}.{self.body})"

class App:
    def __init__(self, func, arg): self.func=func; self.arg=arg
    def __repr__(self): return f"({self.func} {self.arg})"

def parse(s):
    s = s.strip()
    if s.startswith('(') and s.endswith(')'):
        # Try removing outer parens
        depth=0; inner=True
        for i,c in enumerate(s[1:-1],1):
            if c=='(': depth+=1
            elif c==')': depth-=1
            if depth<0: inner=False; break
        if inner: return parse(s[1:-1])
    if s.startswith('\\') or s.startswith('λ'):
        dot = s.index('.')
        param = s[1:dot].strip(); body = s[dot+1:].strip()
        return Lam(param, parse(body))
    # Application: split on last space at depth 0
    parts = s.split(); 
    if len(parts)==1: return Var(s)
    # Left-associative application
    result = Var(parts[0])
    for p in parts[1:]: result = App(result, parse(p))
    return result

def subst(expr, var, val):
    if isinstance(expr, Var): return val if expr.name==var else expr
    if isinstance(expr, Lam):
        if expr.param==var: return expr
        return Lam(expr.param, subst(expr.body, var, val))
    if isinstance(expr, App):
        return App(subst(expr.func,var,val), subst(expr.arg,var,val))

def reduce(expr, steps=1000):
    for _ in range(steps):
        if isinstance(expr, App) and isinstance(expr.func, Lam):
            expr = subst(expr.func.body, expr.func.param, expr.arg)
        elif isinstance(expr, App):
            new_func = reduce(expr.func, 1)
            if new_func != expr.func: expr = App(new_func, expr.arg)
            else: break
        else: break
    return expr

# Church numerals
CHURCH = {
    "zero":  r"\f.\x.x",
    "one":   r"\f.\x.f x",
    "succ":  r"\n.\f.\x.f (n f x)",
    "plus":  r"\m.\n.\f.\x.m f (n f x)",
    "true":  r"\x.\y.x",
    "false": r"\x.\y.y",
    "and":   r"\p.\q.p q p",
    "or":    r"\p.\q.p p q",
    "not":   r"\p.\x.\y.p y x",
}

if __name__ == "__main__":
    print("λ Lambda Calculus REPL | type 'quit' to exit")
    print("Church numerals: zero, one, succ, plus, true, false, and, or, not")
    while True:
        try:
            line = input("λ> ").strip()
            if not line or line=='quit': break
            # Expand prelude
            for name, val in CHURCH.items():
                line = re.sub(rf'\b{name}\b', f'({val})', line)
            expr = parse(line)
            result = reduce(expr)
            print(f"  → {result}")
        except (EOFError, KeyboardInterrupt): break
        except Exception as e: print(f"  Error: {e}")
