#!/usr/bin/env python3
"""
NeonOS WordGen - Smart Wordlist Generator
Generate targeted wordlists from user-supplied keywords using:
leet-speak, case mutations, years, special chars, combinations
"""

import argparse
import itertools
import sys
import os
from typing import List, Set, Generator
from datetime import datetime

VERSION = "1.1.0"
BANNER = f"""
\033[38;5;220m ██╗    ██╗ ██████╗ ██████╗ ██████╗  ██████╗ ███████╗███╗  ██╗
\033[38;5;214m ██║    ██║██╔═══██╗██╔══██╗██╔══██╗██╔════╝ ██╔════╝████╗ ██║
\033[38;5;208m ██║ █╗ ██║██║   ██║██████╔╝██║  ██║██║  ███╗█████╗  ██╔██╗██║
\033[38;5;202m ██║███╗██║██║   ██║██╔══██╗██║  ██║██║   ██║██╔══╝  ██║╚████║
\033[38;5;196m ╚███╔███╔╝╚██████╔╝██║  ██║██████╔╝╚██████╔╝███████╗██║ ╚███║
\033[38;5;160m  ╚══╝╚══╝  ╚═════╝ ╚═╝  ╚═╝╚═════╝  ╚═════╝ ╚══════╝╚═╝  ╚══╝\033[0m
\033[38;5;244m              NeonOS WordGen v{VERSION} | Smart Wordlist Generator\033[0m
"""

LEET_MAP = {
    'a': ['a', '@', '4'],
    'e': ['e', '3'],
    'i': ['i', '1', '!'],
    'o': ['o', '0'],
    's': ['s', '$', '5'],
    't': ['t', '7'],
    'l': ['l', '1'],
    'g': ['g', '9'],
    'b': ['b', '8'],
    'z': ['z', '2'],
}

COMMON_SUFFIXES = [
    "", "1", "12", "123", "1234", "12345", "123456",
    "!", "!!", "@", "#", ".", "_",
    "2020", "2021", "2022", "2023", "2024", "2025",
    "01", "007", "69", "99", "00",
    "pw", "pass", "password", "admin",
]

COMMON_PREFIXES = [
    "", "!", "@", "1", "123", "the", "my",
]

class WordGen:
    def __init__(self, keywords: List[str], min_len: int, max_len: int,
                 leet: bool, case: bool, combos: bool, suffixes: bool,
                 custom_suffixes: List[str], output_file: str):
        self.keywords       = keywords
        self.min_len        = min_len
        self.max_len        = max_len
        self.leet           = leet
        self.case           = case
        self.combos         = combos
        self.suffixes       = suffixes
        self.custom_suffixes = custom_suffixes
        self.output_file    = output_file
        self.seen: Set[str] = set()
        self.count          = 0

    def _emit(self, word: str, fh):
        if self.min_len <= len(word) <= self.max_len:
            if word not in self.seen:
                self.seen.add(word)
                fh.write(word + "\n")
                self.count += 1

    def _case_mutations(self, word: str) -> List[str]:
        variants = {word, word.lower(), word.upper(), word.capitalize()}
        # Title case each segment
        variants.add(word.title())
        # camelCase from multiple words
        parts = word.split()
        if len(parts) > 1:
            variants.add(parts[0].lower() + "".join(p.capitalize() for p in parts[1:]))
        return list(variants)

    def _leet_variants(self, word: str) -> Generator[str, None, None]:
        """Generate leet-speak variants (limited to avoid exponential explosion)."""
        word = word.lower()
        # Build replacement options per character
        options = []
        for ch in word:
            options.append(LEET_MAP.get(ch, [ch]))
        # Limit combinations: max 64
        total = 1
        for o in options:
            total *= len(o)
        if total > 64:
            # Only apply single substitutions
            for i, ch in enumerate(word):
                for sub in LEET_MAP.get(ch, []):
                    if sub != ch:
                        yield word[:i] + sub + word[i+1:]
        else:
            for combo in itertools.product(*options):
                yield "".join(combo)

    def _suffix_variants(self, word: str) -> List[str]:
        suffixes = COMMON_SUFFIXES + self.custom_suffixes
        variants = []
        for pre in COMMON_PREFIXES[:5]:   # keep it manageable
            for suf in suffixes:
                variants.append(pre + word + suf)
        return variants

    def generate(self):
        out = open(self.output_file, "w") if self.output_file else sys.stdout

        try:
            base_words: List[str] = []

            for kw in self.keywords:
                base_words.append(kw)
                base_words.append(kw.replace(" ", ""))
                base_words.append(kw.replace(" ", "_"))
                base_words.append(kw.replace(" ", "-"))
                base_words.append(kw.replace(" ", "."))

            # Case mutations
            if self.case:
                extra = []
                for w in list(base_words):
                    extra.extend(self._case_mutations(w))
                base_words = list(set(base_words + extra))

            # Leet-speak
            if self.leet:
                extra = []
                for w in list(base_words):
                    extra.extend(self._leet_variants(w))
                base_words = list(set(base_words + extra))

            # Keyword combinations (pairs)
            if self.combos and len(self.keywords) > 1:
                for a, b in itertools.permutations(self.keywords, 2):
                    base_words.append(a + b)
                    base_words.append(a + "_" + b)
                    base_words.append(a + b.capitalize())

            # Suffix / prefix variants
            if self.suffixes:
                extra = []
                for w in list(base_words):
                    extra.extend(self._suffix_variants(w))
                base_words.extend(extra)

            # Emit all unique words within length bounds
            for word in base_words:
                self._emit(word, out)

            if self.output_file:
                print(f"\033[38;5;82m[✓] Generated {self.count:,} words → {self.output_file}\033[0m",
                      file=sys.stderr)

        finally:
            if self.output_file:
                out.close()

def main():
    print(BANNER, file=sys.stderr)
    ap = argparse.ArgumentParser(description="NeonOS Smart Wordlist Generator")
    ap.add_argument("keywords", nargs="+", help="Base keywords (name, company, pet, etc.)")
    ap.add_argument("--min",      type=int, default=6,  help="Minimum password length")
    ap.add_argument("--max",      type=int, default=32, help="Maximum password length")
    ap.add_argument("--no-leet",  action="store_true",  help="Disable leet-speak")
    ap.add_argument("--no-case",  action="store_true",  help="Disable case mutations")
    ap.add_argument("--no-combo", action="store_true",  help="Disable keyword combinations")
    ap.add_argument("--no-suf",   action="store_true",  help="Disable suffix/prefix additions")
    ap.add_argument("-s", "--suffix", action="append", default=[], help="Custom suffix to add")
    ap.add_argument("-o", "--output", help="Output file (default: stdout)")
    args = ap.parse_args()

    print(f"\033[38;5;39m[*] Keywords : {args.keywords}", file=sys.stderr)
    print(f"[*] Length   : {args.min}–{args.max}", file=sys.stderr)
    print(f"[*] Output   : {args.output or 'stdout'}\033[0m\n", file=sys.stderr)

    gen = WordGen(
        keywords=args.keywords,
        min_len=args.min,
        max_len=args.max,
        leet=not args.no_leet,
        case=not args.no_case,
        combos=not args.no_combo,
        suffixes=not args.no_suf,
        custom_suffixes=args.suffix,
        output_file=args.output,
    )
    gen.generate()

if __name__ == "__main__":
    main()
