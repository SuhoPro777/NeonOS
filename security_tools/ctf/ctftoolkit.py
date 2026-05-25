#!/usr/bin/env python3
"""CTFToolkit - All-in-one CTF Swiss Army Knife v1.0"""
import base64,binascii,struct,re,sys,os,hashlib,string,itertools
C="\033[38;2;0;255;255m";G="\033[38;2;57;255;20m";R="\033[38;2;255;50;50m"
Y="\033[38;2;255;255;0m";B="\033[1m";E="\033[0m";DIM="\033[38;2;100;100;120m"
BANNER=f"{C}{B}\n  CTFToolkit v1.0 — CTF Swiss Army Knife\n{E}"

def auto_decode(data):
    """Try all common CTF encodings automatically"""
    results=[]
    s=data.strip()
    # Base64
    try:
        d=base64.b64decode(s+(b"=="[len(s)%4:])).decode("utf-8",errors="replace")
        if all(32<=ord(c)<127 or c in "\n\t" for c in d):
            results.append(("Base64",d))
    except: pass
    # Base32
    try:
        d=base64.b32decode(s.upper()+"="*(8-len(s)%8 if len(s)%8 else 0)).decode(errors="replace")
        if d.isprintable(): results.append(("Base32",d))
    except: pass
    # Hex
    try:
        clean=re.sub(r"[\s:]","",s)
        d=bytes.fromhex(clean).decode("utf-8",errors="replace")
        if all(32<=ord(c)<127 or c in"\n\t" for c in d): results.append(("Hex",d))
    except: pass
    # ROT13
    rot13=s.translate(str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
        "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm"))
    if rot13!=s: results.append(("ROT13",rot13))
    # Binary
    try:
        bits=re.sub(r"\s","",s)
        if all(c in"01" for c in bits) and len(bits)%8==0:
            d="".join(chr(int(bits[i:i+8],2)) for i in range(0,len(bits),8))
            if d.isprintable(): results.append(("Binary",d))
    except: pass
    # Morse
    MORSE={".-":"A","-...":"B","-.-.":"C","-..":"D",".":"E","..-.":"F","--.":"G",
           "....":"H","..":"I",".---":"J","-.-":"K",".-..":"L","--":"M","-.":"N",
           "---":"O",".--.":"P","--.-":"Q",".-.":"R","...":"S","-":"T","..-":"U",
           "...-":"V",".--":"W","-..-":"X","-.--":"Y","--..":"Z",
           "-----":"0",".----":"1","..---":"2","...--":"3","....-":"4",
           ".....":"5","-....":"6","--...":"7","---..":"8","----.":"9"}
    if re.match(r"^[.\-/ ]+$",s):
        try:
            words=s.split(" / ")
            decoded=" ".join("".join(MORSE.get(c,"?") for c in w.split()) for w in words)
            if "?" not in decoded: results.append(("Morse",decoded))
        except: pass
    return results

def caesar_all(text):
    """All 25 Caesar cipher rotations"""
    results=[]
    alpha=string.ascii_uppercase
    for shift in range(1,26):
        dec=[]
        for c in text:
            if c.upper() in alpha:
                idx=(alpha.index(c.upper())-shift)%26
                dec.append(alpha[idx] if c.isupper() else alpha[idx].lower())
            else: dec.append(c)
        results.append((shift,"".join(dec)))
    return results

def vigenere_decode(ciphertext, key):
    key=key.upper(); result=[]; ki=0
    for c in ciphertext:
        if c.isalpha():
            shift=ord(key[ki%len(key)])-ord("A")
            base=ord("A") if c.isupper() else ord("a")
            result.append(chr((ord(c)-base-shift)%26+base)); ki+=1
        else: result.append(c)
    return "".join(result)

def xor_decode(data, key):
    if isinstance(key,str): key=key.encode()
    if isinstance(data,str): data=data.encode()
    return bytes(b^key[i%len(key)] for i,b in enumerate(data))

def frequency_analysis(text):
    """Letter frequency analysis for classical ciphers"""
    freq={}
    for c in text.upper():
        if c.isalpha(): freq[c]=freq.get(c,0)+1
    total=sum(freq.values())
    sorted_freq=sorted(freq.items(),key=lambda x:-x[1])
    print(f"\n{B}Letter Frequency Analysis:{E}")
    ENGLISH_FREQ="ETAOINSHRDLCUMWFGYPBVKJXQZ"
    for i,(ch,cnt) in enumerate(sorted_freq[:15]):
        pct=cnt*100/total if total else 0
        bar="█"*int(pct)
        eng=ENGLISH_FREQ[i] if i<len(ENGLISH_FREQ) else "?"
        print(f"  {C}{ch}{E} {G}{bar:<20}{E} {pct:.1f}%  (English: {eng})")

def find_flags(text, custom_prefix=None):
    """Find CTF flags in text"""
    patterns=[r"flag\{[^}]+\}",r"CTF\{[^}]+\}",r"picoCTF\{[^}]+\}",
              r"NEON\{[^}]+\}",r"HTB\{[^}]+\}",r"THM\{[^}]+\}"]
    if custom_prefix: patterns.append(rf"{re.escape(custom_prefix)}\{{[^}}]+\}}")
    found=[]
    for pat in patterns:
        for m in re.finditer(pat,text,re.IGNORECASE):
            found.append(m.group(0))
    return found

def strings_extract(binary_data, min_len=4):
    """Extract printable strings from binary"""
    results=[]
    current=[]
    for b in binary_data if isinstance(binary_data,bytes) else binary_data.encode():
        if 32<=b<127: current.append(chr(b))
        else:
            if len(current)>=min_len: results.append("".join(current))
            current=[]
    if len(current)>=min_len: results.append("".join(current))
    return results

def main():
    print(BANNER)
    while True:
        try:
            cmd=input(f"{C}ctf{E}> ").strip()
            if not cmd: continue
            p=cmd.split(None,1); c=p[0].lower()
            data=p[1] if len(p)>1 else ""
            if c in("exit","quit"): break
            elif c=="auto":
                results=auto_decode(data)
                if not results: print(f"{Y}  No automatic decode found{E}")
                for enc,dec in results: print(f"  {G}[{enc}]{E} {dec}")
            elif c=="caesar":
                for shift,dec in caesar_all(data): print(f"  {DIM}ROT{shift:<3}{E} {dec}")
            elif c=="vig":
                parts=data.split(None,1)
                if len(parts)==2: print(f"  {G}{vigenere_decode(parts[1],parts[0])}{E}")
                else: print("  Usage: vig <key> <ciphertext>")
            elif c=="xor":
                parts=data.split(None,1)
                if len(parts)==2:
                    out=xor_decode(parts[1].encode(),parts[0])
                    print(f"  Hex: {out.hex()}")
                    print(f"  Str: {out.decode(errors='replace')}")
            elif c=="freq": frequency_analysis(data)
            elif c=="flags":
                found=find_flags(data)
                if found:
                    for f in found: print(f"  {R}{B}{f}{E}")
                else: print(f"  {DIM}No flags found{E}")
            elif c=="b64": print(f"  {G}{base64.b64decode(data+(b'=='[len(data)%4:])).decode(errors='replace')}{E}")
            elif c=="b64e": print(f"  {G}{base64.b64encode(data.encode()).decode()}{E}")
            elif c=="hex": print(f"  {G}{bytes.fromhex(data.replace(' ','')).decode(errors='replace')}{E}")
            elif c=="hexe": print(f"  {G}{data.encode().hex()}{E}")
            elif c=="hash":
                for alg in["md5","sha1","sha256","sha512"]:
                    h=hashlib.new(alg,data.encode()).hexdigest()
                    print(f"  {C}{alg:<8}{E} {h}")
            elif c=="help":
                cmds=["auto <data>","caesar <text>","vig <key> <text>","xor <key> <text>",
                      "freq <text>","flags <text>","b64/b64e <data>","hex/hexe <data>","hash <text>"]
                for cmd_h in cmds: print(f"  {C}{cmd_h}{E}")
            else: print(f"{Y}  Unknown: {c}. Type 'help'{E}")
        except(KeyboardInterrupt,EOFError): print(); break

if __name__=="__main__": main()
