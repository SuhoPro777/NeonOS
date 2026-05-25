#!/usr/bin/env python3
"""NeonCTF - CTF Swiss Army Knife v1.0
Encoding/decoding, crypto analysis, frequency analysis, format detection, steganography hints"""
import base64,binascii,sys,os,re,struct,json,string,math,argparse,hashlib
C="\033[38;2;0;255;255m";G="\033[38;2;57;255;20m";R="\033[38;2;255;50;50m"
Y="\033[38;2;255;255;0m";P="\033[38;2;180;0;255m";B="\033[1m";E="\033[0m"
print(f"{C}{B}\n   ██████╗████████╗███████╗    NeonCTF Toolkit v1.0\n  ██╔════╝╚══██╔══╝██╔════╝    CTF Swiss Army Knife\n  ██║        ██║   █████╗\n  ██║        ██║   ██╔══╝\n  ╚██████╗   ██║   ██║\n   ╚═════╝   ╚═╝   ╚═╝{E}")
def detect_encoding(data):
    """Auto-detect encoding type"""
    types=[]
    # Base64
    try: b=base64.b64decode(data.strip()+"=="); types.append(("base64",b.decode(errors="replace")))
    except: pass
    try: b=base64.b32decode(data.strip()+"===="); types.append(("base32",b.decode(errors="replace")))
    except: pass
    # Hex
    clean=re.sub(r'[\s:]','',data)
    if re.match(r'^[0-9a-fA-F]+$',clean) and len(clean)%2==0:
        try: types.append(("hex",binascii.unhexlify(clean).decode(errors="replace")))
        except: pass
    # Binary
    bits=re.sub(r'\s','',data)
    if re.match(r'^[01]+$',bits) and len(bits)%8==0:
        try:
            decoded="".join(chr(int(bits[i:i+8],2)) for i in range(0,len(bits),8))
            types.append(("binary",decoded))
        except: pass
    # URL encoding
    from urllib.parse import unquote
    if "%" in data: types.append(("url",unquote(data)))
    # ROT13
    types.append(("rot13",data.translate(str.maketrans(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
        "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm"))))
    # Caesar
    best_shift=0; best_score=0
    freq="etaoinshrdlcumwfgypbvkjxqz"
    for shift in range(1,26):
        decoded="".join(chr((ord(c)-65+shift)%26+65) if c.isupper() else
                         chr((ord(c)-97+shift)%26+97) if c.islower() else c for c in data)
        score=sum(freq.index(c.lower()) if c.lower() in freq else 26 for c in decoded if c.isalpha())
        if score<best_score or best_score==0: best_score=score; best_shift=shift; best_decoded=decoded
    if best_shift: types.append((f"caesar+{best_shift}",best_decoded))
    return types
def freq_analysis(ciphertext):
    """Letter frequency analysis for substitution ciphers"""
    text=re.sub(r'[^a-zA-Z]','',ciphertext.lower())
    if not text: return
    freq={}
    for c in text: freq[c]=freq.get(c,0)+1
    total=len(text); english="etaoinshrdlcumwfgypbvkjxqz"
    sorted_chars=sorted(freq.items(),key=lambda x:x[1],reverse=True)
    print(f"\n{Y}Frequency Analysis (text length: {total}){E}")
    print(f"{'Char':<6} {'Count':<6} {'Freq':<8} {'Bar'}")
    print("-"*50)
    for i,(char,count) in enumerate(sorted_chars[:15]):
        pct=count/total; bar="█"*int(pct*50)
        en_equiv=english[i] if i<len(english) else "?"
        print(f"  {C}{char}{E}  ={Y}{en_equiv}{E}  {count:<6} {pct:.1%}  {G}{bar}{E}")
def hash_identify(h):
    """Identify hash type from length/pattern"""
    patterns={32:"MD5 / NTLM",40:"SHA-1",56:"SHA-224",64:"SHA-256",96:"SHA-384",128:"SHA-512",
              13:"DES crypt (starts with salt)" if h.startswith("$") else "Unknown 13",
              60:"bcrypt (starts $2)" if h.startswith("$2") else "Unknown 60"}
    hlen=len(h)
    print(f"\n{Y}Hash: {h}{E}")
    print(f"Length: {hlen}")
    if hlen in patterns: print(f"Likely type: {G}{patterns[hlen]}{E}")
    if h.startswith("$"): print(f"Unix crypt: {G}{h.split('$')[1] if '$' in h else '?'}{E}")
def magic_bytes(data):
    """Detect file type from magic bytes"""
    MAGIC={b"\x89PNG":("PNG image","image.png"),b"GIF8":("GIF image","image.gif"),
           b"\xff\xd8\xff":("JPEG image","image.jpg"),b"PK\x03\x04":("ZIP archive","archive.zip"),
           b"\x7fELF":("ELF binary","binary"),b"MZ":("PE/Windows EXE","binary.exe"),
           b"BM":("BMP image","image.bmp"),b"\x00\x00\x00\x00ftyp":("MP4 video","video.mp4"),
           b"ID3":("MP3 audio","audio.mp3"),b"%PDF":("PDF document","document.pdf"),
           b"OggS":("OGG audio","audio.ogg"),b"RIFF":("WAV/AVI","media")}
    if isinstance(data,str): data=data.encode(errors="replace")
    for magic,(desc,ext) in MAGIC.items():
        if data[:len(magic)]==magic: return desc,ext
    return "Unknown",""
def xor_brute(data):
    """Try all single-byte XOR keys"""
    best=[]; results=[]
    printable=set(string.printable)
    for key in range(256):
        decrypted=bytes(b^key for b in data)
        score=sum(1 for b in decrypted if chr(b) in printable)
        results.append((score,key,decrypted))
    results.sort(reverse=True)
    print(f"\n{Y}Top XOR candidates:{E}")
    for score,key,dec in results[:5]:
        print(f"  Key 0x{key:02x} ({key:3d}): {G}{dec[:60].decode(errors='replace')}{E}")
def interactive():
    print(f"\n{Y}Commands: decode <data>, freq <cipher>, hash <hash>, magic, xor <hexdata>, exit{E}\n")
    while True:
        try:
            cmd=input(f"{R}ctf>{E} ").strip()
            if not cmd: continue
            p=cmd.split(None,1); c=p[0]
            if c in("exit","quit"): break
            elif c=="decode" and len(p)>1:
                results=detect_encoding(p[1])
                for enc,dec in results:
                    print(f"  {C}[{enc}]{E} {dec[:100]}")
            elif c=="freq" and len(p)>1: freq_analysis(p[1])
            elif c=="hash" and len(p)>1: hash_identify(p[1])
            elif c=="xor" and len(p)>1:
                try: data=binascii.unhexlify(p[1].replace(" ",""))
                except: data=p[1].encode()
                xor_brute(data)
            elif c=="magic":
                fp=p[1] if len(p)>1 else input("File path: ")
                try:
                    with open(fp,"rb") as f: hdr=f.read(16)
                    desc,ext=magic_bytes(hdr)
                    print(f"  {G}{desc}{E}  (hex: {hdr.hex()[:32]})")
                except Exception as ex: print(f"{R}Error: {ex}{E}")
            else: print("  decode / freq / hash / xor / magic / exit")
        except(KeyboardInterrupt,EOFError): print(); break
interactive()
