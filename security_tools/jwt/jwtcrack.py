#!/usr/bin/env python3
"""JWTCrack - JWT Analyzer, Decoder & Brute-forcer v1.0"""
import base64,json,hashlib,hmac,sys,time,itertools,string
C="\033[38;2;0;255;255m";G="\033[38;2;57;255;20m";R="\033[38;2;255;50;50m"
Y="\033[38;2;255;255;0m";B="\033[1m";E="\033[0m";DIM="\033[38;2;100;100;120m"
BANNER=f"{C}{B}\n  JWTCrack v1.0 — JWT Analyzer & Security Tester\n{E}"
def b64pad(s): return s+"=="[:(4-len(s)%4)%4]
def b64d(s):
    try: return base64.urlsafe_b64decode(b64pad(s))
    except: return b""

def decode_jwt(token):
    parts=token.split(".")
    if len(parts)!=3: return None
    try:
        header=json.loads(b64d(parts[0]))
        payload=json.loads(b64d(parts[1]))
        sig=b64d(parts[2])
        return {"header":header,"payload":payload,"signature":sig,"parts":parts}
    except: return None

def verify_sig(token, secret, alg="HS256"):
    parts=token.split(".")
    if len(parts)!=3: return False
    msg=(parts[0]+"."+parts[1]).encode()
    sig=b64d(parts[2])
    if alg=="HS256": exp=hmac.new(secret.encode(),msg,hashlib.sha256).digest()
    elif alg=="HS384": exp=hmac.new(secret.encode(),msg,hashlib.sha384).digest()
    elif alg=="HS512": exp=hmac.new(secret.encode(),msg,hashlib.sha512).digest()
    else: return False
    return hmac.compare_digest(exp,sig)

def sign_jwt(header, payload, secret, alg="HS256"):
    h=base64.urlsafe_b64encode(json.dumps(header,separators=(",",":")).encode()).rstrip(b"=").decode()
    p=base64.urlsafe_b64encode(json.dumps(payload,separators=(",",":")).encode()).rstrip(b"=").decode()
    msg=(h+"."+p).encode()
    if alg=="HS256": sig=hmac.new(secret.encode(),msg,hashlib.sha256).digest()
    elif alg=="HS384": sig=hmac.new(secret.encode(),msg,hashlib.sha384).digest()
    elif alg=="HS512": sig=hmac.new(secret.encode(),msg,hashlib.sha512).digest()
    else: return None
    s=base64.urlsafe_b64encode(sig).rstrip(b"=").decode()
    return f"{h}.{p}.{s}"

COMMON_SECRETS=["secret","password","123456","admin","jwt","key","token","auth",
    "secret_key","my_secret","supersecret","changeme","qwerty","letmein",
    "welcome","master","hello","test","dev","prod","api_key","privatekey",
    "jwt_secret","access_token","refresh","secure","random","private"]

def brute_force(token, wordlist=None, charset=None, max_len=6, verbose=False):
    data=decode_jwt(token)
    if not data: print(f"{R}[-] Invalid JWT{E}"); return
    alg=data["header"].get("alg","HS256")
    if "none" in alg.lower():
        print(f"{R}{B}[!!!] alg:none — signature bypass possible!{E}"); return
    if not alg.startswith("HS"):
        print(f"{Y}[i] Algorithm {alg} — brute force only works for HMAC (HS*){E}"); return

    secrets=wordlist or COMMON_SECRETS
    print(f"{C}[*] Brute-forcing {len(secrets)} secrets...{E}")
    start=time.time()
    for i,secret in enumerate(secrets):
        if verbose and i%1000==0: print(f"\r  Tried: {i}...",end="",flush=True)
        if verify_sig(token,secret,alg):
            print(f"\n{G}{B}[+] SECRET FOUND: {secret}{E}")
            print(f"    Algorithm: {alg}  Tried: {i+1}  Time: {time.time()-start:.2f}s")
            return secret
    if charset:
        print(f"{C}[*] Wordlist exhausted. Trying bruteforce up to len {max_len}...{E}")
        for length in range(1,max_len+1):
            for combo in itertools.product(charset,repeat=length):
                secret="".join(combo)
                if verify_sig(token,secret,alg):
                    print(f"\n{G}{B}[+] SECRET: {secret}{E}")
                    return secret
    print(f"\n{Y}[-] Secret not found in {len(secrets)} attempts ({time.time()-start:.2f}s){E}")
    return None

def forge_none_alg(token):
    """Forge token with alg:none"""
    data=decode_jwt(token)
    if not data: return None
    header=dict(data["header"]); header["alg"]="none"
    h=base64.urlsafe_b64encode(json.dumps(header,separators=(",",":")).encode()).rstrip(b"=").decode()
    p=base64.urlsafe_b64encode(json.dumps(data["payload"],separators=(",",":")).encode()).rstrip(b"=").decode()
    return f"{h}.{p}."

def main():
    print(BANNER)
    import argparse
    parser=argparse.ArgumentParser(description="JWTCrack")
    parser.add_argument("token",nargs="?")
    parser.add_argument("-c","--crack",action="store_true",help="Brute-force secret")
    parser.add_argument("-w","--wordlist",help="Wordlist file")
    parser.add_argument("-s","--sign",help="Secret to forge new token")
    parser.add_argument("--none-alg",action="store_true",help="Forge alg:none token")
    parser.add_argument("--verify",help="Secret to verify")
    args=parser.parse_args()

    if not args.token:
        # Interactive
        while True:
            try:
                cmd=input(f"{C}jwt{E}> ").strip()
                if not cmd: continue
                p=cmd.split(None,1); c=p[0].lower(); data=p[1] if len(p)>1 else ""
                if c in("exit","quit"): break
                elif c=="decode":
                    d=decode_jwt(data)
                    if d:
                        print(f"\n{B}Header:{E}  {json.dumps(d['header'],indent=2)}")
                        print(f"{B}Payload:{E} {json.dumps(d['payload'],indent=2)}")
                        print(f"{B}Sig:{E}     {d['signature'].hex()[:32]}...")
                    else: print(f"{R}[-] Invalid JWT{E}")
                elif c=="crack": brute_force(data)
                elif c=="none": forged=forge_none_alg(data); print(f"{G}Forged: {forged}{E}") if forged else None
                elif c in("sign","forge"):
                    pp=data.split(None,1)
                    if len(pp)==2: print(f"{G}{sign_jwt({'alg':'HS256','typ':'JWT'},json.loads(pp[1]),pp[0])}{E}")
                elif c=="help": print(f"  {C}decode <token>  crack <token>  none <token>  sign <secret> <payload_json>{E}")
            except(KeyboardInterrupt,EOFError): print(); break
        return

    d=decode_jwt(args.token)
    if d:
        print(f"\n{B}Header:{E}")
        for k,v in d["header"].items(): print(f"  {C}{k}{E}: {v}")
        print(f"\n{B}Payload:{E}")
        for k,v in d["payload"].items():
            import time as _t
            val=v
            if k in("exp","iat","nbf") and isinstance(v,int):
                val=f"{v} ({_t.strftime('%Y-%m-%d %H:%M:%S',_t.gmtime(v))} UTC)"
            print(f"  {C}{k}{E}: {val}")
        alg=d["header"].get("alg","?")
        if "none" in alg.lower(): print(f"\n{R}{B}[!!!] alg:none — NO SIGNATURE VERIFICATION!{E}")
    if args.verify:
        ok=verify_sig(args.token,args.verify,d["header"].get("alg","HS256") if d else "HS256")
        print(f"\n  Signature: {G+'VALID' if ok else R+'INVALID'}{E}")
    if args.crack:
        wl=None
        if args.wordlist:
            with open(args.wordlist) as f: wl=[l.strip() for l in f if l.strip()]
        brute_force(args.token,wl)
    if args.none_alg:
        forged=forge_none_alg(args.token)
        if forged: print(f"\n{G}Forged (alg:none):{E}\n{forged}")
    if args.sign and d:
        new=sign_jwt(d["header"],d["payload"],args.sign)
        if new: print(f"\n{G}Signed token:{E}\n{new}")

if __name__=="__main__": main()
