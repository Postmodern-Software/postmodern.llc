#!/usr/bin/env python3
# Scan Mach-O / framework binaries for embedded DER X.509 certificates and
# RSA private keys. Prints a short summary (serials, subjects) to stdout so the
# result survives a terminal round-trip. No files are written or transmitted.
import os, sys, subprocess, struct, hashlib

def openssl(args, data):
    try:
        p = subprocess.run(["openssl", *args], input=data,
                            capture_output=True, timeout=10)
        return p.returncode, p.stdout, p.stderr
    except Exception as e:
        return 1, b"", str(e).encode()

def der_candidates(buf):
    # Yield (offset, der_bytes) for every 0x30 0x82 LL LL sequence whose
    # declared length fits inside the buffer.
    i = 0
    n = len(buf)
    while True:
        i = buf.find(b"\x30\x82", i)
        if i < 0 or i + 4 > n:
            break
        ln = struct.unpack(">H", buf[i+2:i+4])[0]
        end = i + 4 + ln
        if 64 <= ln and end <= n:
            yield i, bytes(buf[i:end])
        i += 1

def scan_file(path):
    certs = {}   # serial -> (subject, issuer, offset)
    keys = {}    # modulus_sha256 -> offset
    try:
        with open(path, "rb") as f:
            buf = f.read()
    except Exception as e:
        print(f"ERR open {path}: {e}")
        return certs, keys
    for off, der in der_candidates(buf):
        head = der[:40]
        # cheap triage: certs & keys both start 0x30 0x82; try cert first only
        # when it is plausibly a cert (avoids spawning openssl on everything).
        rc, out, _ = openssl(["x509", "-inform", "DER", "-noout",
                              "-serial", "-subject", "-issuer"], der)
        if rc == 0 and out:
            d = dict(l.split("=", 1) for l in out.decode(errors="replace").splitlines() if "=" in l)
            ser = d.get("serial", "?").strip()
            if ser not in certs:
                certs[ser] = (d.get("subject","").strip(), d.get("issuer","").strip(), off)
            continue
        rc, out, _ = openssl(["rsa", "-inform", "DER", "-noout", "-modulus"], der)
        if rc == 0 and out.startswith(b"Modulus="):
            h = hashlib.sha256(out).hexdigest()[:16]
            if h not in keys:
                keys[h] = off
    return certs, keys

def main():
    targets = sys.argv[1:]
    all_certs = {}
    all_keys = {}
    for t in targets:
        files = []
        if os.path.isdir(t):
            for root,_,fs in os.walk(t):
                for fn in fs:
                    files.append(os.path.join(root, fn))
        else:
            files.append(t)
        for p in files:
            try:
                if os.path.getsize(p) > 200*1024*1024:
                    continue
            except OSError:
                continue
            c, k = scan_file(p)
            for s,v in c.items():
                all_certs.setdefault(s, (v[0], v[1], p))
            for h,o in k.items():
                all_keys.setdefault(h, p)
    print(f"FPSCAN certs={len(all_certs)} keys={len(all_keys)}")
    for s,(subj,iss,p) in sorted(all_certs.items()):
        print(f"CERT serial={s} subject={subj} issuer={iss}")
    for h,p in sorted(all_keys.items()):
        print(f"KEY modsha16={h} in={p}")
    print("FPSCAN_DONE")

if __name__ == "__main__":
    main()
