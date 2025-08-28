#!/usr/bin/env python3
"""
detector_full_candidate_name.py

Detects & redacts PII in CSV records:
- Standalone PII: phone, Aadhaar, passport, UPI
- Combinatorial PII: name+email, name+address+pin, email+ip/device, etc.
- Outputs: record_id, redacted_data_json, is_pii
"""

import pandas as pd
import json
import re
import sys

# --- Regex patterns (mask-aware) ---
RX_PHONE = re.compile(r"^[6-9][0-9X]{9}$")              # 10-digit Indian phone
RX_AADHAAR = re.compile(r"^[0-9X]{12}$")                # Aadhaar (12 chars, digits or X)
RX_PASSPORT = re.compile(r"^[A-Z][0-9X]{7}$")           # Passport: 1 letter + 7 digits/X
RX_UPI = re.compile(r"^[\w.\-X]{1,64}@[A-Za-z0-9.\-]{2,}$")
RX_EMAIL = re.compile(r"^[^@]+@[^@]+$")
RX_IP = re.compile(r"^(?:\d{1,3}|X)(?:\.(?:\d{1,3}|X)){3}$")

# --- Masking helpers ---
def mask_phone(v): return v[:2] + "XXXXXX" + v[-2:]
def mask_aadhaar(v): return v[:4] + " XXXX XXXX"
def mask_passport(v): return v[0] + "XXXXXXX"
def mask_upi(v):
    if "@" in v:
        user, domain = v.split("@", 1)
        return user[:2] + "XXXX@" + domain
    return "XXXX@upi"
def mask_ip(v): return re.sub(r"\d", "X", v)
def mask_device(v): return "XXXXX" + v[-4:] if len(v) > 6 else re.sub(r"[A-Za-z0-9]", "X", v)
def mask_email(v):
    try:
        user, domain = v.split("@", 1)
        return user[:2] + "XXXX@" + domain
    except:
        return re.sub(r".", "X", v)
def mask_name(v): return re.sub(r"[A-Za-z]", "X", v)
def mask_address(v): return re.sub(r"[A-Za-z0-9]", "X", v)

# --- Detection functions ---
def looks_like_phone(v): return bool(RX_PHONE.fullmatch(v.replace(" ", "")))
def looks_like_aadhaar(v):
    s = re.sub(r"\s+", "", v)
    return len(s) == 12 and sum(c.isdigit() for c in s) >= 4
def looks_like_passport(v): return bool(RX_PASSPORT.fullmatch(v.strip().upper()))
def looks_like_upi(v): return bool(RX_UPI.fullmatch(v.strip()))
def looks_like_email(v): return bool(RX_EMAIL.fullmatch(v.strip()))
def looks_like_ip(v): return bool(RX_IP.fullmatch(v.strip()))

def looks_like_name(v):
    parts = v.strip().split()
    return len(parts) >= 2 and all(len(p) >= 2 for p in parts)

# --- Core record processor ---
def process_record(data_json: str):
    try:
        data = json.loads(data_json)
    except:
        return data_json, False

    pii = False
    redacted = dict(data)

    # Combinatorial flags
    has_name, has_email, has_addr, has_ipdev = False, False, False, False

    for k, v in data.items():
        if not isinstance(v, str): 
            continue
        val = v.strip()

        # --- Standalone PII ---
        if looks_like_phone(val):
            redacted[k] = mask_phone(val)
            pii = True

        elif looks_like_aadhaar(val):
            redacted[k] = mask_aadhaar(val)
            pii = True

        elif looks_like_passport(val):
            redacted[k] = mask_passport(val)
            pii = True

        elif looks_like_upi(val):
            redacted[k] = mask_upi(val)
            pii = True

        # --- Combinatorial candidates ---
        if k.lower() in ["name", "full_name"] and looks_like_name(val):
            redacted[k] = mask_name(val)
            has_name = True
        if "email" in k.lower() and looks_like_email(val):
            redacted[k] = mask_email(val)
            has_email = True
        if "address" in k.lower() and val:
            redacted[k] = mask_address(val)
            has_addr = True
        if "ip" in k.lower() and looks_like_ip(val):
            redacted[k] = mask_ip(val)
            has_ipdev = True
        if "device" in k.lower() and len(val) >= 6:
            redacted[k] = mask_device(val)
            has_ipdev = True

    # --- Combinatorial check ---
    combi_count = sum([has_name, has_email, has_addr, has_ipdev])
    if combi_count >= 2:
        pii = True

    return json.dumps(redacted), pii

# --- Main ---
def main():
    if len(sys.argv) != 2:
        print("Usage: python3 detector_full_candidate_name.py input.csv")
        sys.exit(1)

    infile = sys.argv[1]
    outfile = "redacted_output_candidate_full_name.csv"
    df = pd.read_csv(infile)

    # auto-detect JSON column
    json_col = None
    for c in df.columns:
        if c.strip().lower() == "data_json":
            json_col = c
            break
    if not json_col:
        print("[-] Could not find Data_json column. Found:", df.columns.tolist())
        sys.exit(1)

    out_rows = []
    for _, row in df.iterrows():
        redacted, is_pii = process_record(row[json_col])
        out_rows.append([row.get("record_id", _), redacted, is_pii])

    out_df = pd.DataFrame(out_rows, columns=["record_id", "redacted_data_json", "is_pii"])
    out_df.to_csv(outfile, index=False)
    print(f"[+] Redacted output written to {outfile}")

if __name__ == "__main__":
    main()

