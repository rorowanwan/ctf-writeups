# Miscellaneous — Pieces of the Past

**CTF:** Cyber Heroes Nakhon Chiangrai CTF 2026  
**Category:** Miscellaneous  
**Flag:** `CYBERHEROCTF{m1sc_x0r_p4st3_n3v3r_f0rg3ts}`

## Description

The supplied `evidence.txt` contains a recovered artifact, a numeric clue and a hexadecimal data field:

```text
RECOVERED ARTIFACT #03
16 1 19 20 5
DATA: 3633323328352f27…
A begins with 1.
Z ends with 26.
```

## Solution

### Step 1 — Decode the numeric clue

The alphabet hints suggest A1Z26:

```text
16 1 19 20 5 = P A S T E
```

`PASTE` is both the first repeating-XOR key and a hint towards Pastebin.

### Step 2 — Decode the artifact

```bash
sed -n 's/^DATA: //p' evidence.txt | xxd -r -p > artifact.bin
xxd -g1 artifact.bin
```

```python
from pathlib import Path

cipher = Path("artifact.bin").read_bytes()
key = b"PASTE"
plain = bytes(byte ^ key[i % len(key)] for i, byte in enumerate(cipher))
print(plain.decode())
```

Recovered the first fragment and Pastebin ID:

```text
fragment=CYBERHEROCTF{m1sc_x0r_
artifact=nWU5Lg0R
next: pastebin
```

### Step 3 — Retrieve the historical paste

```bash
curl -sL https://pastebin.com/raw/nWU5Lg0R
```

The current paste claimed that PROJECT AFTERIMAGE had been decommissioned and hinted that the Internet remembers the past. I checked the [Wayback Machine](https://web.archive.org/web/*/https://pastebin.com/raw/nWU5Lg0R) for an earlier version.

The archived paste contained the second fragment, `p4st3_n3v3r_`, and archive data `27762622613d3e38`. Its note referred to the same operation with a different secret hiding in plain sight.

### Step 4 — Decode the archived data

The project name gives the second key, `AFTERIMAGE`.

```python
cipher = bytes.fromhex("27762622613d3e38")
key = b"AFTERIMAGE"
plain = bytes(byte ^ key[i % len(key)] for i, byte in enumerate(cipher))
print(plain.decode())
```

Output: `f0rg3tsy`.

The final flag recorded in the competition submission uses `f0rg3ts` without the trailing `y`. The retained evidence does not explain the discrepancy; the submitted flag is reproduced as recorded, rather than claiming the decoder outputs a different string.

## Takeaways

- Decode simple hints before attempting more complex cryptanalysis.
- Historical snapshots can preserve evidence missing from current web content.
- Keep exact decoder output distinct from the final submitted answer.

## Flag

`CYBERHEROCTF{m1sc_x0r_p4st3_n3v3r_f0rg3ts}`
