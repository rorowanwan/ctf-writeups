# Blue Team — Operation Cascade — The Ghost in the Machine

**CTF:** Cyber Heroes Nakhon Chiangrai CTF 2026  
**Category:** Blue Team  
**Flag:** `CYBERHEROCTF{6.8.0-138-generic}`

## Description

The challenge provides `evidence_final.raw` and asks for the final signature left behind by the compromised machine.

## Solution

### Step 1 — Identify the evidence

```bash
file evidence_final.raw
xxd -l 32 evidence_final.raw
```

Although `file` reports raw data, the first four bytes are `45 4d 69 4c` (`EMiL`), identifying a LiME (Linux Memory Extractor) RAM acquisition rather than a disk image or packet capture.

### Step 2 — Recover the kernel banner

I used Volatility's banner scanner to examine Linux version strings:

```bash
vol -q -f evidence_final.raw banners.Banners \
  | rg 'Linux version 6\.8\.0-138-generic' \
  | sed -n '1,3p'
```

RAM can contain cached package metadata, old kernels and other historical strings. The banner selected in the original investigation identifies `6.8.0-138-generic` with Ubuntu build information for x86_64.

### Step 3 — Corroborate the system identity

```bash
rg -a -o 'PRETTY_NAME="Ubuntu[^"\x00]+"|VERSION_ID="[0-9.]+"' evidence_final.raw \
  | awk '!seen[$0]++'
```

```text
PRETTY_NAME="Ubuntu 24.04.4 LTS"
VERSION_ID="24.04"
```

This is consistent with the selected banner. The requested signature is the kernel release rather than the distribution version. The original report identifies this as the active kernel; the retained banner and OS-release strings alone do not independently prove which kernel was running.

## Takeaways

- Inspect file magic before choosing forensic tools.
- Correlate memory artifacts rather than treating every recovered string as current evidence.

## Flag

`CYBERHEROCTF{6.8.0-138-generic}`
