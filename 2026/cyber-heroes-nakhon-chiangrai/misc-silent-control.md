# Miscellaneous — Silent Control

**CTF:** Cyber Heroes Nakhon Chiangrai CTF 2026  
**Category:** Miscellaneous  
**Flag:** `CYBERHEROCTF{¢0G1C_4N4LYZ3R_C4PTUR3}`

## Description

The challenge supplies `gpio_capture.csv` and `pinout.txt`. The pinout notes describe four adjacent data pins, an active-low control signal, edge-triggered sampling and even parity.

## Solution

### Step 1 — Identify signal roles

GPIO0–GPIO3 change together, GPIO4 pulses repeatedly and GPIO5 drops low around groups of those pulses. A GPIO5-low interval contains two rising edges of GPIO4:

```text
GPIO5 low
    GPIO4 rising edge: data = 0011
    GPIO4 rising edge: data = 1100
GPIO5 high
```

GPIO7 matches even parity: `0011` with parity 0 has two asserted bits, while `0111` with parity 1 has four.

| Signal | Role |
|---|---|
| GPIO0–GPIO3 | Four-bit data bus; GPIO0 is the least significant bit |
| GPIO4 | Clock; sample on rising edges |
| GPIO5 | Active-low frame select |
| GPIO6 | Not identified in the report |
| GPIO7 | Even parity |

### Step 2 — Reconstruct valid bytes

Each GPIO5-low interval is one frame. I checked parity on both rising-edge samples and discarded frames 28–56 (29 corrupted frames). The first nibble supplies the low four bits and the second supplies the high four bits.

| Frames | Time range (µs) | Result |
|---|---|---|
| 25–27 | 8843–9840 | Valid; preceding control/noise traffic |
| 28–56 | 9896–20508 | Invalid; discarded |
| 57 | 20635–20924 | Valid; `71` decodes to a NUL separator |
| 58–69 | 21007–25338 | Valid; `ACCESS LOG: ` prefix |
| 70–82 | 25483–30310 | Valid; `CYBERHEROCTF{` prefix |
| 83–121 | 30389–44381 | Valid; flag body and end marker |

### Step 3 — Derive the XOR key

Frame 70 contains `0x32`. The known flag prefix starts with ASCII `C` (`0x43`):

```text
0x32 XOR 0x43 = 0x71
0x28 XOR 0x71 = Y
0x33 XOR 0x71 = B
0x34 XOR 0x71 = E
0x23 XOR 0x71 = R
```

### Step 4 — Decode the recovered data

The original report used CyberChef's From Hex and XOR operations. The complete 64-byte input was transcribed from its screenshot. The following equivalent reproduces the displayed output:

```python
raw = bytes.fromhex(
    "303232342222513d3e364b5132283334233934233e3225370ad3413640322e453f"
    "453d282b42232e324521252423420c7b343f35513e3751323021252423347b"
)
print(bytes(b ^ 0x71 for b in raw).decode("latin-1"))
```

```text
ACCESS LOG: CYBERHEROCTF{¢0G1C_4N4LYZ3R_C4PTUR3}
END OF CAPTURE
```

The flag begins at frame 70, after the 12-byte `ACCESS LOG: ` prefix. This corrects the interpretation column in the original table, which associated text with the wrong frame ranges. The unusual first character of the flag body is preserved: the decoded byte is `0xa2`, displayed as `¢` in the original report.

## Takeaways

- Validate parity before reconstructing captured bus data.
- Known plaintext can reveal a single-byte XOR key.
- Preserve decoded byte values rather than silently replacing unusual characters.

## Flag

`CYBERHEROCTF{¢0G1C_4N4LYZ3R_C4PTUR3}`
