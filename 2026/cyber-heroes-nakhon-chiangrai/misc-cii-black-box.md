# Miscellaneous — CII Black Box

**CTF:** Cyber Heroes Nakhon Chiangrai CTF 2026  
**Category:** Miscellaneous  
**Flag:** `CYBERHEROCTF{R34D_BYT3S_V4L1D4T3_R3C0RDS}`

## Description

The challenge provides `CII_Black_Box.zip`, containing `format_notes.txt`, `incident_archive.ncbf`, `README.txt` and `sample.ncbf`. The objective is to recover valid fragments from a custom binary archive.

## Solution

### Step 1 — Understand the format

The supplied notes document a 32-byte NCBF header, record sync marker `d3 91`, Recovery Fragment record type `0x42`, CRC32 integrity fields, deletion flag `0x08` and transformations using zlib, reversal and XOR. Fragments must be assembled by internal fragment number.

### Step 2 — Validate the layout against the sample

```bash
xxd -g1 sample.ncbf
```

The sample's first 32 bytes were:

```text
4e 43 42 46 01 07 20 00 02 00 00 00 20 00 00 00
00 00 00 8c b5 93 f7 10 2c a8 eb 78 00 00 00 00
```

| Header field | Value |
|---|---|
| Magic | NCBF |
| Version | 1 |
| Global flags | 0x07 |
| Header size | 0x20 |
| Physical records | 2 |
| Record area | 0x20 |
| Index offset | 0x8c |

The first record starts at `0x20`, with a stored payload length of `0x20`. A 20-byte record header, 32-byte payload and 4-byte CRC give a total of `0x38` bytes. The next sync marker occurs at `0x20 + 0x38 = 0x58`, confirming the record structure for this sample.

### Step 3 — Find and validate candidate records

```bash
xxd -p incident_archive.ncbf | tr -d '\n' | grep -bo 'd39142'
xxd -g1 -s 0xb4 -l 48 incident_archive.ncbf
```

The search reports offsets within the hex string; divide by two to obtain byte offsets. Inspect each candidate header using the format notes.

| Offset | Record ID | Flags | Result |
|---|---:|---|---|
| 0x0b4 | 1101 | 0x01 | Valid |
| 0x120 | 1103 | 0x04 | Valid |
| 0x144 | 1198 | 0x00 | CRC-invalid |
| 0x3a0 | 1102 | 0x06 | Valid |
| 0x3c4 | 1199 | 0x08 | Deleted |
| 0x5d4 | 1105 | 0x05 | Valid |
| 0x600 | 1104 | 0x03 | Valid |

CRC32 covers the record type byte through the last stored payload byte, excluding the sync marker, CRC field and padding. I compared the calculated CRC with the stored little-endian value. Record 1198 failed validation and record 1199 was marked deleted, leaving five current fragments.

### Step 4 — Reverse the payload transformations

The writer applies zlib compression, reversal and then XOR when the corresponding flags are enabled. Decoding reverses that order: XOR, reverse, then zlib inflate.

For XOR-enabled records:

```text
key = (File ID + Record ID + Sequence Number) & 0xff
File ID = 0x172fd712
```

I extracted stored payloads with `xxd` and applied the appropriate CyberChef operations.

| Record ID | Flags | Decoding operations | Fragment |
|---:|---|---|---|
| 1101 | 0x01 | Zlib inflate | `CYBERHERO` |
| 1102 | 0x06 | XOR 0x76, reverse | `CTF{R34D` |
| 1103 | 0x04 | XOR 0x78 | `_BYT3S_V` |
| 1104 | 0x03 | Reverse, zlib inflate | `4L1D4T3_` |
| 1105 | 0x05 | XOR 0x7c, zlib inflate | `R3C0RDS}` |

Assemble the decoded fragments in their logical order rather than by physical offsets.

## Takeaways

- Use a valid sample to confirm a custom file format before interpreting damaged data.
- Validate CRC and deletion flags before decoding candidates.
- Reverse chained transformations in the opposite order to encoding.

## Flag

`CYBERHEROCTF{R34D_BYT3S_V4L1D4T3_R3C0RDS}`
