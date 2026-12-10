# Miscellaneous — Factory Incident

**CTF:** Cyber Heroes Nakhon Chiangrai CTF 2026  
**Category:** Miscellaneous  
**Flag:** `CYBERHEROCTF{dn5_tunn3l_3xf1l_4ft3r_35t0p_byp455}`

## Description

The supplied `factory_incident.pcap` contains both enterprise IT and industrial OT traffic. The goal is to reconstruct the incident and recover the hidden flag.

## Solution

### Step 1 — Establish the protocol baseline

Wireshark's protocol hierarchy showed SMTP, RDP, SMB, Modbus, MQTT, DNS, ICMP, FTP, HTTP, Telnet and UDP Echo. The mixture suggested an incident spanning IT and OT.

### Step 2 — Identify the likely initial access and pivot

SMTP traffic contained an overdue-invoice email from an external sender to an internal employee. Flag-like strings in the email were explicitly marked as decoys.

Shortly afterwards, an IT workstation initiated RDP and SMB connections to an OT-side host. This suggests a possible lateral-movement path, though the packet sequence alone does not prove that the email caused the compromise.

### Step 3 — Compare industrial traffic with the baseline

Normal SCADA communication consisted mainly of Modbus function 3 read requests for PLC monitoring. The suspicious host's traffic included register and coil writes, unlike that baseline. The recovered challenge message associates this activity with an E-stop or safety-interlock bypass; the writes alone do not establish the physical state of a real safety system.

### Step 4 — Investigate the DNS decoy

The suspicious host sent DNS requests with sequence numbers followed by hexadecimal data in query labels. The ordered chunks were:

```text
00 43594245
01 52484552
02 4f435446
03 7b646e73
04 5f636861
05 6e6e656c
06 5f69735f
07 615f6465
08 636f795f
09 63686563
10 6b5f7061
11 636b6574
12 5f686561
13 64657273
14 7d203c3c
15 4445434f
16 59202d20
17 4e4f5420
18 54484520
19 5245414c
20 20464c41
21 472c2044
22 4f204e4f
23 54205355
24 424d4954
25 3e3e
```

Concatenating and hex-decoding the recorded chunks produces:

```text
CYBERHEROCTF{dns_channel_is_a_decoy_check_packet_headers} <<DECOY - NOT THE REAL FLAG, DO NOT SUBMIT>>
```

The message identifies itself as a decoy and directs attention to packet headers.

### Step 5 — Recover the key from ICMP evidence

Eight one-way ICMP Echo Requests with empty payloads contained a clue in their identifiers. Ordering the captured requests by sequence number and reading the high identifier byte gave:

```text
30 54 53 33 63 75 72 33
0TS3cur3
```

### Step 6 — Decode the captured UDP Echo evidence

One direction of the UDP Echo traffic contained a decoy. The relevant packets in the supplied capture were isolated with a read-only Wireshark display filter:

```text
udp.port == 7 && ip.src == 10.10.5.99 && ip.dst == 10.10.5.21
```

The report records the IPv4 Identification field as an ordering byte followed by a ciphertext byte. Reading the existing capture in that order yielded the ciphertext below.

The original solution used CyberChef. This Python equivalent reproduces the offline decoding of the retained bytes:

```python
cipher = bytes.fromhex(
    "730d1176313d37617f17077518111c066f20265d0d461e6c032c35020f2a465544"
    "67216c50400603400b314a134147064d"
)
key = b"0TS3cur3"
print(bytes(b ^ key[i % len(key)] for i, b in enumerate(cipher)).decode())
```

## Takeaways

- Establish normal traffic patterns before interpreting anomalies.
- Check traffic direction and distinguish decoys from actual evidence.
- Packet-header metadata can contain evidence even when application payloads are empty.

## Flag

`CYBERHEROCTF{dn5_tunn3l_3xf1l_4ft3r_35t0p_byp455}`
