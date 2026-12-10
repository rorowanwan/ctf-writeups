# Blue Team — Operation Cascade — The New Identity

**CTF:** Cyber Heroes Nakhon Chiangrai CTF 2026  
**Category:** Blue Team  
**Flag:** `CYBERHEROCTF{svc_monitor, 1008}`

## Description

The shared `Operation Cascade.zip` archive contains `evidence_final.raw`. The challenge asks for a newly created identity with root access.

## Solution

### Step 1 — Find account creation activity

After extracting the archive with the provided password, I searched the memory image for account creation commands:

```bash
rg -a -b -o 'useradd -m -s /bin/bash [A-Za-z0-9_-]+' evidence_final.raw
```

The results included suspicious names such as `gh0st` and `svc_monitor`. The account name alone is not sufficient because the challenge specifically asks for unrestricted access.

### Step 2 — Recover the UID

```bash
rg -a -b -o 'svc_monitor:x:[0-9]+:[0-9]+:[^\x00\r\n]*' evidence_final.raw
```

```text
svc_monitor:x:1008:1008::/home/svc_monitor:/bin/bash
```

The fields are username, password placeholder, UID, GID, comment, home and shell. The UID is the third field: `1008`.

### Step 3 — Correlate with sudoers evidence

```bash
rg -a -b -o -F 'svc_monitor ALL=(ALL) NOPASSWD:ALL' evidence_final.raw
```

The recovered rule is:

```text
svc_monitor ALL=(ALL) NOPASSWD:ALL
```

If installed as a sudoers rule, it permits unrestricted passwordless command execution as any user, including root. This matches the requested identity. The fixed-string option matches the literal parentheses in the original evidence.

## Takeaways

- Correlate account creation, UID records and privilege configuration.
- Multiple independent artifacts are stronger evidence than a suspicious username alone.

## Flag

`CYBERHEROCTF{svc_monitor, 1008}`
