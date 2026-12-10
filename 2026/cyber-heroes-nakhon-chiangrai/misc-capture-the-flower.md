# Miscellaneous — Capture The Flower

**CTF:** Cyber Heroes Nakhon Chiangrai CTF 2026  
**Category:** Miscellaneous  
**Flag:** `CYBERHEROCTF{3.8895238914,115.4350038104}`

## Description

The challenge supplies `flower.jpg` and asks for the location associated with the image.

## Solution

### Step 1 — Check metadata

```bash
exiftool flower.jpg
```

The image did not contain useful GPS, camera, author or timestamp metadata.

### Step 2 — Identify the original photograph

Reverse image searching identified the species as *Nepenthes lowii* (Low's pitcher plant). The matching source was [iNaturalist observation 344804095](https://www.inaturalist.org/observations/344804095), photo ID 628287859.

### Step 3 — Read the public coordinates

The observation API exposed these fields:

```json
{
  "location": "3.8895238914,115.4350038104",
  "geoprivacy": "obscured"
}
```

The obscured geoprivacy setting means these are displaced public coordinates, not the actual location of the plant. The challenge asks for the public coordinates; there is no need to recover the protected location.

## Takeaways

- Reverse image search can recover the source when EXIF metadata is missing.
- Distinguish obscured public data from actual coordinates and respect the source's privacy setting.

## Flag

`CYBERHEROCTF{3.8895238914,115.4350038104}`
