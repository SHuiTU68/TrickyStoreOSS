# Tricky Store OSS-RS

*A trick of Keystore they forgot to hide.*

A fully open-source, FOSS alternative to the proprietary [TrickyStore](https://github.com/5ec1cff/TrickyStore) Magisk module.

---

## Why this exists

TrickyStore's author has a track record of [violations and questionable practices](docs/5ec1cff-violations.md)

So this is a complete rewrite from scratch, built on:

- The projects credited in [Acknowledgements](#acknowledgements)
- Official changelogs and the expected behavior of newer releases
- Original fixes and features carried over from an earlier fork of the old codebase

Licensed under **GPLv3** and it stays that way.

---

## Features

- 100% FOSS, no closed-source components
- Matches the proprietary implementation's behavior and feature set as closely as possible

## Requirements

- Android 10+

---

## Installation

1. Flash the module and reboot
2. *(Optional)* Place an unrevoked hardware keybox at `/data/adb/tricky_store/keybox.xml` for extended integrity
3. *(Optional)* Customize target packages in `/data/adb/tricky_store/target.txt`
4. *(Optional)* Customize the security patch level in `/data/adb/tricky_store/security_patch.txt`

All config files take effect immediately — no reboot needed after step 1.

---

## Configuration

### `keybox.xml`

```xml
<?xml version="1.0"?>
<AndroidAttestation>
    <NumberOfKeyboxes>1</NumberOfKeyboxes>
    <Keybox DeviceID="...">
        <Key algorithm="ecdsa|rsa">
            <PrivateKey format="pem">
-----BEGIN EC PRIVATE KEY-----
...
-----END EC PRIVATE KEY-----
            </PrivateKey>
            <CertificateChain>
                <NumberOfCertificates>...</NumberOfCertificates>
                <Certificate format="pem">
-----BEGIN CERTIFICATE-----
...
-----END CERTIFICATE-----
                </Certificate>
                <!-- more certificates -->
            </CertificateChain>
        </Key>
    </Keybox>
</AndroidAttestation>
```

### `target.txt` — mode selection

Tricky Store OSS-RS supports two modes: **leaf certificate hacking** and **certificate generation**. On TEE-broken devices, leaf hacking won't work since the leaf certificate can't be retrieved from TEE. The module picks the right mode automatically per device.

Override per package with a suffix:

| Suffix | Behavior |
|--------|----------|
| *(none)* | Automatic mode |
| `?` | Force leaf hacking |
| `!` | Force certificate generation |

```
# target.txt
com.google.android.gsf              # automatic
io.github.vvb2060.keyattestation?   # leaf hacking
com.google.android.gms!             # certificate generation
```

### `security_patch.txt`

Optional. Lives at `/data/adb/tricky_store/security_patch.txt`. It sets the three patch levels a spoofed attestation reports: `osPatchLevel` (system), `vendorPatchLevel`, and `bootPatchLevel`. It only changes KeyAttestation output, not system properties. Changes apply on save, so no reboot is needed.

Lines starting with `#` are comments, and blank lines are ignored.

#### Global and per-package

Settings above a package header are considered global and is the default for every app. A package header (`[package.name]`) on its own line targets one app; everything below it applies only to that app until the next header. This lets you give different apps different dates, for example an old system date for `com.google.android.gms` and a recent one everywhere else.

A package inherits anything it does not set from the global block. For example: `[com.google.android.gms]` block that sets only `system=` still picks up the global `vendor=` and `boot=`.

#### Keys and dates

The keys are `system`, `vendor`, `boot`, and `all`. `all` sets all three at once and any single key overrides it.

Dates can be written as `YYYY-MM-DD`, `YYYYMMDD`, or `YYYYMM`. `YYYY`, `MM`, and `DD` work as placeholders for the current year, month, and day; they resolve on every attestation, so `YYYY-MM-05` always lands on the 5th of the current month.

#### Special keywords

- `no` omits that patch level tag entirely. The attestation reports nothing for it.
- `device_default` keeps the device's real value for that component.
- `prop` mirrors the system security-patch prop (`ro.build.version.security_patch`). It is kept for backward compatibility; `device_default` is the more accurate name for new configs.

#### Examples

Simple form, one date for all three levels:

```
20241101
```

Per partition:

```
# system patch level
system=202411
# report nothing for boot
boot=no
# vendor, alternate date format
vendor=2024-11-01
# keep the device's real boot level instead
# boot=device_default
```

Per-package overrides:

```
# global default for every app
system=YYYY-MM-05
vendor=device_default
boot=no

# GMS needs the old print date for a legacy <A13 STRONG verdict
[com.google.android.gms]
system=2024-10-01

# a demo app with its own set
[org.app.demo]
all=2025-09-15
boot=device_default
```

GMS overrides only `system`; it inherits `vendor=device_default` and `boot=no` from the global block. The demo app sets all three to `2025-09-15` via `all`, then carves boot back out to the real device value.

> This only affects KeyAttestation results. Use [`hide_props.txt`](#hide_propstxt--global-property-spoofing) if you also need to change system properties.

---

### `hide_props.txt` — global property spoofing

Optional. Lives at `/data/adb/tricky_store/hide_props.txt`. It spoofs system properties **globally** (every process on the device sees the spoofed value), which is what most root/bootloader detectors actually read. It is applied once at boot, and only writes properties whose value actually differs, so the cost is negligible.

```sh
# One name=value per line; # starts a comment.
ro.boot.verifiedbootstate=green
ro.boot.flash.locked=1
ro.debuggable=0
ro.build.type=user

# Behaviour switches (keys without a dot):
adb=off     # disable USB debugging at boot (adb_enabled = 0)
usb=none    # set the USB configuration to `none` (no MTP/ADB data functions)
```

Writes go through `resetprop` (never `SystemProperties.set`), because `ro.*` properties are read-only once init has set them and a plain set would silently fail; `resetprop` also edits the property area directly, leaving no detectable "property changed" trace. Remove a line and reboot to stop spoofing that property. The module ships a default file with a sensible set of bootloader/root and build-state properties plus the `adb=off` / `usb=none` switches.

A line with no `=` clears that property in place (it is rewritten to the empty string) instead of deleting it. Deleting zeroes the record and its trie node, which leaves an allocation hole in `/dev/__properties__`; property-area integrity scans report that hole as resetprop-style tampering, while an empty value reads as unset to value-based checks.

> `usb=none` also sets `persist.sys.usb.config`, so re-enabling USB requires clearing that property (or editing the file and rebooting the device after removing that line).

---

## Contributing

PRs welcome. Thanks for backing real open-source work.

## Acknowledgements

- [BootloaderSpoofer](https://github.com/chiteroman/BootloaderSpoofer) *(dead, relies on forks/mirrors)*
- [FrameworkPatch](https://github.com/chiteroman/FrameworkPatch) *(dead, relies on forks/mirrors)*
- [KeyAttestation](https://github.com/vvb2060/KeyAttestation)
- [KeystoreInjection](https://github.com/aviraxp/Zygisk-KeystoreInjection)
- [PLTI](https://github.com/PerformanC/PLTI)
- [LSPosed](https://github.com/LSPosed/LSPosed)
- [PlayIntegrityFork](https://github.com/osm0sis/PlayIntegrityFork)