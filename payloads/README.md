# Payload samples (password-protected)

Malware samples captured by the honeypot. Every sample is inside a 7z archive with
AES-256 encryption and encrypted headers. The archive password is **`infected`**
(research convention). Do not execute any sample. Scan statically only.

## Current state

No archives are published at the moment. Samples are added on request: when an analysis is
requested, the sample's archive `<sha256>.7z` is uploaded here, scanned by the workflow, and removed
once its analysis and rules are committed. `INDEX.csv` keeps a row for every sample with its status.
The encrypted master copy of every sample is on the store host, not in this repository.

## Unpack

```bash
7z x -pinfected payloads/<platform>/<kind>/<family>/<YYYY-MM>/part-NN.7z -o<dest>
```

Members are named by content: `<sha256><ext>`. The directory layout inside an archive
is `<platform>/<kind>/<family>/<YYYY-MM>/`, the same as the path above.

## Layout

```
payloads/<platform>/<kind>/<family>/<YYYY-MM>/part-NN.7z
```

- platform: windows, linux, cross-platform, unknown
- kind: dll, exe, elf, shell, python, php, powershell, archive, text, binary
- family: `unknown` unless a family is attributed (none yet)
- YYYY-MM: month of the file's modification time in the capture store (UTC)

## Index

`payloads/INDEX.csv` has one row per sample:

| column | meaning |
|---|---|
| sha256 / md5 | content hashes (md5 may be empty if not recorded) |
| size_bytes | size of the sample |
| kind, platform, family | layout keys (see above) |
| verdict | YARA rule names from the local ruleset; `none` = scanned, no match; empty = not scanned |
| first_seen | date of the file's modification time in the capture store (UTC), not the first sensor event |
| source_sensor | capture source (dionaea, cowrie, zeek-proxy-extract) |
| archive / member | archive path in this repository and the member name inside it |

Samples in index: **3354**. Archives: **51**. Generated 2026-11-30 22:06Z.

## Totals by platform and kind

| platform | kind | samples |
|---|---|---:|
| cross-platform | archive | 2 |
| cross-platform | php | 6 |
| cross-platform | python | 6 |
| linux | elf | 5 |
| linux | shell | 19 |
| unknown | binary | 8 |
| unknown | text | 2 |
| windows | dll | 3305 |
| windows | powershell | 1 |

## Archives

| archive | samples | archive bytes |
|---|---:|---:|
| `payloads/cross-platform/archive/unknown/2026-11/part-01.7z` | 2 | 1743 |
| `payloads/cross-platform/php/unknown/2026-11/part-01.7z` | 6 | 911 |
| `payloads/cross-platform/python/unknown/2026-11/part-01.7z` | 6 | 1071 |
| `payloads/linux/elf/unknown/2026-10/part-01.7z` | 4 | 455472 |
| `payloads/linux/elf/unknown/2026-11/part-01.7z` | 1 | 130706 |
| `payloads/linux/shell/unknown/2026-11/part-01.7z` | 19 | 4319 |
| `payloads/unknown/binary/unknown/2026-11/part-01.7z` | 8 | 2415 |
| `payloads/unknown/text/unknown/2026-11/part-01.7z` | 2 | 494 |
| `payloads/windows/dll/unknown/2026-10/part-01.7z` | 79 | 15263234 |
| `payloads/windows/dll/unknown/2026-10/part-02.7z` | 79 | 11956546 |
| `payloads/windows/dll/unknown/2026-10/part-03.7z` | 79 | 13485874 |
| `payloads/windows/dll/unknown/2026-10/part-04.7z` | 79 | 14900258 |
| `payloads/windows/dll/unknown/2026-10/part-05.7z` | 79 | 15271842 |
| `payloads/windows/dll/unknown/2026-10/part-06.7z` | 79 | 13548818 |
| `payloads/windows/dll/unknown/2026-10/part-07.7z` | 79 | 17388914 |
| `payloads/windows/dll/unknown/2026-10/part-08.7z` | 79 | 16647026 |
| `payloads/windows/dll/unknown/2026-10/part-09.7z` | 79 | 13773890 |
| `payloads/windows/dll/unknown/2026-10/part-10.7z` | 79 | 17587058 |
| `payloads/windows/dll/unknown/2026-10/part-11.7z` | 79 | 17411170 |
| `payloads/windows/dll/unknown/2026-10/part-12.7z` | 79 | 12945458 |
| `payloads/windows/dll/unknown/2026-10/part-13.7z` | 79 | 14926130 |
| `payloads/windows/dll/unknown/2026-10/part-14.7z` | 79 | 14369746 |
| `payloads/windows/dll/unknown/2026-10/part-15.7z` | 79 | 15736802 |
| `payloads/windows/dll/unknown/2026-10/part-16.7z` | 79 | 11147474 |
| `payloads/windows/dll/unknown/2026-10/part-17.7z` | 79 | 14244562 |
| `payloads/windows/dll/unknown/2026-10/part-18.7z` | 79 | 13449682 |
| `payloads/windows/dll/unknown/2026-10/part-19.7z` | 79 | 12902034 |
| `payloads/windows/dll/unknown/2026-10/part-20.7z` | 79 | 14815522 |
| `payloads/windows/dll/unknown/2026-10/part-21.7z` | 79 | 16416866 |
| `payloads/windows/dll/unknown/2026-10/part-22.7z` | 73 | 9921649 |
| `payloads/windows/dll/unknown/2026-11/part-01.7z` | 79 | 17103074 |
| `payloads/windows/dll/unknown/2026-11/part-02.7z` | 79 | 14667282 |
| `payloads/windows/dll/unknown/2026-11/part-03.7z` | 79 | 14498754 |
| `payloads/windows/dll/unknown/2026-11/part-04.7z` | 80 | 14512786 |
| `payloads/windows/dll/unknown/2026-11/part-05.7z` | 79 | 13197810 |
| `payloads/windows/dll/unknown/2026-11/part-06.7z` | 79 | 19852050 |
| `payloads/windows/dll/unknown/2026-11/part-07.7z` | 79 | 14985730 |
| `payloads/windows/dll/unknown/2026-11/part-08.7z` | 79 | 16041202 |
| `payloads/windows/dll/unknown/2026-11/part-09.7z` | 80 | 14701922 |
| `payloads/windows/dll/unknown/2026-11/part-10.7z` | 79 | 15619522 |
| `payloads/windows/dll/unknown/2026-11/part-11.7z` | 80 | 15567218 |
| `payloads/windows/dll/unknown/2026-11/part-12.7z` | 79 | 20380082 |
| `payloads/windows/dll/unknown/2026-11/part-13.7z` | 79 | 15758466 |
| `payloads/windows/dll/unknown/2026-11/part-14.7z` | 79 | 14378322 |
| `payloads/windows/dll/unknown/2026-11/part-15.7z` | 81 | 14824722 |
| `payloads/windows/dll/unknown/2026-11/part-16.7z` | 79 | 12364482 |
| `payloads/windows/dll/unknown/2026-11/part-17.7z` | 79 | 14585074 |
| `payloads/windows/dll/unknown/2026-11/part-18.7z` | 79 | 13784018 |
| `payloads/windows/dll/unknown/2026-11/part-19.7z` | 79 | 16131842 |
| `payloads/windows/dll/unknown/2026-11/part-20.7z` | 67 | 13547041 |
| `payloads/windows/powershell/unknown/2026-11/part-01.7z` | 1 | 737 |

## Exclusions

- Truncated captures (the store kept a partial file) are not exported.
- Samples already present in this repository are not exported again.

## Scanning

`.github/workflows/payload-static-scan.yml` unpacks each archive on the runner with the
password above and runs YARA, ClamAV, capa and FLOSS statically. It attaches JSON and
markdown reports as a workflow artifact. Unpacked files are never uploaded.
