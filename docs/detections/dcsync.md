# DCSync (T1003.006)

| | |
|---|---|
| Rule | [`detections/dcsync_replication_by_non_dc.yml`](../../detections/dcsync_replication_by_non_dc.yml) |
| Data source | Windows Security, Event 4662 (operation on a directory object) |
| Severity | High |
| Status | Validated against captured lab telemetry |

## What it detects

Domain controllers replicate password data to one another using the "Replicating Directory
Changes" extended rights. DCSync abuses this: an attacker holding those rights asks a real DC
to replicate the directory secrets, and the DC returns password hashes, including `krbtgt`
(which enables Golden Ticket attacks). It requires high privilege, so it is a
post-compromise technique. There is no malware on the DC and no interactive logon, so it
resembles legitimate replication.

Detection depends on a SACL placed on the domain object so the DC logs Event 4662 whenever
the replication rights are exercised (see [`lab/logging-setup.md`](../../lab/logging-setup.md)).
The rule flags 4662 events that carry the replication GUIDs when the subject is **not** a DC
machine account.

## Lab emulation

Run from Kali as `Administrator`, simulating an attacker who has already compromised a
Domain Admin:

```bash
nxc smb 10.10.10.10 -u Administrator -p '<password>' --ntds   # DCSync via DRSUAPI replication
```

This dumped all 8 domain NTDS hashes, including `krbtgt` and `Administrator`.

![nxc --ntds authenticates and begins the replication dump (hashes cropped)](../img/dcsync-ntds.png)

## Result

This is the strongest demonstration in the set, because Event 4662 is extremely noisy and
the rule still isolates the attack cleanly.

| Layer | Count | Meaning |
|---|---|---|
| All 4662 events in one hour | **1,337** | 4662 fires constantly from normal DC activity |
| Events touching replication rights | 25 | SACL + GUID match cuts the noise sharply |
| From `Administrator` (attack) | **24** | flagged by the rule |
| From `DC01$` (legitimate replication) | 1 | filtered out because it is a DC machine account |

Out of 1,337 events the rule surfaced exactly the 24 malicious ones and ignored the single
legitimate DC replication.

| Field | Attack event | Why it fired |
|---|---|---|
| SubjectUserName | Administrator | not a DC machine account (no `$`) |
| AccessMask | `0x100` | control-access right exercised |
| Properties | `{1131f6ad-...}` | Replicating Directory Changes All GUID |
| ObjectServer | DS | Directory Service |

![sigma_lite: 24 hits isolated from 1,337 events](../img/dcsync-detection.png)

## Hardening

- Restrict the replication rights (`DS-Replication-Get-Changes*`) to DCs only and audit who
  holds them.
- Keep Domain Admins in a Tier-0 boundary and alert on any non-DC account using replication
  (this detection).
- Rotate the `krbtgt` password twice if a DCSync is confirmed.
