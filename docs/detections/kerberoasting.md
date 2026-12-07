# Kerberoasting (T1558.003)

| | |
|---|---|
| Rule | [`detections/kerberoasting_rc4_tgs_request.yml`](../../detections/kerberoasting_rc4_tgs_request.yml) |
| Data source | Windows Security, Event 4769 (Kerberos service ticket requested) |
| Severity | Medium |
| Status | Validated against captured lab telemetry |

## What it detects

Any authenticated domain user can request a Kerberos service ticket (TGS) for an account
that has a Service Principal Name (SPN). The ticket is encrypted with a hash of the service
account's password, so an attacker requests it, takes it offline, and cracks it with a
wordlist. Cracking happens off the network, so the only observable step is the ticket
**request**. This rule flags Event 4769 where the encryption type is RC4 (`0x17`) and the
service is a user account (excluding machine accounts ending in `$` and `krbtgt`).

## Lab emulation

Run from Kali as `jsmith`, an ordinary domain user with no special privileges:

```bash
impacket-GetUserSPNs lab.local/jsmith -dc-ip 10.10.10.10                                      # enumerate SPNs
impacket-GetUserSPNs lab.local/jsmith -dc-ip 10.10.10.10 -request -outputfile kerb-hashes.txt # request tickets
```

The requested ticket is returned as `$krb5tgs$23$*svc_sql$LAB.LOCAL$...`, where `23`
indicates RC4.

![Enumerating the svc_sql SPN as an ordinary user](../img/kerberoasting-recon.png)

![The requested ticket hash prefix: $krb5tgs$23$ (RC4)](../img/kerberoasting-hash.png)

## Result

Events were exported from the DC with [`scripts/Export-LabEvents.ps1`](../../scripts/Export-LabEvents.ps1)
and replayed through [`tools/sigma_lite.py`](../../tools/sigma_lite.py).

Out of **39** Event 4769 records in the window, the rule fired on exactly **1**: the
`svc_sql` RC4 request.

| Signal | Observation |
|---|---|
| Encryption spread | 38 x `0x12` (AES), **1 x `0x17` (RC4)** -- the attack was the only RC4 ticket |
| Source IP spread | 25 from the DC itself, 13 from the workstation, **1 from Kali (10.10.10.99)** |

Two independent signals (only RC4, only from the attacker host) point at the same event,
which makes the detection precise and defensible.

![sigma_lite: 1 hit out of 39 events](../img/kerberoasting-detection.png)

## Known false positive

A benign `klist` request against the same SPN also produces an RC4 ticket, because the
service account has no `msDS-SupportedEncryptionTypes` set and the KDC falls back to RC4.
See [the RC4 false-positive note](../rc4-false-positive.md). The fix (below) removes the
false positive and strengthens the detection at the same time.

## Hardening

- Set service accounts to AES-only (`msDS-SupportedEncryptionTypes`) so any RC4 request
  becomes genuinely abnormal.
- Use long/random (25+ character) or gMSA-managed passwords so a captured ticket cannot be
  cracked offline.
