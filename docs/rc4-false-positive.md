# Tuning note: benign RC4 tickets and the Kerberoasting rule

## Observation

During logging validation, a benign `klist get MSSQLSvc/DC01.lab.local:1433` request (no
attack tooling involved) produced an Event 4769 with encryption type `0x17` (RC4), which the
Kerberoasting rule would flag as a false positive.

## Root cause

The service account `svc_sql` has no `msDS-SupportedEncryptionTypes` value set, so the KDC
falls back to issuing RC4 service tickets. This is common in real environments and is exactly
why Kerberoasting remains effective: the crackable RC4 ticket is available by default.

## Options

| Option | Action | Trade-off |
|---|---|---|
| Harden (preferred) | Set service accounts to AES-only | RC4 becomes genuinely abnormal, so the detection gets stronger. Attackers then receive AES tickets, so pair this with a volume-based rule (many 4769s from one principal in a short window). |
| Baseline | Filter known RC4-only service accounts in the rule | Quick, but creates exceptions an attacker can hide behind. |

## Takeaway

The false positive is real but is a symptom of a misconfiguration, not a flaw in the
detection. Removing RC4 from service accounts fixes the noise and reduces the attack surface
at the same time, which is the outcome a detection engineer should push for rather than
simply suppressing the alert.
