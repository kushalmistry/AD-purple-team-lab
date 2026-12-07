# AS-REP Roasting (T1558.004)

| | |
|---|---|
| Rule | [`detections/asrep_roasting_no_preauth.yml`](../../detections/asrep_roasting_no_preauth.yml) |
| Data source | Windows Security, Event 4768 (Kerberos TGT requested) |
| Severity | Medium |
| Status | Validated against captured lab telemetry |

## What it detects

Kerberos pre-authentication normally forces a client to prove it knows the password before
the DC returns anything crackable. An account with "Do not require Kerberos
pre-authentication" set hands a crackable AS-REP to anyone who asks, with **no credentials
required at all**, only the username. This rule flags Event 4768 (the initial TGT request)
where `PreAuthType` is `0`.

| | Kerberoasting | AS-REP Roasting |
|---|---|---|
| Target | accounts with an SPN | accounts with pre-auth disabled |
| Cracks | the service ticket (TGS) | the AS-REP |
| Needs a password? | yes (any user) | **no** |
| Event | 4769 | 4768 |

## Lab emulation

Run from Kali. The second form needs no credentials whatsoever:

```bash
# authenticated discovery (enumerates pre-auth-disabled accounts via LDAP)
impacket-GetNPUsers lab.local/jsmith -dc-ip 10.10.10.10 -request -outputfile asrep-hashes.txt

# unauthenticated, zero credentials -- only the username
echo svc_legacy > users.txt
impacket-GetNPUsers lab.local/ -dc-ip 10.10.10.10 -no-pass -usersfile users.txt
```

The target `svc_legacy` returns `$krb5asrep$23$...` and carries UAC `0x410200`, which
includes the `0x400000` "do not require pre-auth" bit.

![AS-REP hash obtained with zero credentials](../img/asrep-nopass.png)

## Result

Out of **5** Event 4768 records, the rule fired on **2**: both `svc_legacy` requests from
the attacker host. `PreAuthType` alone separates attack from benign.

| User | PreAuthType | Encryption | Source | Verdict |
|---|---|---|---|---|
| svc_legacy | **0** (none) | `0x17` RC4 | Kali (10.10.10.99) | attack x2 |
| Administrator | 2 (used) | `0x12` AES | DC | normal |
| DC01$ | 2 (used) | `0x12` AES | DC | normal |

Every legitimate logon proves the password first (`PreAuthType` 2). Only `svc_legacy` skips
it, and both of those requests came from Kali.

![sigma_lite: 2 hits out of 5 events](../img/asrep-detection.png)

## Hardening

- Remove "Do not require Kerberos pre-authentication" from all accounts; it is almost never
  genuinely needed.
- Audit the UAC `0x400000` flag across the domain.
- Use long/random passwords so a captured AS-REP cannot be cracked.
