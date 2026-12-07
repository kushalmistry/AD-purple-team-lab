# AD Purple Team Lab

![detections](https://github.com/kushalmistry/AD-purple-team-lab/actions/workflows/detections.yml/badge.svg)

Detection engineering against common Active Directory attack techniques, built and validated
in an isolated home lab. Each technique is emulated from an attacker host, the resulting
Windows telemetry is captured from the domain controller, and a Sigma detection is written
and **automatically tested in CI** against both true-positive and benign events.

> Attack emulation follows the TCM Security *Practical Ethical Hacking* AD sections. This
> repository contains the defensive side: logging configuration, detections, tests, and
> write-ups.

## Detection coverage

Each detection is validated end to end against telemetry captured from live attacks in the
lab. Every rule links to a write-up with the attack commands, the captured events, and the
signal-from-noise analysis.

| Technique | ATT&CK | Rule | Data source | Write-up |
|---|---|---|---|---|
| Kerberoasting | [T1558.003](https://attack.mitre.org/techniques/T1558/003/) | [rule](detections/kerberoasting_rc4_tgs_request.yml) | Security 4769 | [docs](docs/detections/kerberoasting.md) |
| AS-REP roasting | [T1558.004](https://attack.mitre.org/techniques/T1558/004/) | [rule](detections/asrep_roasting_no_preauth.yml) | Security 4768 | [docs](docs/detections/asrep-roasting.md) |
| DCSync | [T1003.006](https://attack.mitre.org/techniques/T1003/006/) | [rule](detections/dcsync_replication_by_non_dc.yml) | Security 4662 | [docs](docs/detections/dcsync.md) |

### Highlight

For DCSync, the rule isolated the **24** malicious replication events out of **1,337** total
Event 4662 records in a one-hour window, filtering the single legitimate DC replication. See
the [DCSync write-up](docs/detections/dcsync.md).

## How it works

```mermaid
flowchart LR
    A[Attacker host: emulate technique] --> B[Windows DC / workstation]
    B -->|Security / System logs| C[Export-LabEvents.ps1]
    C -->|JSONL fixtures| D[tests/fixtures]
    E[Sigma rules] --> F[CI: sigma check]
    E --> G[CI: pytest replay]
    D --> G
    E --> H[CI: pySigma to Splunk SPL]
```

1. **Detections** are written in [Sigma](https://github.com/SigmaHQ/sigma), so they are
   SIEM-agnostic.
2. **Fixtures** are flattened Windows events (JSON Lines). Each rule has a `positive.jsonl`
   (must fire) and a `negative.jsonl` (must stay silent). These are real captured events; see
   [`tests/fixtures/README.md`](tests/fixtures/README.md) for provenance.
3. **`tools/sigma_lite.py`** is a small Sigma evaluator that replays fixtures against rules
   offline, so detection logic is unit-tested like code.
4. **CI** validates every rule with `sigma check`, runs the replay tests, and converts the
   rules to Splunk SPL with pySigma.

## Repo layout

```
detections/           Sigma rules
tests/fixtures/        Positive and negative events per rule
tests/                 Replay tests and evaluator unit tests
tools/sigma_lite.py    Offline Sigma evaluator
scripts/               Export-LabEvents.ps1 (Windows log export to JSONL)
lab/                   Lab topology and logging setup
docs/detections/       Per-detection write-ups
```

## Run locally

```bash
pip install -r requirements.txt
pytest -v                                   # replay all fixtures
sigma check detections/                     # validate rules
sigma convert -t splunk --without-pipeline detections/
python tools/sigma_lite.py events.jsonl     # hunt over an exported log file
```

## Lab

See [`lab/README.md`](lab/README.md) for topology and
[`lab/logging-setup.md`](lab/logging-setup.md) for the audit policy, SACL, and Sysmon
configuration the rules depend on.

## Disclaimer

All activity was performed in an isolated lab I own. Fixtures contain only lab data
(`lab.local`). Do not run these techniques against systems you are not authorized to test.
