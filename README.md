# Network Data Sanitizer

**Beta (v0.4.0).** Ask an AI about your network configs without pasting the real values.

This tool runs on your own PC. It replaces sensitive values in configs, show outputs and logs with consistent fake ones, lets you check the result, then restores your real values in the AI's answer.

> **It cannot promise that nothing leaks.** It catches the patterns it knows. Always read the sanitized text before you share it, and follow your company's rules on what may be shared.

## Example

| Your config | What the AI sees |
|---|---|
| `hostname CORE-LAB-R1` | `hostname NODE_001` |
| `ip address 10.20.30.1 255.255.255.0` | `ip address 10.143.87.1 255.255.255.0` |
| `snmp-server community MyS3cret RO` | `snmp-server community <SECRET_REMOVED_001> RO` |

The fake addresses are different in every session. Subnet relationships are kept: two private subnets inside the same /16 are still inside the same /16 afterwards.
<img width="1736" height="721" alt="Screenshot_30-12-2026_145147_127 0 0 1" src="https://github.com/user-attachments/assets/6fb624b9-b33b-4fe3-8572-1f8dba37e6c4" />

## Features

- One mapping across all files in a run, so the same device gets the same fake name everywhere
- Passwords, keys and SNMP communities are removed and never restored
- A leak check that blocks copying when a line looks suspicious
- Side-by-side comparison with the original
- Restores real values in the AI's answer, and warns about names and addresses the AI made up
- Audit receipt with counts and file hashes, but no real values
- Web page and command line
- TAC mode for vendor support cases: removes only the secrets and keeps real addresses and names (do not paste that output into an AI)
- Listens on `127.0.0.1` only

## Supported vendors

| Vendor | Status |
|---|---|
| Cisco IOS / IOS-XE | Supported |
| FortiGate | Supported |
| Extreme EXOS | Supported |
| Anything else | **Not supported.** Secrets may remain without being flagged. Do not share that output. |

More vendors are planned.

## Install and run (Windows)

You need [Python 3.12](https://www.python.org/downloads/). Download this repository, then open PowerShell in its folder.

First time only:

```powershell
python -m pip install -r requirements.txt
```

Every time:

```powershell
python app.py
```

Then open <http://127.0.0.1:8000>. Press **Ctrl+C** in the PowerShell window to stop.

## Known limits

- The last number of every IPv4 address, subnet masks, VLAN IDs and interface names stay visible.
- The network design itself stays visible, and could identify a customer.
- Names in ordinary text are only masked if you list them as sensitive words.

Read the [user guide](USER_GUIDE.md) before your first real use. It has the full list and the command-line options.

## Run the tests

```powershell
python -m unittest discover -s tests -t .
```

## Report a problem

- **A secret or name got through:** follow [SECURITY.md](SECURITY.md).
- **Anything else:** open an issue.

**Never post a real config, address, name or password.** Rebuild the problem with invented values first.

## Licence

[Apache License 2.0](LICENSE). Provided as is, without warranty.

Not affiliated with or endorsed by Cisco, Fortinet or Extreme Networks. Their names are trademarks of their owners.
