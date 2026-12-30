# Network Data Sanitizer

**Beta (v0.5.0).** Clean your network configs, show outputs and logs before you share them with an AI or with vendor support.

This tool runs on your own PC and has two modes:

- **For AI:** removes secrets and replaces addresses and names with consistent fake ones. It then restores your real values in the AI's answer.
- **For TAC:** removes only the secrets, so the vendor's support engineer still sees the real network.

> **It cannot promise that nothing leaks.** It catches the patterns it knows. Always read the sanitized text before you share it, and follow your company's rules on what may be shared.

## The two modes

| | For AI (default) | For TAC |
|---|---|---|
| Use it for | Asking an AI | A vendor support case |
| Passwords, keys, SNMP communities, certificates | Removed | Removed |
| Your own list of sensitive words | Removed | Removed |
| IP addresses, AS numbers, MAC addresses | Replaced with fake ones | **Stay real** |
| Hostnames, usernames, VLAN, VRF, ACL and policy names | Replaced with fake ones | **Stay real** |
| Descriptions, comments and banners | Masked (you can turn this off) | **Stay real** |
| Restoring real values in the answer | Yes, except secrets | Not needed |

> **Do not paste TAC output into an AI.** It shows the real network. Send it only to the vendor's support case, if your company allows that.

### Example

| Your config | For AI | For TAC |
|---|---|---|
| `hostname CORE-LAB-R1` | `hostname NODE_001` | `hostname CORE-LAB-R1` |
| `ip address 10.20.30.1 255.255.255.0` | `ip address 10.143.87.1 255.255.255.0` | `ip address 10.20.30.1 255.255.255.0` |
| `snmp-server community MyS3cret RO` | `snmp-server community <SECRET_REMOVED_001> RO` | `snmp-server community <SECRET_REMOVED_001> RO` |

In For AI mode, the fake addresses are different in every session. Subnet relationships are kept: two private subnets inside the same /16 are still inside the same /16 afterwards.

<img width="1736" height="721" alt="Screenshot_30-12-2026_145147_127 0 0 1" src="https://github.com/user-attachments/assets/6fb624b9-b33b-4fe3-8572-1f8dba37e6c4" />

## Features

- Two modes: For AI and For TAC
- One mapping across all files in a run, so the same device gets the same fake name everywhere (For AI)
- Passwords, keys and SNMP communities are removed and never restored
- A leak check that blocks copying when a line looks suspicious, or holds a long random-looking value
- Recognises vendors it does not support and blocks their export until you accept the risk
- Side-by-side comparison with the original
- Restores real values in the AI's answer, and warns about names and addresses the AI made up (For AI)
- Audit receipt with the mode, counts and file hashes, but no real values
- Web page and command line
- Listens on `127.0.0.1` only, and refuses requests from other websites

## Supported vendors

| Vendor | Status |
|---|---|
| Cisco IOS / IOS-XE | Supported |
| FortiGate | Supported |
| Extreme EXOS | Supported |
| Cisco NX-OS, Cisco ASA/FTD, Cisco IOS XR, Juniper Junos, Arista EOS | **Not supported.** Recognised, and the export is blocked until you accept the risk. |
| Anything else | **Not supported.** Blocked the same way when the text is not recognised. |

Secrets can remain in the output of an unsupported vendor without being flagged. Accept that risk only after you have read the whole output. Other systems that copy the Cisco IOS command style, and short snippets that look the same on both, can still be taken for Cisco IOS, so check the vendor name on the page.

More vendors are planned.

## Test score

`tests/leakset` holds made-up lines for each supported vendor. They run with every change. This is the score of this version:

| Vendor | Secrets | Removed | Export blocked | Leaked without a warning | Names | Masked | Normal lines | Blocked for no reason |
|---|---|---|---|---|---|---|---|---|
| Cisco IOS / IOS-XE | 325 | 302 | 23 | 0 | 102 | 102 | 235 | 3 |
| FortiGate | 192 | 177 | 15 | 0 | 63 | 63 | 171 | 0 |
| Extreme EXOS | 175 | 167 | 8 | 0 | 97 | 97 | 192 | 0 |

Unsupported vendors: 52 of 52 samples were recognised and blocked.

- **Export blocked** means the secret is still there, but the line is flagged and nothing can be copied until you act.
- No line in the set leaks without a warning in this version. Any that does is listed in [`known_gaps.txt`](tests/leakset/known_gaps.txt).
- The people who wrote the rules also wrote these lines, so expect a lower score on real configs. On 106 new secret lines written after the rules, 4 leaked without a warning, and those were then added to the set.
- A password that is an ordinary word, in a command the tool does not know, is not flagged.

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

Open `http://127.0.0.1:8000/` in your browser. Press **Ctrl+C** in the PowerShell window to stop.

Choose **For AI** or **For TAC** under **Mode** in Step 1. On the command line, For AI is the default; add `--mode tac` for TAC:

```powershell
python cli.py sanitize router1.cfg --out-dir sanitized_out --mode tac
```

## Known limits

- While the app runs, anyone else signed in to the same computer can open it. On a shared computer, turn on the [access key](USER_GUIDE.md#shared-computers).
- In For TAC mode, everything except secrets and your sensitive words stays visible.
- In For AI mode, the last number of every IPv4 address, subnet masks, VLAN IDs and interface names stay visible.
- The network design itself stays visible, and could identify a customer.
- Names in ordinary text are only masked if you list them as sensitive words.

Read the [user guide](USER_GUIDE.md) before your first real use. It has the full list and the command-line options.

## Run the tests

```powershell
python -m unittest discover -s tests -t .
```

To see the test score and every line that is not a clean result:

```powershell
python -m tests.score --list
```

## Report a problem

- **A secret or name got through:** follow [SECURITY.md](SECURITY.md).
- **Anything else:** open an issue.

**Never post a real config, address, name or password.** Rebuild the problem with invented values first.

## Licence

[Apache License 2.0](LICENSE). Provided as is, without warranty.

Not affiliated with or endorsed by Cisco, Fortinet or Extreme Networks. Their names are trademarks of their owners.
