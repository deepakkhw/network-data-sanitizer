# Network Data Sanitizer: user guide

For version 0.5.0 on Windows.

This tool replaces the sensitive values in your configs and logs with fake ones, so you can ask an AI about them. It then puts your real values back into the AI's answer. A second mode, [For TAC](#tac-mode), removes only the secrets, for vendor support cases. Everything runs on your own PC.

**It cannot promise that nothing leaks.** It catches the patterns it knows. You must read the sanitized text before you share it, and follow your company's rules on what may be shared. Please read [What it does not hide](#what-it-does-not-hide) before your first real use.

Supported: **Cisco IOS/IOS-XE, Cisco NX-OS, Cisco ASA, Cisco FTD, FortiGate and Extreme EXOS**. For FTD that means command line output and syslog, not exports from the management center (FMC). NX-OS, ASA and FTD are new and have only been checked with made-up lines, so read their output with extra care.

## Start the app

You need Python 3.12. Open PowerShell in the `network-sanitizer` folder.

First time only (this step needs internet):

```powershell
python -m pip install -r requirements.txt
```

Every time:

```powershell
python app.py
```

The window stays open; that is normal. Open `http://127.0.0.1:8000/` in your browser. To stop the app, press **Ctrl+C** in the PowerShell window.

### Shared computers

Only this PC can reach the app. But while it runs, anyone else signed in to the same PC, such as on a jump server, can open it too, and may see values from your session. On a shared PC, open `app.py` in a text editor, change `REQUIRE_ACCESS_KEY = False` to `True` and start the app again. It then prints a link with a new key at each start, and works only through that link.

## Use it

### 1. Input
1. Drop your files on the page, or paste text. Put related devices in **one run**, so the same value gets the same fake value in every file.
2. In **Additional sensitive words**, type customer, site, project and people's names, separated by commas. The tool cannot guess these. See [Choosing sensitive words](#choosing-sensitive-words).
3. Leave **Mode** on **For AI**. Leave **Mask Descriptions** ticked unless you need the AI to read the descriptions. Leave **Keep private IPs** off unless you need it; see [Keep private IPs](#keep-private-ips).
4. Click **Sanitize Configuration**.

### 2. Check, then copy
1. Read the message at the top:
   - **PASSED:** the tool found nothing left over. You still need to look.
   - **PASSED, with "Needs review" lines under it:** the tool does not know the layout of that output, so a name may still be visible. Copying is not blocked. Look at the lines it gives; if you see a name, add it to the sensitive words and sanitize again.
   - **BLOCKED, vendor not supported:** the tool has no rules for this vendor, so passwords may remain that nothing points at. Read the whole output. Tick **I read it and accept the risk** only if every line is safe.
   - **BLOCKED:** some lines may still hold a secret. Click **Show line** for each one. If it is a real secret or name, add it to the sensitive words and sanitize again. Tick **Override** only if the line is safe, because it is exported exactly as shown.
2. Read through the sanitized text. **Side-by-Side** compares it with the original. Search for the customer's name, site names and people's names.
3. Click **Copy Clean Bundle** and paste it into the AI. It includes a short note telling the AI how to read the fake values.
4. If you need a record, click **Download Audit Receipt**. It lists file fingerprints, counts, line numbers, the leak check result and your overrides. It holds no real values or file names.

### 3. Restore the answer
1. Paste the AI's answer into Step 3 and click **Restore Response**.
2. Read the warnings. Names and addresses the AI made up stay unchanged. If a new address fits one of your subnets, the page suggests the real one; click **Apply** only if it is right.
3. Placeholders such as `<SECRET_REMOVED_001>` are never restored. Type the real secret yourself, on the device.
4. **Check every command before you use it.** The answer is only a suggestion, and the tool never connects to a device.

> **Restore before you sanitize again.** Each run makes new fake values and forgets the old ones. After a new run, a Hard Wipe or closing the app, an older AI answer cannot be restored correctly: `NODE_001` may now be a different device. For the same reason, use only one browser tab.

### When you finish
Click **Hard Wipe**, then stop the app. **Hide Originals** hides the real values while you share your screen.

## Keep private IPs

Normally private IPv4 addresses are replaced too. Tick **Keep private IPs** in Step 1 when you want the AI's answer to show the same addresses as your device. Use it for a lab, or when the customer allows it: the AI then sees the real internal addressing plan.

- **Stays real:** IPv4 addresses in 10.0.0.0/8, 172.16.0.0/12 and 192.168.0.0/16.
- **Still replaced:** public IPv4 addresses, all IPv6 addresses (also private ones), AS numbers, MAC addresses and names. Secrets are still removed.
- In Step 3, a private address that was not in your input still gets a warning.
- The page and the receipt show that private addresses were kept. Hard Wipe turns the option off again.

## TAC mode

Use this when you open a support case and the vendor's engineer needs to see the real network. In Step 1, set **Mode** to **For TAC**, then sanitize, check and copy as usual.

| Removed | Stays real |
|---|---|
| Passwords, password hashes, pre-shared keys, routing and RADIUS/TACACS keys | IP addresses, AS numbers, MAC addresses |
| SNMP communities and SNMPv3 passwords | Hostnames, usernames, domains, serial numbers |
| Private keys and certificates | VRF, VLAN, ACL, object and policy names |
| Your sensitive words | Descriptions, comments and banners |

- **Do not paste TAC output into an AI.** It shows your customer's real network. Send it only to the vendor's support case, if your company allows that.
- Step 3 is switched off, because there is nothing to restore.
- If a password is also used as a name (for example a user called `plum` with the password `plum`), the name is removed too.
- A description with a word such as "password" in it may be flagged. Read the line, then tick **Override** if it is safe.
- Some lines are flagged because the tool can only guess: DHCP option 43 text, words after `run script`, folders in a FortiGate threat feed address, and text such as "login with ...". If the value is secret, add it to the sensitive words and sanitize again.
- The receipt records which mode you used. Hard Wipe sets the mode back to **For AI**.

## What changes (For AI mode)

| In your config | Becomes | Restored? |
|---|---|---|
| Private IPv4 address | Another private address; the last number stays (unchanged if you tick Keep private IPs) | Yes |
| Public IPv4 address | A documentation address such as `192.0.2.144`; the last number stays | Yes |
| IPv6 address | `2001:db8:...` | Yes |
| BGP AS number | A private AS number | Yes |
| Hostname, username, VRF, VLAN, ACL, object, policy | `NODE_001`, `USER_001`, `VLAN_001` ... | Yes |
| MAC address, domain, email, serial number | A fake MAC or a numbered name | Yes |
| Description, comment, banner, SNMP location and contact | `<DESC_001>` | Yes |
| Password, key, SNMP community, your sensitive words | `<SECRET_REMOVED_001>` | **Never** |
| Certificate or private key | The whole block is removed | **Never** |

The same secret always gets the same number within a run, so the AI can still spot a password mismatch. `<SECRET_UNCOMPARABLE_001>` means the secret was hashed or encrypted and cannot be compared.

## What it does not hide

**These stay visible on purpose**
- The last number of every IPv4 address, and all subnet masks.
- VLAN ID numbers, interface names, software versions, dates and times.
- The design itself: subnets, routing, number of devices. Someone who knows the network may recognize it.

**These can slip through, even when the leak check passes**
- **Names in ordinary text.** In a log line such as `Call Jane Smith at Plum Bank Leeds`, nothing is masked unless you list the words.
- **Names in commands the tool does not know.** The same applies: list the words. A "Needs review" warning points at many of these places, but not all of them.
- **Phone numbers, ticket numbers and street addresses** outside descriptions and banners.
- **A password that is an ordinary word**, in a command the tool does not know. Long random-looking values are flagged even there, but at least 1 in 4 random values of 16 characters, and most shorter ones, are missed.
- **Everything in a description**, apart from addresses and names it already knows, if you untick Mask Descriptions.

**Other vendors are not supported.** Cisco IOS XR, Juniper Junos, Arista EOS and text the tool does not recognise are blocked until you accept the risk, because hostnames, usernames and even passwords can remain without being flagged. Other systems that copy the Cisco IOS command style, and short snippets that look the same on both, can be taken for Cisco IOS and are not blocked: check the vendor name at the top of the page.

**On your PC**
- Windows clipboard history (**Win+V**) may keep configs you copied. Clear it, or turn it off.
- Hard Wipe clears the page and the app's data, but Python cannot guarantee that memory is overwritten. Closing the app is safer.
- The receipt says the app made no network calls. That is the app's own statement; you can check it by working with the network disconnected.

## Choosing sensitive words

- Upper and lower case do not matter.
- A word is found on its own or next to spaces and punctuation: `PlumBank` also covers `my-PlumBank-share` and `plumbank_leeds`.
- It is **not** removed from inside a longer word. `PlumBankShare` blocks the export instead; add `PlumBankShare` as its own word.
- List each spelling: `PlumBank` does not cover `Plum Bank`.
- They are treated as secrets, so they are never restored in the answer.

## Command line

It uses the same rules, but can only sanitize. To restore an answer, use the web page.

```powershell
python cli.py sanitize router1.cfg switch1.cfg --out-dir sanitized_out --receipt audit.json --include-ai-note --sensitive-word PlumBank
```

- For TAC mode, add `--mode tac`.
- To leave private IPv4 addresses real, add `--keep-private-ips`.
- The results are `file_1.txt`, `file_2.txt` and so on, in the order you listed the files.
- If lines are flagged, no sanitized text is written. Check them in your original file. To accept a safe line, run the command again with `--override file_1:42` added.
- `--override file_1:0` accepts the risk of a whole file from an unsupported vendor. The receipt records it.
- To see every option, run `python cli.py sanitize --help`.

## If something goes wrong

| You see | Do this |
|---|---|
| `python` is not recognized | Install Python 3.12 and tick "Add python.exe to PATH" |
| `No module named ...` | Run the first-time step again |
| "error while attempting to bind on address" (port 8000) | The app is probably already running in another window. Stop that one with **Ctrl+C**, then start again |
| "This page has no valid access key" (only when the key is turned on) | Open the full link from the PowerShell window. After a restart, use the new link |
| "Input changed: the result below is out of date" | Click **Sanitize Configuration** again |
| "Local server error" | Check that the PowerShell window is still running the app |
| Page says "Preview only" | The input is over 1 MB. All of it is still sanitized. To change it, edit the file and add it again |
| Ctrl+F misses lines you know are there | Use the viewer's own search box; only the lines on screen are drawn |

Found a value that got through? Write down the type of command, and **report it with an invented value, never the real one**.
