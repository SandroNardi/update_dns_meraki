# Update DHCP DNS

A local web page that sets DHCP DNS servers on a VLAN for selected Meraki networks. The server listens on `127.0.0.1` only.

Choose an organization and a VLAN ID, then scan. The page shows a table of every appliance and switch network with its tags and the current DHCP for that VLAN. Select networks, enter a comma-separated DNS list, then apply to **MX security appliances** (appliance VLAN `dnsNameservers`) or **MS switches** (switch L3 interface DHCP `dnsCustomNameservers`).

There are two Python files: `meraki_api.py` (Dashboard SDK calls) and `server.py` (loopback HTTP and the page).

## Important notice

**This project is a demonstration**, provided for illustration and learning. It is an example of what can be built with the Meraki Dashboard API. It is provided **as is**, without warranty of any kind, as stated in the [MIT License](LICENSE).

**You remain responsible** for deciding whether to use it, whether it fits your network design and business needs, and whether using it complies with the laws and the regulatory, security, and privacy requirements that apply to you. It is up to you to review the code and validate its behavior in a lab before you run it against any network that matters.

- It is not production software, it is not supported, and it is not an official product of any vendor.
- Adapt it to your requirements and security policies before relying on it for anything.
- Use the least privilege the app needs, and only with systems you are authorized to access. This app **writes** DHCP DNS settings. Use a Dashboard API key whose administrator can change appliance and switch network configuration. Do not use a read-only key.
- After every apply, check the result in Dashboard yourself.
- The authors and contributors are not liable for any damage, data loss, service disruption, or other consequences of using or misusing this project.

## Requirements

- Python 3.11 or newer.
- Git, or a ZIP download of this repository.
- Outbound HTTPS to `api.meraki.com`.
- A Dashboard API key (40 hexadecimal characters) with permission to update appliance VLANs and/or switch L3 DHCP. API access must be enabled on the organization.

## Installation

Clone or unpack into this folder, then create a virtual environment.

### Windows (PowerShell)

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Activation is optional. The commands below call `.\.venv\Scripts\python.exe` directly.

### macOS / Linux

```bash
python3 -m venv .venv
./.venv/bin/python -m pip install -r requirements.txt
```

Activation is optional. The commands below call `./.venv/bin/python` directly.

`requirements.txt` installs only the `meraki` SDK.

## Configuration / credentials

The server reads `MK_CSM_KEY`. If that variable is missing, the page asks for one paste and holds it in process memory until you stop the server. The paste is not written to a file, the log, or the environment.

### Windows

```powershell
$k = Read-Host "Meraki Dashboard API key" -AsSecureString
$plain = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($k))
[Environment]::SetEnvironmentVariable("MK_CSM_KEY", $plain, "User")
Remove-Variable k, plain
```

Restart the terminal or IDE after setting a user variable. Check without printing the secret: `[bool]$env:MK_CSM_KEY`.

### macOS / Linux

Session only:

```bash
read -rs MK_CSM_KEY && export MK_CSM_KEY
```

A profile export stores the key as plaintext. Prefer a secret manager. Check without printing: `[ -n "$MK_CSM_KEY" ] && echo set`.

### Paste in the page

If `MK_CSM_KEY` is empty, or is set but is not a 40-character hexadecimal key, paste a key and select **Use key**. The page and the terminal say when the variable is set but invalid. Stopping the server drops the pasted key.

## Launch

Windows:

```powershell
.\.venv\Scripts\python.exe server.py
```

macOS / Linux:

```bash
./.venv/bin/python server.py
```

The server binds `127.0.0.1` starting at port 8765, then tries each later port through 8814. The terminal prints the URL that bound, then opens the browser. Press Ctrl+C to stop. If a scan or update is still running, the server waits for it to finish so a write is not cut off; press Ctrl+C again to quit at once.

## Command-line options

| Option | What it does |
| --- | --- |
| *(none)* | Try ports 8765–8814 and listen on the first free port. Open the browser. |
| `--port N` | Port to try first (`1024`–`65535`). A port inside the band is tried first, then the rest. A port outside the band is tried once. Invalid port: exit 2. |
| `--no-browser` | Do not open the browser. |

If every tried port is in use, the process prints how to pass `--port` and exits with code 1.

A client-facing flowchart of the page, the MX/MS skip rules, and the options you can choose is in [HOW-IT-WORKS.html](HOW-IT-WORKS.html). Open it from the **How it works** link in the page, or open the file in a browser.

## Using the application

1. If asked, paste an API key.
2. Select an organization. The page lists every network tag used by that organization, with the number of appliance/switch networks that carry it. Scan stays disabled until the tags have loaded.
3. Optional: tick one or more tags to narrow the scan, and choose **Has any selected tag** (default) or **Has all selected tags**. Tags match whole tag names exactly, including upper and lower case (`Lab` and `lab` are different tags). With no tag ticked, every appliance and switch network is scanned. If no network matches your choice, the scan stops with a message and reads nothing.
4. Enter the VLAN ID, then **Scan VLAN**. The table appears only after every network in scope has been read, and a line above it states the tag scope used. Organization, tags, and VLAN stay fixed until **Start over**. **Refresh selected** re-reads exactly the networks you selected and does not apply the tag filter again.
5. The table lists each network, its tags, and the MX and MS DHCP for that VLAN, sorted by network name. Click a column header to sort. Tick a checkbox or click anywhere on a row to select it. Selections stay when you sort or refresh. Use **Unselect all** or **Refresh selected**. A greyed-out row cannot be selected: its current DHCP setup is not editable by this tool as MX or as MS (rules below). If a refresh makes a selected network ineligible, it is unselected.
6. Enter DNS servers to apply (`8.8.8.8, 1.1.1.1`). Choose **MX** or **MS**. **Apply DNS** stays disabled while any selected network cannot be fully updated as the chosen type (for example an MS-only network while **MX** is chosen). The page names those networks. Unselect them or switch the type to continue. For MS, every L3 interface on the VLAN must be editable.
7. Select **Apply DNS**. Each network ends as **OK**, **SKIPPED**, or **FAILED**. One network failing does not stop the rest. When the run ends, the page re-reads the networks it just updated so the table shows the new values. During that re-read a blue message explains what is happening, and every button, the DNS field, the MX/MS choice, and the table are locked until it finishes.
8. Check in Dashboard that other DHCP fields were not changed.

While a scan, update, or the table refresh after an update runs, all buttons, the organization, tag filter, VLAN, DNS field, MX/MS choice, and the table are locked. They unlock when it finishes.

**MX:** updates only when DHCP is exactly `Run a DHCP server` and `dnsNameservers` is already specified IPv4 addresses. The PUT sends only `dnsNameservers`. Any other VLAN setup is skipped. If Dashboard rejects the change, the network shows the error.

**MS:** updates only when DHCP is exactly `dhcpServer` and `dnsNameserversOption` is exactly `custom`. The PUT is the current L3 DHCP GET with only `dnsCustomNameservers` changed. Other interfaces are skipped.

Before every write the program also checks:

- **The SDK would send every field.** The `meraki` SDK silently leaves out fields it does not know. The switch PUT replaces the whole DHCP object, so a left-out field could be reset. If the live GET has a field this SDK version would not send, the write is refused and nothing is changed.
- **The change log can be written.** An `intent` record is written to `dhcp_changes.log` first. If that fails, nothing is changed.

After every write the program reads the config again. If the DNS does not read back as requested, or any other field changed, the network is **FAILED** with "check Dashboard" and the differences.

Before writing, the program also checks that each network belongs to the selected organization.

## Dashboard API calls used

Every Dashboard call goes through the `meraki` Python SDK in `meraki_api.py`. No other Dashboard endpoints are called. There are 11 read calls and 3 write calls.

### Read (GET)

| SDK method | Endpoint | Used for |
| --- | --- | --- |
| `organizations.getOrganizations` | `GET /organizations` | Fill the organization list. Also caches org names for the change log. |
| `organizations.getOrganization` | `GET /organizations/{organizationId}` | Look up an organization name for the change log when it is not already cached. |
| `organizations.getOrganizationNetworks` | `GET /organizations/{organizationId}/networks` | List networks with their tags, and keep only those with an appliance and/or a switch. Called again when you choose an organization, to build the tag list, and when a scan starts, to apply the tag filter. |
| `organizations.getOrganizationDevices` | `GET /organizations/{organizationId}/devices` | List switches (`productTypes=["switch"]`) and group their serials by network. |
| `networks.getNetwork` | `GET /networks/{networkId}` | Get the network name and `organizationId` at apply time, and refuse a network from another organization. |
| `appliance.getNetworkApplianceVlan` | `GET /networks/{networkId}/appliance/vlans/{vlanId}` | MX: read DHCP handling and DNS during scan, and again before and after every write. |
| `switch.getNetworkSwitchStacks` | `GET /networks/{networkId}/switch/stacks` | MS: find switch stacks in the network. |
| `switch.getNetworkSwitchStackRoutingInterfaces` | `GET /networks/{networkId}/switch/stacks/{switchStackId}/routing/interfaces` | MS: find stack L3 interfaces on the chosen VLAN. |
| `switch.getNetworkSwitchStackRoutingInterfaceDhcp` | `GET /networks/{networkId}/switch/stacks/{switchStackId}/routing/interfaces/{interfaceId}/dhcp` | MS: read stack interface DHCP during scan, and again before and after every write. |
| `switch.getDeviceSwitchRoutingInterfaces` | `GET /devices/{serial}/switch/routing/interfaces` | MS: find L3 interfaces on standalone (non-stacked) switches. |
| `switch.getDeviceSwitchRoutingInterfaceDhcp` | `GET /devices/{serial}/switch/routing/interfaces/{interfaceId}/dhcp` | MS: read standalone interface DHCP during scan, and again before and after every write. |

### Write (PUT)

| SDK method | Endpoint | What is sent |
| --- | --- | --- |
| `appliance.updateNetworkApplianceVlan` | `PUT /networks/{networkId}/appliance/vlans/{vlanId}` | MX only: `dnsNameservers` and nothing else. |
| `switch.updateNetworkSwitchStackRoutingInterfaceDhcp` | `PUT /networks/{networkId}/switch/stacks/{switchStackId}/routing/interfaces/{interfaceId}/dhcp` | MS stack interface: the full object from the live GET with only `dnsCustomNameservers` changed. |
| `switch.updateDeviceSwitchRoutingInterfaceDhcp` | `PUT /devices/{serial}/switch/routing/interfaces/{interfaceId}/dhcp` | MS standalone interface: the full object from the live GET with only `dnsCustomNameservers` changed. |

Scanning, refreshing, and loading lists use only the GET calls. A PUT happens only after you select **Apply DNS**, and only when the live GET passes the exact-match checks described above. The list calls use `total_pages="all"` to fetch every page.

## Logging

Both log files are written in the project folder (next to `server.py`), whatever folder you start the server from. The API key is never written to either file. `.gitignore` ignores `*.log`.

`application.log` records scans, each network outcome, and the run summary at level INFO. The Meraki SDK log file is turned off.

`dhcp_changes.log` records every write attempt as JSON:

- An **`intent`** record before the PUT: time, organization ID and name, resource title, the live DHCP object **before**, and the exact body that will be sent (`planned`).
- A **`result`** record after the PUT: the same header, the **before** object, and a new GET **after** the PUT. It also has `problems` if the read-back did not match, or `error` if the PUT failed or its outcome is unknown.

An `intent` without a matching `result` means the run was stopped mid-write. Check that network in Dashboard. Skipped networks never reach the write step, so they are not in this file. The `error` field keeps the full Dashboard error text; the page shows a shortened version.

## Known limitations

Each item below is a known behavior, with the best way to avoid it.

- **Simultaneous edits can be overwritten.** For MS, the program reads the whole DHCP object and writes it back with only the DNS changed. If someone edits the same interface in Dashboard between that read and the write (a fraction of a second), their change is lost. The Meraki API has no version check to prevent this. *Avoid:* do not edit the same VLAN or switch interface DHCP in Dashboard, or with another tool, while an update runs.
- **Run only one instance at a time.** If port 8765 is busy, a second copy starts on the next port. The two copies do not see each other's lock, so they can write the same networks at once and interleave entries in `dhcp_changes.log`. *Avoid:* run one instance per Dashboard (per organization) at a time, and close the old page before starting a new server.
- **A slow network can confuse the page.** The page checks progress every half second. If the connection is slow, two checks can finish together. After an Apply, the table may then show only the refreshed networks, or the buttons may unlock early. *Avoid:* if the table looks wrong after an Apply, wait a few seconds, then select **Start over** and scan again.
- **A read right after a write can be stale.** If Dashboard briefly returns the old value after a write, the network shows "DNS written but check Dashboard" even though the write worked. *Avoid:* select **Refresh selected** after a few seconds and check the network in Dashboard before applying again.
- **VLANs not enabled shows as FAILED on apply.** The scan labels these networks "VLANs not enabled" or "VLAN not found". If you still select them, Apply reports **FAILED** with the HTTP error, and nothing is changed. *Avoid:* do not select networks whose MX column shows those labels.
- **The SDK field check relies on SDK internals.** The check that refuses a write when the SDK would drop a field uses how the `meraki` SDK builds its request. A very old or very new SDK could break the check. It still fails safe (no write), but the message may say "The update failed (…). Check Dashboard." *Avoid:* keep the `meraki` package on a version you have tested. If you see that message, check the change log: no `intent` record means nothing was written.
- **Scan labels rely on Dashboard error wording.** "VLANs not enabled" is recognized from the text of Dashboard's HTTP 400 error. If Meraki rewords it, the scan shows the raw error instead. This never affects writes.
- **Closing the browser mid-request** can print a harmless "Network error" traceback in the terminal.
- **Other limits.** Apply and Refresh accept at most 500 selected networks; split larger jobs. Refresh keeps old rows for networks that no longer qualify, so use **Start over** after large changes. DNS columns sort as text (`10.x` before `9.x`). `dhcp_changes.log` uses UTC times and `application.log` uses local time.

## Troubleshooting

- **Key not detected.** Restart the terminal or IDE after setting a user environment variable.
- **"MK_CSM_KEY is not a 40-character hexadecimal key".** The variable is set to something else. Fix it, or paste a key in the page.
- **Ports in use.** Pass `--port` with a free port from 1024 to 65535.
- **Organization list fails.** Check the key, org API access, and HTTPS to `api.meraki.com`.
- **VLAN not found / no L3 interface.** The VLAN or switch DHCP server is not configured on that network.
- **"this meraki SDK … would not send …".** Dashboard returned a DHCP field this SDK version does not know. Nothing was changed. Update the `meraki` package and try again.
- **"DNS written but check Dashboard".** The write was sent, but the read-back did not match. Compare `before` and `after` in `dhcp_changes.log`, then check the network in Dashboard.
- **Windows `python` not found.** Use `py -3` and `.\.venv\Scripts\python.exe`.

## Security summary

- Binds `127.0.0.1` only. Host and Origin checks reject other sites.
- The API key is never returned to the browser or written to logs.
- This app changes live DHCP DNS. Confirm VLAN, networks, and DNS list before applying.
- This is a demonstration. Validating it for your environment is your responsibility (see **Important notice**).

## License

MIT License. Copyright (c) 2026 Sandro Nardi. See [LICENSE](LICENSE).
