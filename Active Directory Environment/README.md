# 🎯 Active Directory Environment — Suspicious RDP Detection & Automated Response

A personal cloud lab that builds an Active Directory domain, detects a suspicious successful RDP logon with Splunk, and
responds automatically through a SOAR workflow: a Slack alert, a human approval step, and the disabling of the account in
Active Directory. The project is validated by an end-to-end test book (5 cases passed, 1 limitation documented).

## 🛠️ Tools & Technologies

| Area | Tool | Version / detail |
|---|---|---|
| Hosting | Vultr (shared CPU, Paris) | 3 VMs, private VPC `10.24.96.0/20`, firewall group |
| Directory | Windows Server 2022 Standard | AD DS, forest `MyFLOPY.local`, 1 domain controller + 1 domain-joined test server |
| SIEM | Splunk Enterprise | 10.6.0.5 (Ubuntu 22.04 LTS), Enterprise Trial licence |
| Log collection | Splunk Universal Forwarder | 10.6.0.5 on both Windows servers; Splunk Add-on for Microsoft Windows |
| SOAR | Shuffle (cloud) | webhook trigger, User Input (sub-flow), Python action |
| Chat ops | Slack (custom app `SOC1`) | alert, approval links and status messages |
| Directory access | Python `ldap3` over LDAPS (636) | simple bind, self-signed certificate |
| Secrets | KeePassXC | one entry per account, DSRM password kept separately |
| Verification | `sha512sum`, `ldp.exe`, `Get-ADUser`, `Test-NetConnection` | integrity and state checks |

## 🏗️ What I Built

### Architecture

```text
Attacker machine (external) ── RDP ──► TEST01 (Windows Server, domain member)
                                         │  Security events (4624 / 4625)
DC (MyFLOPY.local) ──────────────────────┤  via Universal Forwarder (9997)
                                         ▼
                                   Splunk (Ubuntu) ── alert (cron */2) ── webhook ──► Shuffle
                                                                                         │
                         Slack alert ◄───────────────────────────────────────────────────┤
                         Slack approval message (Approve / Reject links) ◄───────────────┤  (sub-flow)
                                                                                         │ Approve
                         DC: account disabled via LDAPS (Python script) ◄─────────────────┘
                         Slack status message (disabled / blocked)
```

The original design sent the approval request by **e-mail** to the SOC analyst. The final design keeps the same flow but
posts the approval request in **Slack** (see the two diagrams in the evidence section), because the e-mail links were
unreliable and the e-mail quota was limited.

| Machine | Role | Size | Private IP |
|---|---|---|---|
| `MyFLOPY-ADDC01` (Windows hostname `guest`) | Domain controller, DNS | 2 vCPU / 4 GB / 80 GB | `10.24.96.3` |
| `MyFLOPY-TEST01` | Domain-joined test machine (RDP target) | 1 vCPU / 2 GB / 55 GB | `10.24.96.4` |
| `MyFLOPY-Splunk` | SIEM | 4 vCPU / 8 GB / 160 GB | `10.24.96.5` |

Sizing follows each vendor's recommendations; Splunk is deliberately **undersized** compared with its production
reference hardware (lab workload).

### Detection

Splunk collects the Windows Security log into the index `myflopy-ad`. The alert looks for a **successful** logon
(`4624`) of type 7 (unlock / reconnect) or 10 (remote interactive) whose source IP is **outside the organisation
range** (assumed to be `88.*` for this project):

```text
index="myflopy-ad" EventCode=4624 (Logon_Type=7 OR Logon_Type=10) Source_Network_Address=*
Source_Network_Address!="-" Source_Network_Address!=88.*
| stats count by _time, ComputerName, Source_Network_Address, user, Logon_Type
```

| Alert setting | Value | Reason |
|---|---|---|
| Schedule | cron `*/2 * * * *`, window **last 2 minutes** | window aligned on the cron: no duplicate alert for the same event |
| Trigger | number of results > 0, **for each result** | allows suppression per account |
| Throttle | suppress by field `user` for **30 minutes** | one alert per account and period |
| Action | webhook to Shuffle | starts the response workflow |

### Response playbook (Shuffle)

1. **Webhook** receives the alert (account, machine, source IP).
2. **Slack alert** with the details.
3. **User Input** (sub-flow mode) posts an **approval message** in Slack with an *Approve* and a *Reject* link
   (Shuffle's native API links).
4. On **Approve**, a **Python action** binds to the domain controller over LDAPS and sets the *account disabled*
   flag on the target account. A guard refuses protected accounts (`administrator`, `krbtgt`, `guest`).
5. A **status message** is posted in Slack: *Response executed* (success) or *Blocked, no change made* (failure),
   selected by a condition on the script's result.

The native Active Directory app of Shuffle could not be used (see *Challenges*): the same operation was rebuilt with a
short Python script (`ldap3`, simple bind, LDAPS).

### Accounts (no secrets)

| Account | Scope | Purpose | Secret storage |
|---|---|---|---|
| Local administrator of each Vultr VM (`Administrator` / `root`) | per VM | initial access | KeePassXC |
| DSRM administrator | domain controller | directory services restore mode | KeePassXC (dedicated entry) |
| `MYFLOPY\Administrator` | domain | domain administration; used by the response script | KeePassXC |
| `jsmith` (Jenny Smith) | domain | standard test user (RDP target of the tests) | KeePassXC |
| Splunk `admin` | Splunk | SIEM administration | KeePassXC |
| Slack app `SOC1` (client secret) | Slack / Shuffle | posts alerts and messages | KeePassXC |

### Configuration reference

| File / component | Parameter | Value | Default | Reason |
|---|---|---|---|---|
| Forwarder `etc\system\local\inputs.conf` | `[WinEventLog://Security]` `index`, `disabled` | `myflopy-ad`, `false` | not collected | send Security events to a dedicated index |
| Splunk index `myflopy-ad` | type / max size | Events / 500 GB | — | dedicated index; the 7-day retention target was not applied (see *Known limitations*) |
| Splunk receiving | port | `9997` | disabled | forwarders send to the indexer |
| Splunk profile | time zone | GMT | user default | common time reference for the logs |
| Linux firewall `ufw` (Splunk) | allowed | `8000`, `9997` | closed | in addition to the provider firewall (private VPC traffic is not filtered by it) |
| Vultr firewall group | inbound from `0.0.0.0` | `22`, `3389`, `8000`, `636`; everything else dropped | drop all | public exposure scenario; the LDAP `389` rule was removed (unused) |
| Domain controller | LDAPS | self-signed certificate (`guest.MyFLOPY.local`) in the machine store | no certificate | required for LDAPS on `636` |
| Network adapters | IPs / DNS | static VPC IPs; DNS = domain controller | DHCP / public DNS | domain join needs the DC as DNS |
| Splunk alert | cron / window / throttle | `*/2 * * * *` / 2 min / 30 min by `user` | — | see *Detection* |
| Shuffle User Input | input option | **Sub-flow** (Email and SMS unchecked) | — | the native e-mail links did not work |
| Python action | LDAP | `636`, SSL, simple bind, protected-account guard | — | works around the NTLM/MD4 limitation |

## 📸 Evidence

Screenshots are masked (public IPs, addresses, tokens, credential prompts). Black boxes hide source IP addresses.

### Design
Final design (approval in Slack):

![Final logical diagram](screenshots/01-logical-diagram.png)

Original design (approval by e-mail), kept to show how the design evolved:

![Original logical diagram](screenshots/01b-logical-diagram-original.png)

### Infrastructure
![The three VMs on Vultr](screenshots/02-vultr-instances.png)
![Private VPC network](screenshots/03-vpc-network.png)
![Firewall group rules](screenshots/04-firewall-group-rules.png)
![Domain join of the test server](screenshots/05-domain-join-success.png)

### Splunk and log collection
![Integrity check of the Splunk package (SHA512)](screenshots/06-splunk-sha512.png)
![Dedicated index](screenshots/07-splunk-index.png)
![Receiving port 9997](screenshots/08-splunk-receiving-port.png)
![Forwarder inputs.conf](screenshots/09-forwarder-inputs-conf.png)
![Telemetry reaching Splunk from two hosts](screenshots/10-splunk-telemetry.png)

### LDAPS and the response script
![LDAPS established on the domain controller](screenshots/11-ldaps-established.png)
![Native Shuffle Active Directory app failing (MD4)](screenshots/12-shuffle-ad-md4-error.png)
![Python bind and lookup succeeding](screenshots/13-python-ldap3-read.png)

### Test book
**TC-01** — approve: alert and approval message, status message, account disabled.

![TC-01 alert and approval](screenshots/15-tc01-slack-alert-approval.png)
![TC-01 status message](screenshots/16-tc01-slack-status.png)
![TC-01 account disabled](screenshots/17-tc01-account-disabled.png)

**TC-02** — reject: no change (account still enabled in Active Directory Users and Computers; `Guest` is the disabled one).

![TC-02 alert and approval](screenshots/18-tc02-slack.png)
![TC-02 account still enabled](screenshots/19-tc02-account-enabled.png)

**TC-03** — source IP in `88.*`: the event is collected, no alert.

![TC-03 Splunk event](screenshots/20-tc03-splunk-event.png)

**TC-04** — protected account: the script refuses, the status says *Blocked*, the account stays enabled.

![TC-04 script refusal](screenshots/21-tc04-script-refused.png)
![TC-04 blocked status](screenshots/22-tc04-status-blocked.png)
![TC-04 Administrator still enabled](screenshots/23-tc04-administrator-enabled.png)

**TC-05** — throttle: 3 events, 2 runs.

![TC-05 Splunk events](screenshots/24-tc05-splunk-events.png)
![TC-05 workflow runs](screenshots/25-tc05-debugger-runs.png)

### Licence volume
![Splunk licence information](screenshots/26-splunk-licence.png)

## 🔍 Key Findings & Outcomes

**End-to-end test book** (the success criterion set at the start):

| Case | Scenario | Result |
|---|---|---|
| TC-01 | External RDP logon, SOC approves | **PASS** — account disabled, status posted |
| TC-02 | External RDP logon, SOC rejects | **PASS** — no change |
| TC-03 | Logon from an IP in `88.*` | **PASS** — event collected, no alert |
| TC-04 | Logon with a protected account, approved | **PASS** — guard blocks, account still enabled |
| TC-05 | Second logon of the same account within 30 min | **PASS** — 3 events, 2 alerts (throttle) |
| TC-06 | Active session after the account is disabled | **Documented limitation** |
| Regression | Status message selected by script result | **PASS** — success and blocked branches |

Each case was validated by an **independent check of the effect** (account state in Active Directory, alert history,
workflow runs), not only by the API response; this caught one wiring error (an empty Reject link) and invalidated a
first TC-02 attempt.

**What the project demonstrates**
- A full detection-to-response loop with a **human decision** in the middle.
- Detection-to-run latency measured at roughly **50 to 65 seconds** (cron granularity of 2 minutes).
- A workaround for a SOAR platform limitation rather than abandoning the design.

## 💾 Challenges & Lessons Learned

**Main challenges** (full story in `NOTES.md`)
- **First iteration**: several setup mistakes (renaming the domain controller after promotion, DNS, confusion between
  three different "Administrator" accounts). The licence of the Splunk trial then expired, which led me to restart the
  whole project **with a written methodology** (scoping, sizing, setup, application, troubleshooting).
- **Network**: static IP applied to the wrong adapter; local firewall (`ufw`) in addition to the provider firewall.
- **Shuffle native Active Directory app**: authentication through NTLM requires MD4, which OpenSSL 3 disables, so the
  app failed even over LDAPS. Root cause confirmed; solved with a Python `ldap3` script (simple bind over LDAPS).
- **Human approval**: the e-mail option of the User Input node produced broken links and was limited by a quota;
  approval moved to Slack using a sub-flow and Shuffle's native API links.
- **Alert noise**: one alert per account and period was obtained with a throttle on the account field.

**Lessons learned**
- Compare the **estimated data volume with the licence quota** at scoping time, then measure it.
- Check the **quotas of SaaS services** before building a step on them.
- Validate a test case by an **independent check of its effect**, never by an API reply alone.
- Check that a **prerequisite exists** (here, the LDAPS certificate) before widening an investigation.
- Show the **real output** of a failing command; write down wrong hypotheses when they are corrected.

### Known limitations (accepted)
- Disabling an account **does not end sessions that are already open**; a complete response would also log the session
  off, reset the password and revoke tickets.
- No notification is posted when the analyst chooses **Reject**.
- The script uses the domain `Administrator` account (instead of a limited service account) and its secret is entered in
  the workflow node; the `ldap3` package is installed at run time without a pinned version.
- The LDAPS certificate is self-signed and the script does not validate it (lab only).
- Detection relies on **one indicator** (successful RDP logon from outside the assumed organisation range); a real
  environment would also have to handle VPN and remote work.
- The 7-day retention target was not applied; the licence daily volume (500 MB) was exceeded (638 MB), a lesson on
  volume estimation. Filtering the collected Event IDs at the forwarder is the planned improvement.
- Shuffle's *Result cleanup* removes node results after a run: evidence must be captured right after execution.
- **Installation media**: Vultr provides pre-built images (no ISO), so the integrity check (SHA512) was applied to the
  Splunk packages only. The Windows servers were not patched after deployment (short-lived lab).
- Splunk Web (`8000`, HTTP) and RDP/SSH are reachable from any source address by design (public exposure scenario).
