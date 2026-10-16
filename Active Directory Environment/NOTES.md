# Thinking Journey — Active Directory Environment

## 💡 Why This Project

I am moving into cybersecurity, and I wanted to see a detection-to-response loop from the inside rather than read about
one: build the environment, generate the events, write the detection, and automate the answer. The goal I set was
simple to state and hard to fake: *a working Active Directory domain with an alert on a suspicious authentication and an
automated response*, with a **test book** as the proof that it works.

I also wanted the project to teach me how to work, not only which buttons to press. That is why this write-up keeps the
mistakes: a clean README shows what I built, this file shows how I got there.

## 🧭 Decisions Along the Way

- **Cloud lab on Vultr, three small VMs** (domain controller, test server, Splunk) on a private network. Sizes came from
  the vendors' recommendations; for Splunk I knowingly went far below the production reference hardware because the lab
  workload is tiny. I wrote that gap down instead of hiding it.
- **Splunk Enterprise Trial, not Splunk Free.** Free looked cheaper, but I checked before committing: Free disables
  alerting, and alerting was the whole point. Enterprise Trial it was.
- **Low security level, on purpose.** It is a personal lab and the scenario needs the machines to be reachable from
  outside, so I kept the source filter open and documented it as a deliberate choice, along with the assumption that my
  "organisation" IP range is `88.*`.
- **Human in the loop.** The playbook does not disable accounts on its own: an analyst approves or rejects. That felt
  closer to real SOC practice than full automation.
- **Restart from scratch, with a method.** After the first iteration I decided to rebuild everything from my notes
  (without re-watching the tutorials) and to write a methodology first: scoping, sizing, setup, application, and a
  troubleshooting stream. This was the most important decision of the project.
- **Approve through Slack instead of e-mail.** When the e-mail path turned out to be unreliable and quota-limited, I
  moved the approval message to Slack and recorded the change as a deviation from my original diagram.
- **Throttle by account.** One alert per account and period, instead of one alert per reconnection.
- **Documenting limits instead of chasing them.** The session that stays open after an account is disabled, the volume
  above my licence quota, and the self-signed certificate are all listed as accepted limits.

## 🚧 Where I Got Stuck

**First iteration (September)**
- **Renaming the domain controller after promoting it.** I could no longer log in ("trust relationship" error). I rebuilt
  the VM. My first explanation ("a DC cannot be renamed") was too categorical: the real cause was never established,
  and the safe lesson is to rename *before* promotion.
- **Domain join failing because of DNS**, then **three different "Administrator" accounts** (the cloud-provider local
  one, the directory-restore one, and the domain one) that I kept mixing up.
- **Network details**: a netmask mismatch, a port I forgot to open on both the provider firewall and the local one, and
  Splunk's service not restarting after a reboot.
- **The Shuffle Slack integration**: an SDK parameter that Slack no longer accepts, fixed by editing the request body.
- **The licence expired**, which blocked my Splunk. That was the trigger to restart with a method.

**Second iteration (October)**
- **Static IP on the wrong adapter**: I cut my own remote session by configuring the public network card instead of the
  private one.
- **Domain join error with a misleading message**: the real cause was a missing `.local` in the domain name I typed, plus a
  network card still on a manual DNS.
- **Shuffle's Active Directory app would not authenticate** (`unsupported hash type MD4`). I first believed that switching
  to LDAPS fixed it, then realised the error had only been *hidden* by an earlier failure.
- **No LDAPS at all**: the diagnostic tool failed with a generic error; the cause was simply that the domain controller
  had no certificate.
- **The Python library I needed was not installed** on the platform, and my first attempt to install it failed.
- **Approval links that did not work.** The e-mail links answered "Already Clicked", the interface crashed on click, and
  later the e-mail quota ran out.
- **Slack rejected my message** (`invalid_json`) because I was inserting raw JSON inside a JSON string.
- **A wiring error in my own test**: the *Reject* link in the Slack message was empty, so my first rejection test was
  meaningless.
- **Licence volume**: I discovered late that I was ingesting 638 MB a day against a 500 MB quota.

## 🔧 How I Pushed Through

- **I wrote things down and reread them.** The journal turned repeated mistakes into checklists: DNS pointing to the DC
  from the start, ports opened early, a separate entry for each kind of administrator password, hash checks on every
  download. The second iteration hit far fewer of the first one's walls.
- **I fixed the process, not only the incident.** Two amendments went into my methodology as a direct result of
  problems: record the **deadline of every time-limited constraint**, and **test a reboot** to make sure services come
  back.
- **I looked for the root cause.** For the MD4 error I confirmed the chain (NTLM → MD4 → OpenSSL 3) before choosing a
  workaround, and I found the missing LDAPS certificate by checking that the prerequisite *existed* instead of opening
  more ports.
- **I rebuilt the operation another way.** Since the native app was unusable, I wrote a short Python script with
  `ldap3` and tested it in three steps: is the library there, can it read, can it write. A guard refuses protected
  accounts.
- **I bisected the Shuffle problem.** Rebuilding the workflow node by node, then calling Shuffle's native API link
  directly, showed that the approval mechanism worked and that only the e-mail links were broken.
- **I verified effects independently.** Every test case was checked against the real state in Active Directory, which is
  what exposed the empty *Reject* link. I corrected wrong hypotheses in the journal when I found them.
- **I used small controlled experiments**: throttling by account, aligning the alert window on the schedule, and testing a
  real source IP in the "organisation" range.

## 🪞 What This Taught Me

- **A method beats good intentions.** The first iteration was a chain of avoidable mistakes; the second, driven by a
  written method, was calmer, and the method itself improved as I used it.
- **Estimates are hypotheses.** My volume estimate was wrong by two orders of magnitude, and a SaaS quota ended a step I
  had built on it. I now compare estimates with licence and quota limits at scoping time, and measure afterwards.
- **A generic error hides a simple cause.** Show the real output, and check that a prerequisite exists before changing
  approach.
- **An API reply is not proof.** The same "success" came back for Approve and Reject; only the state of the account told
  the truth.
- **Accepted limits belong in the write-up.** Open sessions are not terminated, there is no notification on Reject, and
  the script runs with a powerful account: knowing and naming these is part of the result.
- **I can work around a platform limit** instead of abandoning the design, as long as I understand why it fails.

Next time I would filter the collected events at the source, use a limited service account for the response script, and
add the missing session termination and Reject notification.
