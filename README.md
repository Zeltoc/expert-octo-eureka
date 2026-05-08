# Phishing Analysis Lab - Sneaky2FA AiTM Campaign

**Tools:** Any.run (sandbox), VirusTotal, MXToolbox  
**Sample:** ACH_Remit_Status_Notification.pdf _ Ref_ Thu May 7 2026 - cd07650d....eml (2.47 KB).msg  
**Verdict:** Malicious -- Sneaky 2FA  
**Any.run Report:** https://app.any.run/tasks/df589c06-fa28-46e3-8edb-a3f27ddc1ddb  
**MITRE ATT&CK:** T1566.001, T1027, T1204.001, T1185, T1539

---

## Objective

Analyze a real phishing sample from the Any.run public feed using sandbox behavioral analysis and threat intelligence lookups. Document the full attack chain, extract IOCs, identify evasion techniques, and produce a triage writeup in the format a SOC analyst would use when working a phishing ticket.

---

## Sample Metadata

| Field | Value |
|---|---|
| Filename | ACH_Remit_Status_Notification.pdf _ Ref_ Thu May 7 2026 - cd07650d....eml (2.47 KB).msg |
| File type | CDFV2 Microsoft Outlook Message (.msg) |
| MD5 | C773594FB3B8AA10F09F3C939B59BFB0 |
| SHA1 | F9422B4337F08185EDF5C1EF820E6C2DF39B22B4 |
| SHA256 | 18BE13E1AE3C05F4CCB31AB6AB6045011E3DC199FDCA11AD0FE0510784EB7AB9 |
| Analysis date | May 07, 2026 15:28 UTC |
| Sandbox score | 100/100 Malicious |
| Threat tracker | Sneaky 2FA |

---

## Threat Background -- Sneaky 2FA

Sneaky2FA is an Adversary-in-the-Middle (AiTM) phishing kit targeting Microsoft 365 accounts. It is distributed as a Phishing-as-a-Service (PhaaS) operation through a Telegram bot, meaning anyone can purchase and deploy it without technical knowledge.

Unlike traditional phishing that only steals credentials, AiTM kits sit between the victim and the legitimate Microsoft login page in real time. When the victim enters their credentials and MFA code, the kit relays them to Microsoft, completes the authentication, and then steals the resulting session cookie. This means MFA does not protect against this attack -- the attacker gets an authenticated session that bypasses MFA entirely.

---

## Attack Chain

The delivery follows a four-stage chain designed to evade email security at each step:

### Stage 1 -- Email Delivery via HubSpot (T1566.001)

The phishing email was delivered with a HubSpot link tracking URL embedded as the clickable link:

```
https://dxpkh004.na2.hubspotlinksstarter.com/Ctc/0+113/d[...utm tracking params...]
```

HubSpot is a legitimate marketing platform with high domain reputation. Email security gateways that check URL reputation will see a HubSpot domain and allow it through. The actual malicious destination is hidden inside the HubSpot redirect. This is a common trusted-service abuse technique -- attackers use free tiers of HubSpot, Google, OneDrive, and similar platforms specifically to bypass email filters.

The email subject and filename use financial lure language -- ACH remittance notification -- targeting business users who would expect to receive payment-related documents.

### Stage 2 -- HTML Attachment Opens in Browser

The .msg file contains an HTML attachment. When opened in Outlook, the file is written to the INetCache directory and launched in the default browser:

```
OUTLOOK.EXE -> msedge.exe
[from C:\Users\admin\AppData\Local\Microsoft\Windows\INetCache\Content.Outlook\JYRUMQB2\ACH_Payment_Remittanc...]
```

The process tree shows Outlook spawning msedge.exe directly from the cached HTML file path -- this is standard HTML smuggling behavior. The malicious content is delivered as an HTML file rather than an executable, which bypasses many attachment scanning controls.

### Stage 3 -- Redirect Chain Through Compromised Site (T1027)

After the HubSpot link resolves, traffic goes to a compromised legitimate Brazilian business website serving as the first redirect hop:

```
https://contract-completion.oficinanorata.com.br/contract/document/Q22025/assessment/ready
```

This page impersonates a Roundpoint Mortgage document review portal -- the sandbox captured a `freedom-mortgage-hero.jpg` being served from this domain. The URL structure looks convincing for a financial document lure. The compromised site adds another layer of separation between the email link and the final phishing kit.

### Stage 4 -- Sneaky2FA Kit Delivery (T1185, T1539)

The final destination is the Sneaky2FA AiTM kit:

```
https://challengesxbag.simonpope.info/verification/validatio[...]
```

This is the page the victim sees -- a Microsoft 365 login page proxy. Any credentials and MFA tokens entered here are relayed to Microsoft in real time, and the resulting authenticated session cookie is harvested by the attacker.

---

## Infrastructure Analysis

### Shared IP -- Key Pivot

Both the redirect domain and the phishing kit domain resolve to the same IP address:

| Domain | IP | ASN |
|---|---|---|
| contract-completion.oficinanorata.com.br | 23.94.232.185 | AS36352 (HostPapa) |
| challengesxbag.simonpope.info | 23.94.232.185 | AS36352 (HostPapa) |

This is a significant finding. Both stages of the attack chain are hosted on the same shared hosting IP. In a real investigation, pivoting on this IP in threat intel platforms would potentially surface other phishing domains hosted by the same operator.

### VirusTotal Results -- Detection Gap

| IOC | VT Detection | Notes |
|---|---|---|
| oficinanorata.com.br | 4/92 | ADMINUSLabs, alphaMountain, Sophos, Webroot flagging |
| contract-completion.oficinanorata.com.br | 2/92 (Webroot, Sophos) | Subdomain used for redirect |
| challengesxbag.simonpope.info | 0/92 | No detections, tagged `dga` |
| 23.94.232.185 | 0/92 | Clean IP on shared hosting |

The phishing kit domain had zero vendor detections despite actively serving Sneaky2FA when analyzed. This is a common pattern with fresh phishing infrastructure -- the kit is stood up on a clean subdomain, run for hours or days, then abandoned before threat intel feeds catch up.

**The practical implication:** An analyst relying purely on VirusTotal reputation lookups would triage this sample as low risk. The behavioral sandbox caught it immediately because it analyzed what the page *does* rather than what vendors *think* of the domain name. Sandbox analysis is essential for catching fresh phishing infrastructure that hasn't been reported yet.

---

## Evasion Techniques

The sample uses multiple layers of evasion documented in the Network Threats tab:

| Technique | Evidence |
|---|---|
| Trusted service abuse | HubSpot link tracking URL used for initial delivery |
| Cloudflare Turnstile CAPTCHA | Fired 3 times -- blocks automated sandbox and crawler analysis |
| JavaScript obfuscation | ET HUNTING signatures M1, M2, M3 all fired |
| HTML decimal obfuscation | ET PHISHING Suspicious HTML Decimal Obfuscated Title fired twice |
| Compromised legitimate site | Redirect through `oficinanorata.com.br` adds reputation cover |
| Fresh subdomain infrastructure | `challengesxbag.simonpope.info` -- 0 VT detections at time of analysis |

The CAPTCHA is particularly relevant -- Sneaky2FA specifically uses Cloudflare Turnstile to block automated security tools from reaching the phishing page. A scanner that doesn't solve the CAPTCHA never sees the malicious content. The Any.run sandbox was able to proceed because it simulates a real user environment.

---

## IOC Summary

### Domains
```
contract-completion.oficinanorata.com.br
contractcompletion.oficinanorata.com.br
challengesxbag.simonpope.info
dxpkh004.na2.hubspotlinksstarter.com (delivery vector -- HubSpot, not malicious infrastructure)
```

### IP Addresses
```
23.94.232.185  (AS36352 HostPapa -- phishing kit host)
```

### URLs
```
https://contract-completion.oficinanorata.com.br/contract/document/Q22025/assessment/ready
https://contractcompletion.oficinanorata.com.br/contract/document/Q22025?utm_medium=email[...]
https://challengesxbag.simonpope.info/verification/validatio[...]
```

### File Hashes
```
MD5:    C773594FB3B8AA10F09F3C939B59BFB0
SHA1:   F9422B4337F08185EDF5C1EF820E6C2DF39B22B4
SHA256: 18BE13E1AE3C05F4CCB31AB6AB6045011E3DC199FDCA11AD0FE0510784EB7AB9
```

---

## MITRE ATT&CK Mapping

| Technique | ID | Description |
|---|---|---|
| Spearphishing Attachment | T1566.001 | .msg file with HTML attachment delivered via email |
| Obfuscated Files or Information | T1027 | JavaScript obfuscation, HTML decimal obfuscation |
| Malicious File execution | T1204.001 | User opens HTML attachment which launches browser |
| Browser Session Hijacking | T1185 | AiTM kit proxies Microsoft 365 authentication |
| Steal Web Session Cookie | T1539 | Session cookies harvested after successful AiTM relay |

---

## Analyst Triage Notes

**Verdict:** Malicious -- confirmed AiTM phishing campaign targeting Microsoft 365

**Recommended actions if this were a live incident:**
- Block `23.94.232.185` at the network perimeter
- Block `challengesxbag.simonpope.info` and `contract-completion.oficinanorata.com.br` in DNS/proxy
- Search mail logs for the HubSpot tracking domain and pull all emails containing it
- Search proxy/firewall logs for any connections to `23.94.232.185` -- any hit indicates a user may have reached the kit
- If a user clicked: treat as potential session compromise, not just credential compromise -- force session revocation in Azure AD, not just a password reset
- Submit the HubSpot tracking URL to HubSpot abuse for takedown

**Why session revocation matters:** Because this is an AiTM kit, an attacker who successfully harvested a session cookie can maintain access even after a password reset and MFA re-enrollment. The session token itself must be invalidated via Azure AD's Revoke Session Tokens option.

---

## Key Takeaways

**VirusTotal clean does not mean safe.** The most dangerous stage of this attack -- the Sneaky2FA kit at `challengesxbag.simonpope.info` -- had zero detections at time of analysis. Fresh phishing infrastructure is routinely ahead of reputation databases. Behavioral sandbox analysis is the correct tool for triage decisions on suspicious emails, not reputation lookups alone.

**Trusted service abuse is effective.** The HubSpot delivery link would pass most email gateway checks. Attackers specifically choose free tiers of legitimate platforms for this reason. URL reputation-based email security is not sufficient against this technique.

**AiTM bypasses MFA.** This is the most important point for end-user and security awareness. Users and security teams who believe MFA makes phishing attacks harmless are wrong when AiTM kits are involved. Session cookie theft after a successful AiTM relay gives the attacker persistent access regardless of MFA configuration.

**Shared infrastructure is a pivot point.** Both attack stages resolving to the same IP (`23.94.232.185`) means blocking or investigating that single IP would disrupt both the redirect and the kit. Infrastructure pivoting is a high-value activity in phishing investigations.

---

## Repo Structure

```
phishing-analysis-sneaky2fa/
├── README.md
├── evidence/
│   └── anyrun-full-report.pdf
└── screenshots/
    ├── 01-sample-header.png
    ├── 02-network-threats.png
    ├── 03-dns-requests.png
    ├── 04-http-requests.png
    ├── 05-vt-redirect-domain.png
    ├── 06-vt-ip-clean.png
    ├── 07-vt-kit-domain-clean.png
    └── 08-process-tree.png
```

---

## References

- [Any.run public analysis](https://app.any.run/tasks/df589c06-fa28-46e3-8edb-a3f27ddc1ddb)
- [Sekoia.io -- Sneaky2FA analysis](https://blog.sekoia.io/sneaky2fa-new-adversary-in-the-middle-phishing-kit-targets-microsoft-365-accounts/)
- [MITRE ATT&CK T1566.001 -- Spearphishing Attachment](https://attack.mitre.org/techniques/T1566/001/)
- [MITRE ATT&CK T1539 -- Steal Web Session Cookie](https://attack.mitre.org/techniques/T1539/)
- [MITRE ATT&CK T1185 -- Browser Session Hijacking](https://attack.mitre.org/techniques/T1185/)
