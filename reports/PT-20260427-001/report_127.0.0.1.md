# Penetration Test Report
**Engagement ID:** PT-20260427-001  
**Target:** 127.0.0.1  
**Date:** 2026-04-27 19:31 UTC  
**Findings:** 2

---

## 1. Open Port: 135/tcp
- **Severity:** INFO
- **CVSS Score:** N/A CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N
- **Category:** network
- **Service:** Microsoft Windows RPC msrpc
- **Port:** 135
- **Description:** TCP port 135 is open running Microsoft Windows RPC msrpc
- **Evidence:** `nmap scan result: open`
- **Remediation:** Review if this port needs to be exposed to the network.

---

## 2. Open Port: 445/tcp
- **Severity:** INFO
- **CVSS Score:** N/A CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N
- **Category:** network
- **Service:** microsoft-ds
- **Port:** 445
- **Description:** TCP port 445 is open running  microsoft-ds
- **Evidence:** `nmap scan result: open`
- **Remediation:** Review if this port needs to be exposed to the network.

---

