# Penetration Test Report
**Engagement ID:** PT-2026-001  
**Target:** 127.0.0.1  
**Date:** 2026-04-27 19:14 UTC  
**Findings:** 2

---

## 1. Open Port: 3306/tcp
- **Severity:** INFO
- **Service:** MySQL mysql
- **Port:** 3306
- **Description:** TCP port 3306 is open running MySQL mysql 8.0.44
- **Evidence:** `nmap scan result: open`
- **Remediation:** Review if this port needs to be exposed to the network.

---

## 2. Open Port: 8080/tcp
- **Severity:** INFO
- **Service:** Apache httpd http
- **Port:** 8080
- **Description:** TCP port 8080 is open running Apache httpd http
- **Evidence:** `nmap scan result: open`
- **Remediation:** Review if this port needs to be exposed to the network.

---

