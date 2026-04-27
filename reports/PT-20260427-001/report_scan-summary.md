# Penetration Test Report
**Engagement ID:** PT-20260427-001  
**Target:** scan-summary  
**Date:** 2026-04-27 19:34 UTC  
**Findings:** 17

---

## 1. Missing Security Header: Strict-Transport-Security
- **Severity:** HIGH
- **CVSS Score:** 7.5 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N
- **Category:** web
- **Service:** HTTP
- **Port:** 80
- **Description:** HSTS missing - enables SSL stripping attacks
- **Evidence:** `Header not present in response`
- **Remediation:** Implement the Strict-Transport-Security header in web server configuration.

---

## 2. Missing Security Header: Strict-Transport-Security
- **Severity:** HIGH
- **CVSS Score:** 7.5 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N
- **Category:** web
- **Service:** HTTP
- **Port:** 80
- **Description:** HSTS missing - enables SSL stripping attacks
- **Evidence:** `Header not present in response`
- **Remediation:** Implement the Strict-Transport-Security header in web server configuration.

---

## 3. Missing Security Header: Strict-Transport-Security
- **Severity:** HIGH
- **CVSS Score:** 7.5 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N
- **Category:** web
- **Service:** HTTP
- **Port:** 80
- **Description:** HSTS missing - enables SSL stripping attacks
- **Evidence:** `Header not present in response`
- **Remediation:** Implement the Strict-Transport-Security header in web server configuration.

---

## 4. Missing Security Header: X-Content-Type-Options
- **Severity:** MEDIUM
- **CVSS Score:** 5.3 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N
- **Category:** web
- **Service:** HTTP
- **Port:** 80
- **Description:** X-Content-Type-Options missing - enables MIME sniffing
- **Evidence:** `Header not present in response`
- **Remediation:** Implement the X-Content-Type-Options header in web server configuration.

---

## 5. Missing Security Header: X-Frame-Options
- **Severity:** MEDIUM
- **CVSS Score:** 5.3 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N
- **Category:** web
- **Service:** HTTP
- **Port:** 80
- **Description:** X-Frame-Options missing - enables clickjacking
- **Evidence:** `Header not present in response`
- **Remediation:** Implement the X-Frame-Options header in web server configuration.

---

## 6. Missing Security Header: Content-Security-Policy
- **Severity:** MEDIUM
- **CVSS Score:** 5.3 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N
- **Category:** web
- **Service:** HTTP
- **Port:** 80
- **Description:** CSP missing - increases XSS impact
- **Evidence:** `Header not present in response`
- **Remediation:** Implement the Content-Security-Policy header in web server configuration.

---

## 7. Missing Security Header: X-Content-Type-Options
- **Severity:** MEDIUM
- **CVSS Score:** 5.3 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N
- **Category:** web
- **Service:** HTTP
- **Port:** 80
- **Description:** X-Content-Type-Options missing - enables MIME sniffing
- **Evidence:** `Header not present in response`
- **Remediation:** Implement the X-Content-Type-Options header in web server configuration.

---

## 8. Missing Security Header: X-Frame-Options
- **Severity:** MEDIUM
- **CVSS Score:** 5.3 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N
- **Category:** web
- **Service:** HTTP
- **Port:** 80
- **Description:** X-Frame-Options missing - enables clickjacking
- **Evidence:** `Header not present in response`
- **Remediation:** Implement the X-Frame-Options header in web server configuration.

---

## 9. Missing Security Header: Content-Security-Policy
- **Severity:** MEDIUM
- **CVSS Score:** 5.3 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N
- **Category:** web
- **Service:** HTTP
- **Port:** 80
- **Description:** CSP missing - increases XSS impact
- **Evidence:** `Header not present in response`
- **Remediation:** Implement the Content-Security-Policy header in web server configuration.

---

## 10. Missing Security Header: X-Content-Type-Options
- **Severity:** MEDIUM
- **CVSS Score:** 5.3 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N
- **Category:** web
- **Service:** HTTP
- **Port:** 80
- **Description:** X-Content-Type-Options missing - enables MIME sniffing
- **Evidence:** `Header not present in response`
- **Remediation:** Implement the X-Content-Type-Options header in web server configuration.

---

## 11. Missing Security Header: X-Frame-Options
- **Severity:** MEDIUM
- **CVSS Score:** 5.3 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N
- **Category:** web
- **Service:** HTTP
- **Port:** 80
- **Description:** X-Frame-Options missing - enables clickjacking
- **Evidence:** `Header not present in response`
- **Remediation:** Implement the X-Frame-Options header in web server configuration.

---

## 12. Missing Security Header: Content-Security-Policy
- **Severity:** MEDIUM
- **CVSS Score:** 5.3 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N
- **Category:** web
- **Service:** HTTP
- **Port:** 80
- **Description:** CSP missing - increases XSS impact
- **Evidence:** `Header not present in response`
- **Remediation:** Implement the Content-Security-Policy header in web server configuration.

---

## 13. Server Banner Disclosure
- **Severity:** LOW
- **CVSS Score:** 2.3 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N
- **Category:** web
- **Service:** HTTP
- **Port:** 80
- **Description:** Server header reveals: Apache
- **Evidence:** `Server: Apache`
- **Remediation:** Configure server to suppress or obfuscate version banners.

---

## 14. Server Banner Disclosure
- **Severity:** LOW
- **CVSS Score:** 2.3 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N
- **Category:** web
- **Service:** HTTP
- **Port:** 80
- **Description:** Server header reveals: Apache
- **Evidence:** `Server: Apache`
- **Remediation:** Configure server to suppress or obfuscate version banners.

---

## 15. Server Banner Disclosure
- **Severity:** LOW
- **CVSS Score:** 2.3 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N
- **Category:** web
- **Service:** HTTP
- **Port:** 80
- **Description:** Server header reveals: Apache
- **Evidence:** `Server: Apache`
- **Remediation:** Configure server to suppress or obfuscate version banners.

---

## 16. Open Port: 135/tcp
- **Severity:** INFO
- **CVSS Score:** N/A CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N
- **Category:** network
- **Service:** Microsoft Windows RPC msrpc
- **Port:** 135
- **Description:** TCP port 135 is open running Microsoft Windows RPC msrpc
- **Evidence:** `nmap scan result: open`
- **Remediation:** Review if this port needs to be exposed to the network.

---

## 17. Open Port: 445/tcp
- **Severity:** INFO
- **CVSS Score:** N/A CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N
- **Category:** network
- **Service:** microsoft-ds
- **Port:** 445
- **Description:** TCP port 445 is open running  microsoft-ds
- **Evidence:** `nmap scan result: open`
- **Remediation:** Review if this port needs to be exposed to the network.

---

