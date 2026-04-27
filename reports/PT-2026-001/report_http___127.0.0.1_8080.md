# Penetration Test Report
**Engagement ID:** PT-2026-001  
**Target:** http://127.0.0.1:8080  
**Date:** 2026-04-27 19:14 UTC  
**Findings:** 5

---

## 1. Missing Security Header: Strict-Transport-Security
- **Severity:** MEDIUM
- **Service:** HTTP
- **Port:** 80
- **Description:** HSTS missing - enables SSL stripping attacks
- **Evidence:** `Header not present in response`
- **Remediation:** Implement the Strict-Transport-Security header in web server configuration.

---

## 2. Missing Security Header: X-Content-Type-Options
- **Severity:** MEDIUM
- **Service:** HTTP
- **Port:** 80
- **Description:** X-Content-Type-Options missing - enables MIME sniffing
- **Evidence:** `Header not present in response`
- **Remediation:** Implement the X-Content-Type-Options header in web server configuration.

---

## 3. Missing Security Header: X-Frame-Options
- **Severity:** MEDIUM
- **Service:** HTTP
- **Port:** 80
- **Description:** X-Frame-Options missing - enables clickjacking
- **Evidence:** `Header not present in response`
- **Remediation:** Implement the X-Frame-Options header in web server configuration.

---

## 4. Missing Security Header: Content-Security-Policy
- **Severity:** MEDIUM
- **Service:** HTTP
- **Port:** 80
- **Description:** CSP missing - increases XSS impact
- **Evidence:** `Header not present in response`
- **Remediation:** Implement the Content-Security-Policy header in web server configuration.

---

## 5. Server Banner Disclosure
- **Severity:** LOW
- **Service:** HTTP
- **Port:** 80
- **Description:** Server header reveals: Apache
- **Evidence:** `Server: Apache`
- **Remediation:** Configure server to suppress or obfuscate version banners.

---

