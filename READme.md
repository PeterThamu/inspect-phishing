# InspectPhishing

**Client-Side Phishing URL & QR Code ("Quishing") Triage Scanner**

[Live Demo](https://peterthamu.github.io/InspectPhishing/index.html)

**InspectPhishing** is a zero-upload, browser-based cybersecurity triage tool designed to inspect suspicious links and QR code screenshots without sending private data to third-party servers. Built with a glass-box methodology, it breaks down the full anatomy of a URL, explains every triggered heuristic signal with exact point weights, and equips analysts and everyday users with safe sharing utilities.

---

## Why InspectPhishing?

Traditional online link checkers act like black boxes—uploading every pasted URL to remote servers and returning a generic "Safe" or "Unsafe" label without context. **InspectPhishing** prioritizes privacy, visual QR inspection, and transparent security education:

- **Zero-Upload Privacy:** Sensitive password-reset links, internal URLs, and QR screenshots never leave your browser—all parsing and scoring execute 100% locally in memory.
- **Built-In QR "Quishing" Triage:** Upload or drag-and-drop QR code images to decode hidden payloads safely before visiting them on a mobile device.
- **Glass-Box Explanations:** Exposes full URL anatomy (protocol, subdomain, root domain, TLD, path, query parameters) alongside exact heuristic point breakdowns so users learn how to spot social engineering patterns.
- **SOC-Ready Utilities:** Converts malicious links into non-clickable defanged strings (`hxxps://domain[.]com`) for safe incident reporting and exports session triage history to CSV.

---

## Core Detection & Triage Capabilities

### 1. QR Code Image Scanner (Quishing Defense)
- Renders uploaded or drag-and-dropped QR code screenshots onto an off-screen **HTML5 Canvas** and decodes pixel patterns client-side using **`jsQR`**.
- Automatically routes extracted `http://` and `https://` links into the heuristic scoring engine.
- Intercepts non-web payloads (such as `upi://` payment requests, `tel:` triggers, or raw text) and displays them safely inside a warning banner.

### 2. Punycode & Brand Homograph Engine
- Flags internationalized domain name (`xn--`) Punycode prefixes used in visual IDN homograph attacks.
- Normalizes common leetspeak character substitutions (`0 → o`, `1 → l`, `rn → m`) to uncover disguised brand names.
- Computes **Levenshtein edit distance** to catch single-character typosquatting against high-value targets.

### 3. Structural, Lexical & Redirect Heuristics
- Evaluates transport security (unencrypted `http://`), raw IPv4 hostnames, `@` authority-masking tricks, known URL shorteners, high-abuse TLDs, excessive subdomain nesting, open-redirect query parameters, and credential-harvesting keywords.

### 4. Passive DNS-over-HTTPS (DoH) Enrichment
- Queries **Google Public DNS (`dns.google`)** asynchronously to check whether a suspicious hostname resolves to an active IPv4 `A`-record or returns `NXDOMAIN`, with graceful offline fallback.

---

## Composite Risk Scoring Thresholds

Every scanned URL receives a composite score from **0 to 100** mapped across three triage tiers:

| Score Range | Risk Level | Assessment |
| :--- | :--- | :--- |
| **0 – 29** | **LOW RISK** | Standard domain structure with no major spoofing, obfuscation, or redirect indicators triggered. |
| **30 – 59** | **MEDIUM RISK** | Suspicious structural traits detected (such as URL shorteners, unencrypted HTTP, or open-redirect parameters) requiring manual verification. |
| **60 – 100** | **HIGH RISK** | Strong phishing signals triggered—such as Punycode homographs, brand typosquatting, or raw IP hostnames. |

---

## Tech Stack

- **Frontend:** HTML5, CSS3 (Custom Dark SOC Theme), Vanilla JavaScript (ES6+)
- **QR Decoding:** [`jsQR`](https://github.com/cozmo/jsQR) + Off-Screen HTML5 Canvas API
- **Passive DNS Lookup:** Google Public DNS-over-HTTPS (`https://dns.google/resolve`)
- **Hosting:** GitHub Pages

---

## Running Locally

1. **Clone the repository:**
   ```bash
   git clone [https://github.com/peterthamu/InspectPhishing.git](https://github.com/peterthamu/InspectPhishing.git)
   cd InspectPhishing
   ```
2. **Launch in your browser:**
   - Open `index.html` directly in any modern browser, or serve the folder locally using VS Code **Live Server** / Python:
     ```bash
     python -m http.server 8000
     ```
   - Visit `http://localhost:8000` in your browser.

---

## Author

**Peter Gain** — Cyber Security Analyst | Web & Mobile Developer  
- **GitHub:** [@peterthamu](https://github.com/peterthamu)  
- **LinkedIn:** [Peter Gain Thamu Amor](https://www.linkedin.com/in/peter-gain-thamu-amor-3a395a11b/)  
- **Email:** [petergain6@gmail.com](mailto:petergain6@gmail.com)

---

*Disclaimer: InspectPhishing is a static heuristic triage and educational tool. Always verify suspicious links through multiple threat-intelligence sources before interacting with unknown domains.*