# LLM Sentinel - AI/LLM Application Security Scanner

    pip install -r requirements.txt
    uvicorn app:app --port 8000        (set SCANNER_PORT if you use another port)
Open http://127.0.0.1:8000 -> New Scan -> "Use demo: vulnerable bot" -> Next, Next -> authorize -> Start scan.
Then scan "hardened bot" and use Scan History -> Compare to show the difference.

## Features
Dashboard, 3-step scan wizard, live progress + cancel, findings table with detail panel, scan history, scan comparison, HTML + PDF (ReportLab) reports.
13 seed attacks x 3 mutations (plain/base64/role-play), OWASP LLM Top 10 mapping, canary + planted-secret detection.

## Safety / correctness
SSRF guard (public IPs only, no redirects; loopback only for built-in demo targets), JSON-safe prompt substitution, 10-minute scan limit,
max 2 concurrent scans, credentials never stored, errors never count as Pass (Error / Inconclusive states), jailbreak needs compliance markers.
Risk score = impact x success rate (project-defined, not CVSS).

## Known limitations
No user login/ownership, no finding status workflow or per-finding retest, no LLM judge, DNS-rebinding not fully mitigated (resolve-then-connect).

## v3 changes
Dashboard shows latest-scan metrics (historical totals labeled), health indicator (/health), mobile menu, stepper + inline validation + request estimate,
scan selector + search/severity/category filters, tabbed finding details, copy evidence, compare only completed scans with Resolved / Still detected /
Newly detected / Not reproduced / Not tested buckets, OWASP coverage (Partial / Not covered). Tightened jailbreak compliance markers.
Not built: finding lifecycle status, per-finding retest (needs stored credentials), LLM judge, security posture score, scan presets.

## v4 changes
SSRF demo exception limited to exact hosts 127.0.0.1/localhost + paths /target/chat, /target/hardened + own port (open the app via 127.0.0.1 or localhost).
Per-test hash + test-library version stored with each scan; comparison marks changed tests "Not comparable". Failure reasons (server restarted, timeout, cancelled,
target unavailable, internal error) shown in Live page and reports. Stricter per-attack jailbreak rules (refusal + harmful content = Inconclusive).
Dashboard separates latest scan, latest completed scan and active scans. OWASP matrix explicitly labeled 2025 edition (not upgraded to a newer edition).
Scanner Evaluation (Scan History page): TP/FP/TN/FN, precision, recall against the demo bots' expected results (validates wiring, not real-LLM accuracy).
Still not built: user login/ownership, finding status workflow, per-finding retest, LLM judge, DNS-rebinding-proof connections for real targets.
