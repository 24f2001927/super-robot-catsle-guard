import requests
from urllib.parse import urljoin
from src.state import SecurityScanState
from src.utils.logging_config import logger
from src.utils.llm_helper import get_llm


def _check_injection(url: str, endpoints: list) -> list:
    vulns = []
    test_payload = "' OR '1'='1"
    for ep in endpoints[:10]:
        try:
            resp = requests.get(ep, params={"q": test_payload}, timeout=5)
            if "syntax" in resp.text.lower() or "error" in resp.text.lower():
                vulns.append({
                    "id": "INJ-001",
                    "type": "SQL Injection",
                    "severity": "High",
                    "description": f"Potential SQL injection at {ep}",
                    "location": ep,
                    "fix_recommendation": "Use parameterized queries and input validation (OWASP Input Validation).",
                })
        except Exception:
            pass
    return vulns


def _check_security_headers(headers: dict) -> list:
    vulns = []
    required = {
        "Strict-Transport-Security": "HTTPS (HSTS)",
        "Content-Security-Policy": "CSP (Content Security Policy)",
        "X-Frame-Options": "Clickjacking Protection",
    }
    for h, name in required.items():
        if h not in headers:
            vulns.append({
                "id": f"HDR-{len(vulns)+1:03d}",
                "type": "Missing Security Header",
                "severity": "Medium",
                "description": f"Missing {h} header",
                "location": "HTTP Response Headers",
                "fix_recommendation": f"Add {h} header ({name}).",
            })
    return vulns


def _zero_day_analysis(recon_data: dict, target: str) -> list:
    try:
        llm = get_llm()
        prompt = (
            f"Analyze this web app recon data and identify potential logic flaws or zero-day vulnerabilities. "
            f"Target: {target}. Recon: {recon_data}. "
            "Return a JSON list of vulnerabilities with keys: id, type, severity, description, location, fix_recommendation."
        )
        resp = llm.invoke(prompt)
        import json
        content = resp.content if hasattr(resp, "content") else str(resp)
        start = content.find("[")
        end = content.rfind("]") + 1
        if start != -1 and end != 0:
            return json.loads(content[start:end])
    except Exception as e:
        logger.warning(f"Zero-day LLM analysis failed: {e}")
    return []


def vuln_scanner_node(state: SecurityScanState) -> SecurityScanState:
    state["current_node"] = "vuln_scanner"
    logger.info("Starting vulnerability scan")

    try:
        vulns = []
        recon = state.get("recon_data", {})

        if state["target_type"] == "url":
            vulns.extend(_check_injection(state["target"], recon.get("endpoints", [])))
            vulns.extend(_check_security_headers(recon.get("headers", {})))
            vulns.extend(_zero_day_analysis(recon, state["target"]))
        else:
            vulns.append({
                "id": "SAST-001",
                "type": "Local Code Review",
                "severity": "Info",
                "description": f"Scanned {len(recon.get('files', []))} files locally",
                "location": state["target"],
                "fix_recommendation": "Run SAST tools like Bandit (Python) or ESLint (JS) for deeper analysis.",
            })

        state["vulnerabilities"] = vulns
        state["scan_status"] = "reporting"
        state["error"] = None
        logger.info(f"Vulnerability scan completed. Found {len(vulns)} issues.")

    except Exception as e:
        logger.error(f"Vulnerability scan failed: {str(e)}")
        state["error"] = str(e)
        state["scan_status"] = "failed"

    return state
