from datetime import datetime
from src.state import SecurityScanState
from src.utils.logging_config import logger


def report_generator_node(state: SecurityScanState) -> SecurityScanState:
    state["current_node"] = "report_generator"
    logger.info("Generating security report")

    try:
        vulns = state.get("vulnerabilities", [])
        severity_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
        for v in vulns:
            sev = v.get("severity", "Info")
            if sev in severity_counts:
                severity_counts[sev] += 1

        state["report"] = {
            "scan_id": state["scan_id"],
            "target": state["target"],
            "target_type": state["target_type"],
            "start_time": state.get("start_time", datetime.utcnow()).isoformat(),
            "end_time": datetime.utcnow().isoformat(),
            "total_vulnerabilities": len(vulns),
            "severity_summary": severity_counts,
            "vulnerabilities": vulns,
            "recon_summary": state.get("recon_data", {}),
            "recommendations": [
                "HTTPS (The Secret Code Language) - Enforce TLS everywhere",
                "Firewalls (The Fire-Proof Wall) - Configure WAF rules",
                "Input Validation (The Guard who checks everyone's bags) - Sanitize all user inputs",
                "Security Headers - Enable HSTS, CSP, X-Frame-Options",
            ],
        }
        state["scan_status"] = "completed"
        state["error"] = None
        logger.info(f"Report generated with {len(vulns)} vulnerabilities.")

    except Exception as e:
        logger.error(f"Report generation failed: {str(e)}")
        state["error"] = str(e)
        state["scan_status"] = "failed"

    return state
