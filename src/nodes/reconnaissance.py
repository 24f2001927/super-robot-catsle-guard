import requests
from urllib.parse import urlparse, urljoin
from bs4 import BeautifulSoup
import os
import re

from src.state import SecurityScanState
from src.utils.logging_config import logger


def _recon_url(target: str) -> dict:
    result = {
        "endpoints": [],
        "tech_stack": [],
        "forms": [],
        "headers": {},
    }

    try:
        resp = requests.get(target, timeout=10, allow_redirects=True)
        result["headers"] = dict(resp.headers)
        soup = BeautifulSoup(resp.text, "html.parser")

        for tag in soup.find_all(["a", "form"]):
            if tag.name == "a" and tag.get("href"):
                url = urljoin(target, tag["href"])
                if url not in result["endpoints"]:
                    result["endpoints"].append(url)
            if tag.name == "form":
                result["forms"].append({
                    "action": tag.get("action", ""),
                    "method": tag.get("method", "get").upper(),
                    "inputs": [i.get("name") for i in tag.find_all("input")],
                })

        server = resp.headers.get("Server", "")
        if server:
            result["tech_stack"].append(f"Server: {server}")
        powered = resp.headers.get("X-Powered-By", "")
        if powered:
            result["tech_stack"].append(f"X-Powered-By: {powered}")

    except Exception as e:
        logger.warning(f"URL recon partial failure: {e}")

    return result


def _recon_local(path: str) -> dict:
    result = {
        "files": [],
        "file_types": {},
        "entry_points": [],
    }

    for root, _, files in os.walk(path):
        for f in files:
            full = os.path.join(root, f)
            ext = os.path.splitext(f)[1]
            result["files"].append(full)
            result["file_types"][ext] = result["file_types"].get(ext, 0) + 1
            if re.search(r"(main|app|index|server)\.(py|js|ts|java)$", f):
                result["entry_points"].append(full)

    return result


def reconnaissance_node(state: SecurityScanState) -> SecurityScanState:
    state["current_node"] = "reconnaissance"
    logger.info(f"Starting reconnaissance on {state['target']} ({state['target_type']})")

    try:
        if state["target_type"] == "url":
            state["recon_data"] = _recon_url(state["target"])
        else:
            state["recon_data"] = _recon_local(state["target"])

        state["scan_status"] = "vuln_scan"
        state["error"] = None
        logger.info(f"Reconnaissance completed. Found {len(state['recon_data'].get('endpoints', state['recon_data'].get('files', [])))} items.")

    except Exception as e:
        logger.error(f"Reconnaissance failed: {str(e)}")
        state["error"] = str(e)
        state["scan_status"] = "failed"

    return state
