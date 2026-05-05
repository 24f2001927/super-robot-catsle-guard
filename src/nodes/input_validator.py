import uuid
from datetime import datetime
from typing import Literal
from urllib.parse import urlparse
import os

from src.state import SecurityScanState
from src.utils.logging_config import logger


def input_validator_node(state: SecurityScanState) -> SecurityScanState:
    state["current_node"] = "input_validator"
    logger.info(f"Validating input target: {state['target']}")

    try:
        target = state["target"]
        target_type: Literal["url", "local_path"] = "url"

        parsed = urlparse(target)
        if parsed.scheme and parsed.netloc:
            target_type = "url"
        elif os.path.exists(target):
            target_type = "local_path"
        else:
            raise ValueError(f"Target is neither a valid URL nor an existing local path: {target}")

        state["target_type"] = target_type
        state["scan_id"] = str(uuid.uuid4())
        state["scan_status"] = "recon"
        state["start_time"] = datetime.utcnow()
        state["recon_data"] = {}
        state["vulnerabilities"] = []
        state["report"] = None
        state["error"] = None

        logger.info(f"Input validated successfully. Type: {target_type}, Scan ID: {state['scan_id']}")

    except Exception as e:
        logger.error(f"Input validation failed: {str(e)}")
        state["error"] = str(e)
        state["scan_status"] = "failed"

    return state
