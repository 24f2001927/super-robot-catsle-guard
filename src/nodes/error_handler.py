from src.state import SecurityScanState
from src.utils.logging_config import logger


def error_handler_node(state: SecurityScanState) -> SecurityScanState:
    state["current_node"] = "error_handler"
    logger.error(f"Scan failed with error: {state.get('error', 'Unknown error')}")
    state["scan_status"] = "failed"
    return state
