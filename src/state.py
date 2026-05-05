from typing import TypedDict, Literal, Optional, List, Dict
from datetime import datetime


class SecurityScanState(TypedDict):
    scan_id: str
    target: str
    target_type: Literal["url", "local_path"]
    scan_status: Literal["pending", "recon", "vuln_scan", "reporting", "completed", "failed"]
    recon_data: Dict
    vulnerabilities: List[Dict]
    current_node: str
    error: Optional[str]
    report: Optional[Dict]
    start_time: datetime
