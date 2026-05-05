import argparse
import sys
from datetime import datetime
from src.state import SecurityScanState
from src.graph import build_graph
from src.utils.logging_config import logger


def main():
    parser = argparse.ArgumentParser(description="Super Robot Castle Guard - AI Security Agent")
    parser.add_argument("target", help="Target URL or local path to scan")
    args = parser.parse_args()

    state: SecurityScanState = {
        "scan_id": "",
        "target": args.target,
        "target_type": "url",
        "scan_status": "pending",
        "recon_data": {},
        "vulnerabilities": [],
        "current_node": "",
        "error": None,
        "report": None,
        "start_time": datetime.utcnow(),
    }

    logger.info(f"Starting security scan for target: {args.target}")
    graph = build_graph()

    try:
        result = graph.invoke(state)
        if result.get("report"):
            print("\n=== SECURITY REPORT ===")
            for k, v in result["report"].items():
                if k != "vulnerabilities":
                    print(f"{k}: {v}")
            print("\nVulnerabilities:")
            for v in result["report"].get("vulnerabilities", []):
                print(f"  [{v['severity']}] {v['type']} - {v['description']}")
                print(f"    Location: {v['location']}")
                print(f"    Fix: {v['fix_recommendation']}\n")
        elif result.get("error"):
            print(f"Scan failed: {result['error']}")
            sys.exit(1)
    except Exception as e:
        logger.error(f"Graph execution failed: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
