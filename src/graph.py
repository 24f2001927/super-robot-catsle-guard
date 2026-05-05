from langgraph.graph import StateGraph, END
from src.state import SecurityScanState
from src.nodes.input_validator import input_validator_node
from src.nodes.reconnaissance import reconnaissance_node
from src.nodes.vuln_scanner import vuln_scanner_node
from src.nodes.report_generator import report_generator_node
from src.nodes.error_handler import error_handler_node


def after_input_validator(state: SecurityScanState) -> str:
    return "error_handler" if state.get("error") else "reconnaissance"


def after_reconnaissance(state: SecurityScanState) -> str:
    return "error_handler" if state.get("error") else "vuln_scanner"


def after_vuln_scanner(state: SecurityScanState) -> str:
    return "error_handler" if state.get("error") else "report_generator"


def build_graph():
    builder = StateGraph(SecurityScanState)

    builder.add_node("input_validator", input_validator_node)
    builder.add_node("reconnaissance", reconnaissance_node)
    builder.add_node("vuln_scanner", vuln_scanner_node)
    builder.add_node("report_generator", report_generator_node)
    builder.add_node("error_handler", error_handler_node)

    builder.set_entry_point("input_validator")

    builder.add_conditional_edges("input_validator", after_input_validator)
    builder.add_conditional_edges("reconnaissance", after_reconnaissance)
    builder.add_conditional_edges("vuln_scanner", after_vuln_scanner)

    builder.add_edge("report_generator", END)
    builder.add_edge("error_handler", END)

    return builder.compile()
