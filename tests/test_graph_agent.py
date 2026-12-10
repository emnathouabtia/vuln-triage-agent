"""Tests du graphe LangGraph sans appel réseau : faux LLM et fausse API NVD."""
from langchain_core.messages import AIMessage

import graph_agent
from knowledge_graph import VT
from cve_search import CVEResult


class FakeLLM:
    """Faux modèle : appelle search_cve une fois par logiciel, puis répond OK."""

    def __init__(self, calls):
        self.calls = calls
        self.turn = 0

    def bind_tools(self, tools):
        return self

    def invoke(self, messages):
        if self.turn < len(self.calls):
            service, version = self.calls[self.turn]
            self.turn += 1
            return AIMessage(content="", tool_calls=[{
                "name": "search_cve", "args": {"service": service, "version": version},
                "id": f"call_{self.turn}"}])
        return AIMessage(content="OK")


FAKE_CVES = {
    "OpenSSH": [CVEResult("CVE-2023-0001", "ssh issue", 7.5, "HIGH"),
                CVEResult("CVE-2023-0002", "Red Hat Enterprise Linux only", 9.9, "CRITICAL")],
    "Apache httpd": [CVEResult("CVE-2021-0003", "httpd issue", 9.8, "CRITICAL")],
}

SCAN = """192.168.1.10 22 ssh OpenSSH 7.4
192.168.1.10 80 http Apache httpd 2.4.29
"""


def run_fake(monkeypatch, calls):
    monkeypatch.setattr(graph_agent, "search_cve_for_version",
                        lambda product, version: FAKE_CVES.get(product, []))
    app = graph_agent.build_graph(FakeLLM(calls), nvd_delay=0, translate=False, log=lambda *_: None)
    return app.invoke({"scan_text": SCAN, "services": [], "messages": [], "report": "", "kg": None})


def test_report_is_sorted_by_cvss(monkeypatch):
    report = run_fake(monkeypatch, [("OpenSSH", "7.4"), ("Apache httpd", "2.4.29")])["report"]
    assert report.index("CVE-2021-0003") < report.index("CVE-2023-0001")  # 9.8 avant 7.5


def test_distribution_specific_cves_are_dropped(monkeypatch):
    report = run_fake(monkeypatch, [("OpenSSH", "7.4")])["report"]
    assert "CVE-2023-0002" not in report


def test_code_enforces_scan_version(monkeypatch):
    seen = []
    monkeypatch.setattr(graph_agent, "search_cve_for_version",
                        lambda product, version: seen.append((product, version)) or [])
    app = graph_agent.build_graph(FakeLLM([("openssh", "7")]), nvd_delay=0,
                                  translate=False, log=lambda *_: None)
    app.invoke({"scan_text": SCAN, "services": [], "messages": [], "report": "", "kg": None})
    assert seen == [("OpenSSH", "7.4")]  # le LLM a dit "7", le code impose "7.4"


def test_empty_scan_goes_straight_to_report(monkeypatch):
    app = graph_agent.build_graph(FakeLLM([]), nvd_delay=0, translate=False, log=lambda *_: None)
    final = app.invoke({"scan_text": "rien", "services": [], "messages": [], "report": "", "kg": None})
    assert "Aucune CVE" in final["report"]


def test_analysis_builds_a_knowledge_graph(monkeypatch):
    final = run_fake(monkeypatch, [("OpenSSH", "7.4"), ("Apache httpd", "2.4.29")])
    vulns = {str(v) for v in final["kg"].objects(None, VT.cveId)}
    assert vulns == {"CVE-2023-0001", "CVE-2021-0003"}


def test_same_software_is_searched_only_once(monkeypatch):
    calls = []
    monkeypatch.setattr(graph_agent, "search_cve_for_version",
                        lambda product, version: calls.append(product) or FAKE_CVES.get(product, []))
    app = graph_agent.build_graph(FakeLLM([("Apache httpd", "2.4.29"), ("Apache httpd", "2.4.29")]),
                                  nvd_delay=0, translate=False, log=lambda *_: None)
    report = app.invoke({"scan_text": SCAN, "services": [], "messages": [], "report": "", "kg": None})["report"]
    assert calls == ["Apache httpd"]
    assert report.count("CVE-2021-0003") == 1
