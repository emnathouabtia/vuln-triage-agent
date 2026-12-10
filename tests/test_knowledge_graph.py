"""Tests du graphe de connaissances, sans réseau ni vrai LLM."""
import pytest
from langchain_core.messages import AIMessage

from cve_search import CVEResult
from knowledge_graph import (VT, ask_graph, build_knowledge_graph, critical_hosts, run_select,
                             shared_vulnerable_software)
from rdflib import RDF

SERVICES = [
    ("OpenSSH", "7.4", "192.168.1.10:22"),
    ("OpenSSH", "7.4", "192.168.1.11:22"),
    ("Apache httpd", "2.4.29", "192.168.1.10:80"),
]
RESULTS = [
    ("OpenSSH", "7.4", "192.168.1.10:22, 192.168.1.11:22", CVEResult("CVE-2023-0001", "ssh issue", 7.5, "HIGH")),
    ("Apache httpd", "2.4.29", "192.168.1.10:80", CVEResult("CVE-2021-0003", "httpd issue", 9.8, "CRITICAL")),
]


class FakeLLM:
    def __init__(self, answer):
        self.answer = answer

    def invoke(self, messages):
        return AIMessage(content=self.answer)


@pytest.fixture
def kg():
    return build_knowledge_graph(SERVICES, RESULTS)


def test_graph_contains_expected_entities(kg):
    assert len(list(kg.subjects(RDF.type, VT.Host))) == 2
    assert len(list(kg.subjects(RDF.type, VT.Service))) == 3
    assert len(list(kg.subjects(RDF.type, VT.Software))) == 2
    assert len(list(kg.subjects(RDF.type, VT.Vulnerability))) == 2


def test_critical_hosts_filters_on_cvss(kg):
    rows = critical_hosts(kg, min_cvss=9.0)
    assert [(r["address"], r["cve"]) for r in rows] == [("192.168.1.10", "CVE-2021-0003")]


def test_shared_software_counts_hosts(kg):
    rows = shared_vulnerable_software(kg)
    assert len(rows) == 1
    assert rows[0]["product"] == "OpenSSH" and rows[0]["hosts"] == 2


def test_update_queries_are_refused(kg):
    with pytest.raises(ValueError):
        run_select(kg, "DELETE WHERE { ?s ?p ?o }")
    with pytest.raises(ValueError):
        run_select(kg, "SELECT * WHERE { SERVICE <http://example.org/sparql> { ?s ?p ?o } }")


def test_variable_named_service_is_allowed(kg):
    rows = run_select(kg, "SELECT ?service WHERE { ?host vt:hasService ?service }")
    assert len(rows) == 3


def test_ask_graph_runs_the_generated_query(kg):
    llm = FakeLLM("```sparql\nSELECT ?cve WHERE { ?v vt:cveId ?cve ; vt:severity \"CRITICAL\" }\n```")
    query, rows = ask_graph(kg, "Quelles CVE sont critiques ?", llm)
    assert query.startswith("SELECT")
    assert rows == [{"cve": "CVE-2021-0003"}]


def test_ask_graph_refuses_a_malicious_query(kg):
    with pytest.raises(ValueError):
        ask_graph(kg, "Efface tout", FakeLLM("DELETE WHERE { ?s ?p ?o }"))
