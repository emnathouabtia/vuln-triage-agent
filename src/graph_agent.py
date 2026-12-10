"""Agent de triage de vulnérabilités orchestré avec LangGraph.

Graphe : parse -> agent <-> tools -> report
- parse  : le code lit le scan nmap (aucun LLM)
- agent  : le LLM décide pour quels logiciels appeler l'outil search_cve
- tools  : exécute search_cve (API NVD) ; le code impose la version exacte du scan
- report : le code trie par CVSS et construit le rapport ; le LLM ne fait que traduire

Fournisseurs LLM : Groq (défaut) ou Claude (Anthropic), via --provider.
"""
import os
import re
import time
from datetime import datetime
from typing import Annotated, List, TypedDict

from langchain_core.messages import HumanMessage, SystemMessage
from langchain_core.tools import tool
from langgraph.graph import END, START, StateGraph
from langgraph.graph.message import add_messages
from langgraph.prebuilt import ToolNode, tools_condition

from cve_search import search_cve_for_version
from prioritize import compute_priority
from knowledge_graph import build_knowledge_graph
from scan_parser import parse_nmap_text

MAX_TOOL_ROUNDS = 12  # garde-fou contre une boucle infinie
NVD_DELAY = 6         # secondes entre deux appels NVD (limite de l'API sans clé)

# CVE propres à une distribution : faux positifs pour un serveur Debian/Ubuntu
DISTRO_NOISE = ("red hat enterprise linux", "rhel", "suse", "oracle linux", "windows installer")

SYSTEM_PROMPT = (
    "Tu es un analyste sécurité. Utilise l'outil search_cve pour chaque logiciel "
    "de la liste. N'ajoute aucune information qui ne vient pas de l'outil."
)

TRANSLATE_PROMPT = (
    "Traduis chaque description de vulnérabilité en français, fidèlement, en une "
    "phrase. N'ajoute rien, ne supprime rien, n'interprète pas. Réponds uniquement "
    "avec une ligne par CVE au format : CVE-ID | traduction"
)


class TriageState(TypedDict):
    scan_text: str
    services: list          # (produit, version, "hôte:port") lus dans le scan
    messages: Annotated[list, add_messages]
    report: str
    kg: object              # graphe de connaissances RDF (rdflib.Graph) construit à la fin


def get_llm(provider: str = "groq"):
    """Modèle de chat LangChain : Groq ou Claude (Anthropic)."""
    if provider == "claude":
        from langchain_anthropic import ChatAnthropic
        return ChatAnthropic(model=os.environ.get("CLAUDE_MODEL", "claude-haiku-4-5"),
                             temperature=0, max_retries=3)
    from langchain_groq import ChatGroq
    return ChatGroq(model=os.environ.get("GROQ_MODEL", "openai/gpt-oss-20b"),
                    temperature=0, max_retries=3)


def clean(text: str) -> str:
    return " ".join(text.split())


def resolve(services: list, service: str, version: str):
    """Retrouve le logiciel du scan correspondant à l'appel du LLM (version exacte du scan)."""
    s = service.lower()
    for product, ver, _ in services:
        p = product.lower()
        if (s in p or p in s) and (ver.startswith(version) or version.startswith(ver)):
            return product, ver
    return service, version


def hosts_for(services: list, product: str, version: str) -> str:
    found = []
    for p, v, where in services:
        if p == product and v == version and where not in found:
            found.append(where)
    return ", ".join(found) or "-"


def build_report(services: list, results: list, translations: dict, top_n: int, source: str) -> str:
    """Rapport Markdown trié par CVSS décroissant. Construit par le code, jamais par le LLM."""
    if not results:
        return "# Rapport de triage des vulnérabilités\n\nAucune CVE trouvée."
    rows = sorted(results, key=lambda r: r[3].cvss_score, reverse=True)
    nb_hosts = len({w.split(":")[0] for _, _, w in services})
    lines = [
        "# Rapport de triage des vulnérabilités",
        "",
        f"- Date : {datetime.now().strftime('%Y-%m-%d %H:%M')}",
        f"- Source du scan : {source} ({nb_hosts} hôte(s))",
        f"- Tri : CVSS décroissant (calculé par le code), {top_n} CVE les plus graves par logiciel",
        "",
        "| Logiciel | Hôtes | CVE | CVSS | Description |",
        "|---|---|---|---|---|",
    ]
    for product, _version, where, c in rows:
        desc = (translations.get(c.cve_id) or clean(c.description)[:300]).replace("|", "/")
        lines.append(f"| {product} | {where} | {c.cve_id} | {c.cvss_score} | {desc} |")
    lines += ["", "Action : mettre à jour chaque logiciel vers la dernière version stable."]
    return "\n".join(lines)


def build_graph(llm, top_n: int = 5, source: str = "scan", nvd_delay: float = NVD_DELAY,
                translate: bool = True, log=print):
    """Construit le graphe LangGraph. `results` garde les CVE structurées pour le rapport."""
    results: List[tuple] = []
    context = {"services": []}
    searched = {}  # (produit, version) -> résumé déjà renvoyé : un logiciel n'est cherché qu'une fois

    @tool
    def search_cve(service: str, version: str) -> str:
        """Cherche les CVE connues pour un logiciel et une version donnés.

        Args:
            service: nom du logiciel, ex. 'OpenSSH', 'Apache httpd'
            version: numéro de version seul, ex. '7.4'
        """
        services = context["services"]
        product, ver = resolve(services, service, version)
        if (product, ver) in searched:
            log(f"[agent] {product} {ver} déjà analysé : appel ignoré")
            return searched[(product, ver)]
        if (product, ver) != (service, version):
            log(f"[agent] version corrigée d'après le scan : {product} {ver}")
        cves = search_cve_for_version(product, ver)
        time.sleep(nvd_delay)
        cves = [c for c in cves if not any(k in c.description.lower() for k in DISTRO_NOISE)]
        if not cves:
            searched[(product, ver)] = "Aucune CVE trouvée."
            return searched[(product, ver)]
        cves = sorted(cves, key=lambda c: c.cvss_score, reverse=True)
        score, label = compute_priority(cves)
        where = hosts_for(services, product, ver)
        summary = f"Priorité: {label} (CVSS max {score})\n"
        for c in cves[:top_n]:
            results.append((product, ver, where, c))
            summary += f"- {c.cve_id} (CVSS {c.cvss_score}): {clean(c.description)[:300]}\n"
        log(f"[agent] {product} {ver} : {len(cves)} CVE, priorité {label}")
        searched[(product, ver)] = summary
        return summary

    llm_with_tools = llm.bind_tools([search_cve])

    def parse_node(state: TriageState):
        findings = parse_nmap_text(state["scan_text"])
        services = [(f.product, f.version, f"{f.host}:{f.port}") for f in findings]
        context["services"] = services
        unique = list(dict.fromkeys((p, v) for p, v, _ in services))
        log(f"[parse] {len(services)} service(s), {len(unique)} logiciel(s) distinct(s)")
        software = "\n".join(f"- {p}, version {v}" for p, v in unique)
        return {
            "services": services,
            "messages": [
                SystemMessage(SYSTEM_PROMPT),
                HumanMessage(
                    f"Logiciels détectés par le scan :\n{software}\n\n"
                    "Pour CHAQUE logiciel de cette liste, appelle search_cve avec le nom "
                    "du logiciel et le numéro de version seul. Quand tous les appels sont "
                    "faits, réponds uniquement : OK."
                ),
            ],
        }

    def route_after_parse(state: TriageState):
        return "agent" if state["services"] else "report"

    def agent_node(state: TriageState):
        rounds = sum(1 for m in state["messages"] if getattr(m, "tool_calls", None))
        if rounds >= MAX_TOOL_ROUNDS:
            log("[agent] nombre maximal de tours atteint")
            return {"messages": []}
        return {"messages": [llm_with_tools.invoke(state["messages"])]}

    def report_node(state: TriageState):
        translations = {}
        if translate and results:
            unique = {c.cve_id: c for *_, c in results}
            lines = "\n".join(f"{cid} | {clean(c.description)[:300]}" for cid, c in unique.items())
            try:
                out = llm.invoke([SystemMessage(TRANSLATE_PROMPT), HumanMessage(lines)]).content
                for line in str(out).splitlines():
                    if "|" in line:
                        cid, txt = line.split("|", 1)
                        translations[cid.strip().strip("*- ")] = txt.strip()
            except Exception as e:  # rapport produit même sans traduction
                log(f"[report] traduction impossible : {type(e).__name__}")
        return {
            "report": build_report(state["services"], results, translations, top_n, source),
            "kg": build_knowledge_graph(state["services"], results),
        }

    graph = StateGraph(TriageState)
    graph.add_node("parse", parse_node)
    graph.add_node("agent", agent_node)
    graph.add_node("tools", ToolNode([search_cve]))
    graph.add_node("report", report_node)
    graph.add_edge(START, "parse")
    graph.add_conditional_edges("parse", route_after_parse, {"agent": "agent", "report": "report"})
    graph.add_conditional_edges("agent", tools_condition, {"tools": "tools", END: "report"})
    graph.add_edge("tools", "agent")
    graph.add_edge("report", END)
    return graph.compile()


def analyze(scan_text: str, provider: str = "groq", top_n: int = 5, source: str = "scan", log=print):
    """Lance le graphe et renvoie (rapport Markdown, graphe de connaissances RDF)."""
    app = build_graph(get_llm(provider), top_n=top_n, source=source, log=log)
    final = app.invoke({"scan_text": scan_text, "services": [], "messages": [], "report": "", "kg": None},
                       {"recursion_limit": 2 * MAX_TOOL_ROUNDS + 10})
    return final["report"], final["kg"]


def run(scan_text: str, provider: str = "groq", top_n: int = 5, source: str = "scan", log=print) -> str:
    return analyze(scan_text, provider=provider, top_n=top_n, source=source, log=log)[0]


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Triage de vulnérabilités (LangGraph)")
    parser.add_argument("scan", help="fichier de scan nmap -sV")
    parser.add_argument("--provider", choices=["groq", "claude"], default="groq")
    parser.add_argument("--top", type=int, default=5)
    parser.add_argument("--output", default="rapport.md")
    parser.add_argument("--graph-out", default="rapport.ttl", help="graphe RDF (Turtle)")
    cli = parser.parse_args()

    with open(cli.scan, encoding="utf-8-sig", errors="ignore") as f:
        text = f.read()
    report, kg = analyze(text, provider=cli.provider, top_n=cli.top, source=os.path.basename(cli.scan))
    with open(cli.output, "w", encoding="utf-8") as f:
        f.write(report + "\n")
    print(report)
    kg.serialize(destination=cli.graph_out, format="turtle")
    print(f"\n[agent] rapport enregistré : {cli.output}")
    print(f"[agent] graphe de connaissances enregistré : {cli.graph_out} ({len(kg)} triplets)")
