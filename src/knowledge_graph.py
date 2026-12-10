"""Graphe de connaissances RDF des résultats d'analyse.

Modèle (espace de noms vt:) :

    Host  --hasService-->      Service  --runsSoftware-->  Software
                               (port)                      (product, version)
    Software --hasVulnerability--> Vulnerability (cveId, cvss, severity, description)

Le graphe se construit à partir des services lus dans le scan et des CVE trouvées,
s'enregistre en Turtle et s'interroge en SPARQL :
- requêtes prêtes à l'emploi (hôtes critiques, logiciels vulnérables sur plusieurs hôtes) ;
- questions en langage naturel traduites en SPARQL par un LLM (text-to-SPARQL),
  avec un garde-fou qui n'exécute que des requêtes SELECT en lecture seule.
"""
import re
from typing import Iterable, List, Tuple

from rdflib import RDF, RDFS, XSD, Graph, Literal, Namespace, URIRef
from rdflib.plugins.sparql import prepareQuery

VT = Namespace("https://github.com/emnathouabtia/vuln-triage-agent/ns#")
NVD_URL = "https://nvd.nist.gov/vuln/detail/"

PREFIXES = f"PREFIX vt: <{VT}>\nPREFIX xsd: <{XSD}>\n"

SCHEMA_FOR_LLM = """Schéma du graphe (préfixe vt:) :
- vt:Host : vt:address (texte, ex. "192.168.1.10")
- vt:Service : vt:port (entier) ; un hôte est relié par  ?host vt:hasService ?service
- vt:Software : vt:product (texte, ex. "OpenSSH"), vt:version (texte) ; ?service vt:runsSoftware ?software
- vt:Vulnerability : vt:cveId (texte), vt:cvss (décimal), vt:severity (texte, ex. "CRITICAL"),
  vt:description (texte) ; ?software vt:hasVulnerability ?vuln"""

TEXT_TO_SPARQL_PROMPT = (
    "Tu traduis une question en une requête SPARQL SELECT sur un graphe de vulnérabilités.\n"
    f"{SCHEMA_FOR_LLM}\n"
    "Règles : uniquement une requête SELECT, sans PREFIX (il est ajouté automatiquement), "
    "en utilisant seulement les classes et propriétés du schéma. "
    "Utilise SELECT DISTINCT pour éviter les doublons. "
    "Réponds uniquement avec la requête, sans explication."
)

# Mots-clés de mise à jour ou d'appel distant (SERVICE), hors noms de variables (?service) et de propriétés
FORBIDDEN = re.compile(r"(?<![?$:\w])(INSERT|DELETE|LOAD|CLEAR|DROP|CREATE|ADD|MOVE|COPY|SERVICE)\b",
                       re.IGNORECASE)


def _slug(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9]+", "_", text).strip("_").lower()


def build_knowledge_graph(services: Iterable[Tuple[str, str, str]],
                          results: Iterable[tuple]) -> Graph:
    """Construit le graphe.

    services : (produit, version, "hôte:port") lus dans le scan
    results  : (produit, version, hôtes, CVEResult) gardés pour le rapport
    """
    g = Graph()
    g.bind("vt", VT)

    def software_node(product: str, version: str) -> URIRef:
        node = VT[f"software/{_slug(product)}/{_slug(version)}"]
        g.add((node, RDF.type, VT.Software))
        g.add((node, VT.product, Literal(product)))
        g.add((node, VT.version, Literal(version)))
        return node

    for product, version, where in services:
        address, _, port = where.rpartition(":")
        host = VT[f"host/{_slug(address)}"]
        service = VT[f"service/{_slug(address)}/{port}"]
        g.add((host, RDF.type, VT.Host))
        g.add((host, VT.address, Literal(address)))
        g.add((service, RDF.type, VT.Service))
        g.add((service, VT.port, Literal(int(port), datatype=XSD.integer)))
        g.add((host, VT.hasService, service))
        g.add((service, VT.runsSoftware, software_node(product, version)))

    for product, version, _hosts, cve in results:
        vuln = VT[f"vulnerability/{cve.cve_id}"]
        g.add((vuln, RDF.type, VT.Vulnerability))
        g.add((vuln, VT.cveId, Literal(cve.cve_id)))
        g.add((vuln, VT.cvss, Literal(cve.cvss_score, datatype=XSD.decimal)))
        g.add((vuln, VT.severity, Literal(cve.severity)))
        g.add((vuln, VT.description, Literal(" ".join(cve.description.split()))))
        g.add((vuln, RDFS.seeAlso, URIRef(NVD_URL + cve.cve_id)))
        g.add((software_node(product, version), VT.hasVulnerability, vuln))
    return g


def run_select(g: Graph, query: str) -> List[dict]:
    """Exécute une requête SELECT en lecture seule. Refuse tout le reste."""
    if FORBIDDEN.search(query):
        raise ValueError("Requête refusée : seules les requêtes SELECT en lecture sont autorisées.")
    full = query if "PREFIX vt:" in query else PREFIXES + query
    parsed = prepareQuery(full)
    if parsed.algebra.name != "SelectQuery":
        raise ValueError("Requête refusée : seules les requêtes SELECT sont autorisées.")
    rows = g.query(parsed)
    return [{str(k): (v.toPython() if v is not None else None) for k, v in row.asdict().items()}
            for row in rows]


def critical_hosts(g: Graph, min_cvss: float = 9.0) -> List[dict]:
    """Hôtes exposés à au moins une CVE de score CVSS >= min_cvss."""
    return run_select(g, f"""
        SELECT ?address ?port ?product ?version ?cve ?cvss WHERE {{
            ?host vt:address ?address ; vt:hasService ?service .
            ?service vt:port ?port ; vt:runsSoftware ?software .
            ?software vt:product ?product ; vt:version ?version ; vt:hasVulnerability ?vuln .
            ?vuln vt:cveId ?cve ; vt:cvss ?cvss .
            FILTER (?cvss >= {float(min_cvss)})
        }}
        ORDER BY DESC(?cvss) ?address
    """)


def shared_vulnerable_software(g: Graph) -> List[dict]:
    """Logiciels vulnérables installés sur plusieurs hôtes : à corriger en priorité."""
    return run_select(g, """
        SELECT ?product ?version (COUNT(DISTINCT ?host) AS ?hosts) (MAX(?cvss) AS ?max_cvss) WHERE {
            ?host vt:hasService ?service .
            ?service vt:runsSoftware ?software .
            ?software vt:product ?product ; vt:version ?version ; vt:hasVulnerability ?vuln .
            ?vuln vt:cvss ?cvss .
        }
        GROUP BY ?product ?version
        HAVING (COUNT(DISTINCT ?host) > 1)
        ORDER BY DESC(?hosts) DESC(?max_cvss)
    """)


def _extract_query(text: str) -> str:
    match = re.search(r"```(?:sparql)?\s*(.*?)```", text, re.DOTALL | re.IGNORECASE)
    return (match.group(1) if match else text).strip()


def ask_graph(g: Graph, question: str, llm) -> Tuple[str, List[dict]]:
    """Question en langage naturel -> requête SPARQL générée par le LLM -> résultats.

    Le LLM ne fait qu'écrire la requête : c'est le code qui la valide (SELECT seulement)
    et l'exécute. Renvoie la requête, pour qu'on puisse vérifier ce qui a été exécuté.
    """
    from langchain_core.messages import HumanMessage, SystemMessage

    answer = llm.invoke([SystemMessage(TEXT_TO_SPARQL_PROMPT), HumanMessage(question)])
    query = _extract_query(str(answer.content))
    return query, run_select(g, query)


if __name__ == "__main__":
    import argparse
    import json

    parser = argparse.ArgumentParser(description="Interroger le graphe de connaissances (Turtle)")
    parser.add_argument("graph", help="fichier .ttl produit par graph_agent.py")
    parser.add_argument("question", nargs="?", help="question en langage naturel (sinon : hôtes critiques)")
    parser.add_argument("--provider", choices=["groq", "claude"], default="groq")
    cli = parser.parse_args()

    kg = Graph().parse(cli.graph, format="turtle")
    if cli.question:
        from graph_agent import get_llm

        sparql, rows = ask_graph(kg, cli.question, get_llm(cli.provider))
        print("Requête SPARQL générée :\n" + sparql + "\n")
    else:
        rows = critical_hosts(kg)
    print(json.dumps(rows, indent=2, ensure_ascii=False, default=str))
