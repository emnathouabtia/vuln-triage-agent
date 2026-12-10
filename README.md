# vuln-triage-agent

Agent LLM de triage de vulnérabilités. À partir d'un scan Nmap (`nmap -sV`), il identifie les logiciels exposés, interroge la base NVD pour trouver leurs CVE, les trie par score CVSS et produit un rapport. Les résultats sont aussi enregistrés dans un graphe de connaissances RDF, interrogeable en SPARQL ou en langage naturel.

## Fonctionnement

L'agent est un graphe LangGraph à quatre étapes :

```
parse  ->  agent  <->  tools  ->  report
```

- **parse** : lit le scan et extrait les services (hôte, port, produit, version).
- **agent** : le LLM décide quels logiciels analyser et appelle l'outil de recherche NVD (tool calling).
- **tools** : interroge l'API NVD. La version utilisée est toujours celle du scan (le code corrige le LLM s'il la modifie), et chaque logiciel n'est recherché qu'une seule fois.
- **report** : le tri par CVSS est fait par le code, pas par le LLM. Le rapport Markdown et le graphe RDF sont générés à cette étape.

Garde-fous : nombre maximal d'appels d'outils (`MAX_TOOL_ROUNDS`), délai entre les requêtes NVD, requêtes SPARQL limitées à `SELECT` (lecture seule).

## Graphe de connaissances (RDF / SPARQL)

Le rapport est converti en graphe RDF (`rdflib`, format Turtle) :

```
Host --hasService--> Service --runs--> Software --hasVulnerability--> Vulnerability
```

Requêtes disponibles :
- hôtes exposés à une CVE critique (CVSS >= 9.0) ;
- logiciels vulnérables partagés entre plusieurs hôtes ;
- question en langage naturel : le LLM génère une requête SPARQL `SELECT`, validée avant exécution.

## Installation

```bash
pip install -r requirements.txt
```

Variables d'environnement :
- `GROQ_API_KEY` pour le fournisseur Groq (par défaut) ;
- `ANTHROPIC_API_KEY` pour `--provider claude`.

## Utilisation

Ligne de commande :

```bash
python src/graph_agent.py scan.txt                    # Groq
python src/graph_agent.py scan.txt --provider claude  # Claude
```

Sorties : `rapport.md` (rapport) et `rapport.ttl` (graphe RDF).

Interroger le graphe :

```bash
python src/knowledge_graph.py rapport.ttl
python src/knowledge_graph.py rapport.ttl "Quels hôtes exposent OpenSSH ?"
```

Interface web :

```bash
python -m streamlit run src/app.py
```

## Tests

```bash
python -m pytest -q
```

Les tests utilisent un faux LLM et n'appellent ni l'API du LLM ni NVD.

## Stack

Python, LangGraph, LangChain (Groq, Anthropic), API NVD, rdflib (RDF, SPARQL), Streamlit, pytest, GitHub Actions.
