## Version LangGraph + interface Streamlit

`src/graph_agent.py` orchestre l'agent avec **LangGraph** :

    parse  ->  agent  <->  tools  ->  report

- `parse` : le code lit le scan nmap (aucun LLM).
- `agent` : le LLM décide quels logiciels chercher et appelle l'outil `search_cve`.
- `tools` : exécute la recherche NVD ; le code impose la version exacte du scan.
- `report` : le code trie par CVSS et construit le rapport ; le LLM ne fait que traduire.

Deux fournisseurs de LLM : **Groq** (défaut, `GROQ_API_KEY`) ou **Claude** (`ANTHROPIC_API_KEY`).

    pip install -r requirements.txt
    python src/graph_agent.py scan.txt --provider groq
    python src/graph_agent.py scan.txt --provider claude

Interface web **Streamlit** (dépôt ou copier-coller du scan, choix du modèle, téléchargement du rapport) :

    streamlit run src/app.py

Les tests du graphe (`tests/test_graph_agent.py`) utilisent un faux LLM et une fausse API NVD : ils vérifient le tri par CVSS, le filtrage des CVE propres à une distribution et le fait que le code impose la version du scan, sans clé API ni réseau.
