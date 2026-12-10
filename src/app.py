"""Interface Streamlit de l'agent de triage. Lancer avec : streamlit run src/app.py"""
import os
import sys

import streamlit as st

sys.path.insert(0, os.path.dirname(__file__))
from graph_agent import analyze, get_llm  # noqa: E402
from knowledge_graph import ask_graph, critical_hosts, shared_vulnerable_software  # noqa: E402

st.set_page_config(page_title="Vuln Triage Agent", layout="wide")
st.title("Triage de vulnérabilités")
st.caption("Scan nmap -sV → CVE de l'API NVD → rapport trié par CVSS. "
           "À n'utiliser que sur des machines que vous avez le droit de scanner.")

with st.sidebar:
    provider = st.selectbox("Modèle", ["groq", "claude"],
                            format_func=lambda p: "Groq (gpt-oss-20b)" if p == "groq" else "Claude (Anthropic)")
    top_n = st.slider("CVE gardées par logiciel", 1, 10, 5)
    key_name = "GROQ_API_KEY" if provider == "groq" else "ANTHROPIC_API_KEY"
    if not os.environ.get(key_name):
        st.warning(f"Variable d'environnement {key_name} absente.")

uploaded = st.file_uploader("Fichier de scan (sortie de nmap -sV -oN)", type=["txt", "nmap"])
pasted = st.text_area("Ou collez le scan ici", height=150,
                      placeholder="192.168.1.10 22 ssh OpenSSH 7.4\n192.168.1.10 80 http Apache httpd 2.4.29")

if st.button("Analyser", type="primary"):
    scan_text = uploaded.read().decode("utf-8", errors="ignore") if uploaded else pasted
    if not scan_text.strip():
        st.error("Ajoutez un scan.")
        st.stop()
    source = uploaded.name if uploaded else "texte collé"
    with st.status("Analyse en cours…", expanded=True) as status:
        report, kg = analyze(scan_text, provider=provider, top_n=top_n, source=source, log=st.write)
        status.update(label="Analyse terminée", state="complete")
    st.session_state["report"], st.session_state["kg"] = report, kg

if "report" in st.session_state:
    report, kg = st.session_state["report"], st.session_state["kg"]
    st.markdown(report)
    st.download_button("Télécharger le rapport (.md)", report, file_name="rapport.md")

    st.subheader("Graphe de connaissances")
    st.caption(f"{len(kg)} triplets RDF : hôtes, services, logiciels et CVE.")
    st.download_button("Télécharger le graphe (.ttl)", kg.serialize(format="turtle"), file_name="rapport.ttl")
    col1, col2 = st.columns(2)
    col1.write("Hôtes exposés à une CVE critique (CVSS ≥ 9)")
    col1.dataframe(critical_hosts(kg))
    col2.write("Logiciels vulnérables sur plusieurs hôtes")
    col2.dataframe(shared_vulnerable_software(kg))

    question = st.text_input("Poser une question sur le graphe",
                             placeholder="Quels hôtes ont une faille critique sur le port 22 ?")
    if question:
        try:
            sparql, rows = ask_graph(kg, question, get_llm(provider))
            st.code(sparql, language="sparql")
            st.dataframe(rows)
        except Exception as e:
            st.error(f"Requête impossible : {e}")
