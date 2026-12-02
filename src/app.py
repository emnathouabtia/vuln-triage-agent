"""Interface Streamlit de l'agent de triage. Lancer avec : streamlit run src/app.py"""
import os
import sys

import streamlit as st

sys.path.insert(0, os.path.dirname(__file__))
from graph_agent import run  # noqa: E402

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
        report = run(scan_text, provider=provider, top_n=top_n, source=source, log=st.write)
        status.update(label="Analyse terminée", state="complete")
    st.markdown(report)
    st.download_button("Télécharger le rapport (.md)", report, file_name="rapport.md")
