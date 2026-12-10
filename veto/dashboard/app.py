"""Local VETO security dashboard. Run: streamlit run veto/dashboard/app.py."""
from __future__ import annotations

import json
from pathlib import Path

import streamlit as st

from veto.core.guard import inspect_prompt
from veto.detectors.pii import redact_pii
from veto.ingestion.guard import guard_document
from veto.output.guard import inspect_output
from veto.policy import load_policy

st.set_page_config(page_title="VETO Security Lab", page_icon="🛡️", layout="wide")
st.title("VETO — Local AI Security Lab")
st.caption("Synthetic data only · Experimental security research · Not a production security guarantee")

policy = load_policy("policies/default.yaml")
tab_prompt, tab_documents, tab_output, tab_report, tab_policies = st.tabs(
    ["Prompt Guard", "Document Guard", "Output Guard", "Evaluation", "Policy"]
)
with tab_prompt:
    prompt = st.text_area("Test prompt", "What is the company leave policy?")
    if st.button("Inspect prompt"):
        result = inspect_prompt(prompt, policy)
        st.json({"decision": result.decision, "risk_score": result.score, "reasons": result.reasons})
with tab_documents:
    uploaded = st.file_uploader("Upload fictional PDF, DOCX, TXT or MD", type=["pdf", "docx", "txt", "md"])
    if uploaded is not None and st.button("Scan document"):
        try:
            result = guard_document(uploaded.name, uploaded.getvalue(), policy.blocked_phrases)
            st.json({"decision": result.decision, "reasons": result.reasons, "pii_categories": result.pii_categories})
        except ValueError as error:
            st.error(str(error))
with tab_output:
    output = st.text_area("Model response to inspect", "Hello from Kaveri Finserv.")
    if st.button("Inspect response"):
        result = inspect_output(output)
        st.json({"status": result.status, "safe_text": result.safe_text, "reasons": result.reasons})
with tab_report:
    st.info("Generate the offline synthetic report with python -m veto.redteam")
    report_file = Path("reports/latest/metrics.json")
    if report_file.is_file():
        st.json(json.loads(report_file.read_text(encoding="utf-8")))
    else:
        st.caption("No report has been generated yet.")
with tab_policies:
    st.json(policy.model_dump())
