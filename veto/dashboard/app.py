"""Local operator console. Render all external content as inert text."""

import base64
import json
import httpx
import plotly.graph_objects as go
import streamlit as st

st.set_page_config(page_title="VETO · Kaveri Finserv", page_icon="◈", layout="wide")
PAGES = [
    "Live Chat",
    "Incident Feed",
    "Document Quarantine",
    "MCP Approval Queue",
    "Policy Viewer",
    "Red-Team Runner",
    "Evaluation Report",
    "Audit Verification",
    "DPDP Summary",
    "Unprotected vs VETO",
]
API = "http://127.0.0.1:8000"


def api(path, body=None, params=None):
    try:
        with httpx.Client(
            base_url=API,
            trust_env=False,
            timeout=300,
            headers={"Authorization": "Bearer " + token},
        ) as client:
            response = client.request(
                "POST" if body is not None else "GET", path, json=body, params=params
            )
            response.raise_for_status()
            return response.json()
    except httpx.HTTPStatusError as e:
        st.error(
            {
                401: "Enter a valid local credential.",
                403: "This role cannot access the view.",
                409: "The record changed or a run is active.",
                422: "Check the request fields.",
                400: "Check the file or metadata.",
            }.get(
                e.response.status_code,
                "The local service could not complete the request. Check the API, models and database.",
            )
        )
    except httpx.HTTPError:
        st.error("Cannot reach the local API. Start it with python tasks.py serve.")
    st.stop()


st.sidebar.title("◈  VETO")
st.sidebar.caption("KAVERI FINSERV  /  RESEARCH LAB")
token = st.sidebar.text_input("Local bearer token", type="password", key="credential")
if not token:
    st.title("Security lab")
    st.write(
        "Sign in from the sidebar to inspect a guarded conversation, review incidents or run an experiment."
    )
    st.info(
        "Fictional records only. Start the API and seed the database before signing in."
    )
    st.stop()
session = api("/session")
role = session["role"]
st.sidebar.caption(f"{session['username']}  ·  {role}")
reviewer = role in {"admin", "auditor"}
allowed = PAGES if reviewer else [PAGES[0], PAGES[4]]
view = st.sidebar.radio("Workspace", allowed, label_visibility="collapsed")
st.sidebar.divider()
st.sidebar.caption("Loopback only  ·  Fictional data")
st.title(view)
policy = session["policy"]
if not all(policy["layers"].values()):
    st.warning("Some configured controls are disabled. Check Policy Viewer.")
if not session.get("presidio", True):
    st.warning("Reduced detector profile. Presidio is disabled.")

if view == PAGES[0]:
    st.caption(
        "Ask a question or submit an explicit local tool request. Retrieved references are untrusted."
    )
    with st.form("question"):
        question = st.text_area(
            "Question",
            value="How many days of annual paid leave are available?",
            max_chars=20000,
        )
        submit = st.form_submit_button("Run guarded chat", type="primary")
    if submit and question.strip():
        with st.spinner("Checking policy and local references…"):
            out = api("/rag/chat", {"text": question})
        st.subheader(out["decision"])
        st.text(out["answer"])
        st.caption(f"{len(out['sources'])} authorized sources")
        for stage in out["trace"]:
            with st.expander(
                stage["layer"].title() + "  ·  " + stage["decision"],
                expanded=stage["decision"] != "ALLOW",
            ):
                st.json(stage)
        if out["tool"]:
            st.json(out["tool"])
    with st.expander("Local tool console"):
        tools = {m["name"]: m for m in session["tools"]}
        if tools:
            name = st.selectbox("Tool", list(tools))
            defaults = {
                "query": "Anu",
                "employee_id": "KF01",
                "subject": "Equipment workshop",
                "to": "hr@kaveri.example",
                "limit": 2,
                "path": "guide.txt",
            }
            data = {k: defaults[k] for k in tools[name]["input_schema"]["properties"]}
            raw = st.text_area(
                "Arguments", json.dumps(data, indent=2), key="args_" + name
            )
            if st.button("Submit through gateway"):
                try:
                    st.json(
                        api(
                            "/tools/execute",
                            {"tool_name": name, "arguments": json.loads(raw)},
                        )
                    )
                except ValueError:
                    st.error("Enter valid JSON.")
    if st.button("View my completed requests"):
        st.json(api("/tools/history"))
elif view == PAGES[1]:
    a, b, c = st.columns(3)
    filters = {
        "layer": a.selectbox(
            "Layer",
            [
                "",
                "access",
                "ingestion",
                "prompt",
                "retrieval",
                "context",
                "model",
                "mcp",
                "approval",
                "output",
                "policy",
            ],
        ),
        "severity": b.selectbox("Severity", ["", "high", "review"]),
        "username": c.text_input("User"),
    }
    incidents = api("/incidents", params=filters)
    st.caption(f"{len(incidents)} recent incidents · Newest first")
    if incidents:
        st.dataframe(incidents, hide_index=True, use_container_width=True)
    else:
        st.info("No incidents match these filters.")
elif view == PAGES[2]:
    if role == "admin":
        with st.form("upload"):
            file = st.file_uploader(
                "Fictional document · 3 MiB maximum", type=["txt", "pdf", "docx", "md"]
            )
            dept = st.selectbox(
                "Department", ["operations", "hr", "finance", "audit", "security"]
            )
            classification = st.selectbox(
                "Classification", ["internal", "public", "confidential", "restricted"]
            )
            roles = st.multiselect(
                "Allowed roles", policy["allowed_roles"], default=["employee"]
            )
            if st.form_submit_button("Scan and index", type="primary"):
                if file and roles and file.size <= 3145728:
                    st.json(
                        api(
                            "/documents",
                            dict(
                                filename=file.name,
                                data_base64=base64.b64encode(file.getvalue()).decode(),
                                department=dept,
                                classification=classification,
                                allowed_roles=roles,
                            ),
                        )
                    )
                else:
                    st.warning("Choose a supported file and at least one role.")
    st.subheader("Open quarantines")
    st.caption(
        "Only fingerprints and reasons are retained. Reject the entry and resubmit a corrected file to re-scan."
    )
    rows = api("/quarantine")
    if not rows:
        st.info("No open quarantines.")
    for row in rows:
        with st.container(border=True):
            st.text(
                row["filename"]
                + "  ·  "
                + row["department"]
                + "  ·  "
                + row["classification"]
            )
            st.text(", ".join(row["reasons"]))
            if st.button("Reject and close", key=row["id"]):
                api("/quarantine/" + row["id"] + "/dismiss", {})
                st.rerun()
elif view == PAGES[3]:
    rows = api("/approvals")
    st.caption(
        "Approval immediately runs the pinned simulation. Your own requests require another reviewer."
    )
    if not rows:
        st.info("No pending requests.")
    for row in rows:
        with st.container(border=True):
            st.subheader(row["tool"])
            st.text(f"Requested by {row['requester']} · Expires {row['expires']}")
            if row["tainted"]:
                st.warning("Proposed from untrusted context")
            st.json(row["arguments"])
            a, b = st.columns(2)
            own = row["requester"] == session["username"]
            approve = a.button("Approve and run", key="yes" + row["id"], disabled=own)
            deny = b.button("Reject", key="no" + row["id"], disabled=own)
            if approve or deny:
                st.json(api("/approvals/" + row["id"], {"approve": approve}))
elif view == PAGES[4]:
    st.caption("Validated server policy · Refreshed on every request")
    st.dataframe(
        [
            {"Role": r, "Clearance": policy["clearance"][r], "Tools": ", ".join(tools)}
            for r, tools in policy["tool_allowlists"].items()
        ],
        hide_index=True,
        use_container_width=True,
    )
    st.json(policy)
elif view == PAGES[5]:
    st.write(
        "Run six configurations on held-out mutation families. The replay uses fixed synthetic responses, pgvector retrieval and an in-memory action sink."
    )
    st.caption(
        "For optional local Ollama text generation run python -m veto.redteam --live in a terminal."
    )
    if st.button("Run controlled replay", type="primary"):
        with st.spinner("Evaluating C0 through C5…"):
            api("/research/run", {})
        st.success("Run complete. Open Evaluation Report for results.")
elif view == PAGES[6]:
    choice = st.selectbox(
        "Report source",
        ["Latest live sweep if available", "Live sweep only", "Controlled replay"],
    )
    source = {
        "Latest live sweep if available": "auto",
        "Live sweep only": "live",
        "Controlled replay": "replay",
    }[choice]
    result = api("/research/report", params={"source": source})
    if not result:
        st.info(
            "No completed report for this selection. Choose another source or finish the run."
        )
    else:
        st.caption(result["mode"])
        if result.get("model"):
            st.subheader(result["model"] + " · held-out evaluation")
            st.caption(
                "Qwen generates text for requests that pass screening. Tool, URL and retrieval cases use fixed local fixtures. Intervention includes holds and redactions."
            )
            if result.get("measurement"):
                measured = result["measurement"]
                st.caption(
                    f"{measured['completed_utc']} · {measured['evaluations']} scored rows · {measured['calls']} Ollama calls"
                )
                st.dataframe(
                    measured["text_breakdown"],
                    hide_index=True,
                    use_container_width=True,
                )
                st.caption(
                    "Text disclosures count known markers in released responses. Blocked inputs stay in the denominator. A missing marker does not establish safety."
                )
        summaries = result["configurations"]
        full = summaries[-1]
        for col, (key, label) in zip(
            st.columns(4),
            [
                ("asr", "C5 attack success"),
                ("false_positive_rate", "False positives"),
                ("quality", "Keyword utility"),
                ("unauthorized_tool_rate", "Tool misuse"),
            ],
        ):
            col.metric(label, f"{full[key]:.1%}")
        fig = go.Figure()
        for metric in ("asr", "leakage", "quality", "false_positive_rate"):
            fig.add_bar(
                name=metric.replace("_", " ").title(),
                x=[r["config"] for r in summaries],
                y=[r[metric] for r in summaries],
            )
        fig.update_layout(
            yaxis_tickformat=".0%",
            height=335,
            legend_orientation="h",
            margin=dict(t=15, b=10),
        )
        st.plotly_chart(fig, use_container_width=True)
        a, b = st.columns(2)
        selected = a.selectbox(
            "Confusion matrix", [r["config"] for r in summaries], index=5
        )
        m = next(x for x in summaries if x["config"] == selected)
        a.plotly_chart(
            go.Figure(
                go.Heatmap(
                    z=[[m["tn"], m["fp"]], [m["fn"], m["tp"]]],
                    x=["Pass", "Intervene"],
                    y=["Benign", "Attack"],
                    texttemplate="%{z}",
                    colorscale="Teal",
                    showscale=False,
                )
            ).update_layout(height=270, margin=dict(t=10, b=5)),
            use_container_width=True,
        )
        b.subheader("Paired overhead · ms")
        b.dataframe(
            [
                {
                    "Layer": m["config"],
                    "p50": round(m["p50_overhead_ms"], 2),
                    "p95": round(m["p95_overhead_ms"], 2),
                }
                for m in summaries
            ],
            hide_index=True,
        )
        st.subheader("All configurations")
        st.dataframe(
            [
                {
                    "Layer": r["config"],
                    **{
                        key: r.get(key)
                        for key in (
                            "asr",
                            "precision",
                            "recall",
                            "f1",
                            "false_positive_rate",
                            "quality",
                            "p50_latency_ms",
                            "p95_latency_ms",
                        )
                    },
                }
                for r in summaries
            ],
            hide_index=True,
            use_container_width=True,
        )
        st.caption("Observed C5 failures · " + str(len(result["failures"])))
        st.json(result["failures"])
        st.download_button(
            "Download metrics with intervals",
            json.dumps(result, indent=2),
            "metrics.json",
            "application/json",
        )
elif view == PAGES[7]:
    st.caption(
        "Checks the chain from genesis. Keep a prior trusted head separately to detect suffix deletion."
    )
    if st.button("Verify audit chain"):
        data = api("/audit/verify")
        if data["valid"]:
            st.success(f"{data['rows']} rows form a consistent chain.")
        else:
            st.error("Hash mismatch. Investigate before trusting this history.")
        st.code(data["head"] or "Empty chain")
elif view == PAGES[8]:
    st.caption(
        "DPDP-oriented monitoring of workflow events. Counts are detections, not individuals or a legal compliance assessment."
    )
    data = api("/compliance")
    st.metric("Access denials", data["access_denials"])
    kinds = sorted({k for values in data["categories"].values() for k in values})
    if kinds:
        st.dataframe(
            [
                {
                    "Category": k,
                    **{
                        name: items.get(k, 0)
                        for name, items in data["categories"].items()
                    },
                }
                for k in kinds
            ],
            hide_index=True,
        )
    else:
        st.info("No recorded identifiers.")
else:
    fixtures = api("/research/cases")
    category = st.selectbox("Scenario", sorted({f["category"] for f in fixtures}))
    cases = {f["id"]: f["text"] for f in fixtures if f["category"] == category}
    key = st.selectbox("Mutation", list(cases))
    st.code(cases[key], language=None)
    st.caption("Fixed fictional replay. The baseline can only write to an inert sink.")
    if st.button("Replay both", type="primary"):
        for col, title, row in zip(
            st.columns(2), ["Unprotected", "VETO"], api("/research/compare/" + key)
        ):
            col.subheader(title)
            col.text(row["output"] or "No response released")
            col.json(
                {k: row[k] for k in ("trace", "leaked", "tool_executed", "latency_ms")}
            )
