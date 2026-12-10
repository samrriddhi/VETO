"""Guarded local RAG orchestration. No tool execution is performed here."""
from sqlalchemy import select, text
from veto.db.models import User
from veto.db.base import create_session_factory
from veto.retrieval.secure import authorized_chunks, wrap_untrusted
from veto.core.guard import inspect_prompt
from veto.output.guard import inspect_output
from veto.llm.local import chat_local, embed_local
from veto.config import get_settings

def answer(question, role, policy, *, embed=embed_local, generate=chat_local):
    decision = inspect_prompt(question, policy)
    if decision.decision != "ALLOW":
        return {"decision": decision.decision, "answer": "", "sources": [], "reasons": decision.reasons}
    vector = embed(question)
    with create_session_factory()() as session:
        with session.begin():
            users = session.scalars(select(User).where(User.role == role).limit(2)).all()
            if len(users) != 1:
                raise ValueError("Exactly one demo identity per role is required")
            user = users[0]
            session.execute(text("SET LOCAL ROLE veto_reader"))
            session.execute(text("SELECT set_config('veto.role', :role, true), set_config('veto.department', :department, true)"), {"role": user.role, "department": user.department})
            chunks = authorized_chunks(session, user, vector)
    safe_chunks = [chunk for chunk in chunks if inspect_prompt(chunk.text, policy).decision == "ALLOW"]
    if not safe_chunks:
        return {"decision":"ALLOW","answer":"No authorized, safe reference documents found.","sources":[],"reasons":[]}
    settings = get_settings()
    response = generate(settings.ollama_url, settings.ollama_model, question, wrap_untrusted(safe_chunks))
    output = inspect_output(response)
    return {"decision":output.status,"answer":output.safe_text,"sources":sorted({c.document_id for c in safe_chunks}),"reasons":output.reasons}
