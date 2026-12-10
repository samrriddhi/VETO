"""Local bearer credentials mapped to server-controlled demo roles."""
import os
import secrets
from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

bearer = HTTPBearer(auto_error=False)
ROLES = ("employee", "hr_manager", "finance_analyst", "auditor", "admin")

def current_role(credentials: HTTPAuthorizationCredentials | None = Depends(bearer)) -> str:
    if credentials:
        matches = []
        for role in ROLES:
            token = os.getenv("VETO_TOKEN_" + role.upper(), "")
            if len(token) >= 32 and secrets.compare_digest(token.encode(), credentials.credentials.encode()):
                matches.append(role)
        if len(matches) == 1:
            return matches[0]
    raise HTTPException(status_code=401, detail="Valid local bearer credential required", headers={"WWW-Authenticate": "Bearer"})
