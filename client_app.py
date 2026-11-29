import base64
import hashlib
import secrets
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
import httpx
import jwt
import json
from jwt import PyJWKClient

app = FastAPI(title="Coursework Client & Resource API")

AUTH_SERVER = "http://localhost:8001"
JWKS_URL = f"{AUTH_SERVER}/.well-known/jwks.json"
REDIRECT_URI = "http://localhost:8002/callback"

jwks_client = PyJWKClient(JWKS_URL)

# Simple session store for demo purposes
pending_pkce: dict[str, dict] = {}
latest_session: dict = {}


def generate_pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest())
        .decode("ascii")
        .rstrip("=")
    )
    return verifier, challenge


def verify_access_token(token: str) -> dict:
    signing_key = jwks_client.get_signing_key_from_jwt(token)
    return jwt.decode(
        token,
        signing_key.key,
        algorithms=["RS256"],
        issuer=AUTH_SERVER,
        audience="http://localhost:8002/api",
    )


@app.get("/", response_class=HTMLResponse)
def home():
    formatted_session = json.dumps(latest_session, indent=2, ensure_ascii=False)
    return f"""
    <html>
      <head>
        <meta charset="utf-8" />
        <style>
          body {{
            font-family: Arial, sans-serif;
            margin: 0;
            padding: 24px;
            background: #fafafa;
          }}
          .container {{
            max-width: 820px;
            margin: 40px auto;
            background: #ffffff;
            padding: 24px 28px;
            border-radius: 8px;
            box-shadow: 0 2px 10px rgba(0, 0, 0, 0.06);
          }}
          pre {{
            background: #f4f4f4;
            padding: 14px;
            border-radius: 6px;
            white-space: pre-wrap;
            word-break: break-word;
            overflow-wrap: anywhere;
            line-height: 1.45;
            max-width: 80%;
            justify-content: center;
            box-sizing: border-box;
          }}
          .output{{
          justify-content: center;
          max-width: 100%;
          }}
        </style>
        
      </head>
      <body>
        <div class="container">
          <h1>Клиентско приложение (OAuth 2.0 &amp; OIDC)</h1>
          <ul>
            <li><a href="/login">1. Вход с Authorization Code + PKCE (OIDC)</a></li>
            <li><a href="/m2m">2. Тест на Client Credentials поток (Machine-to-Machine)</a></li>
            <li><a href="{JWKS_URL}" target="_blank">3. Преглед на JWKS (/.well-known/jwks.json)</a></li>
          </ul>
            <div class="output">
          <pre>{formatted_session}</pre>
            </div>
        </div>
      </body>
    </html>
    """


@app.get("/login")
def login():
    verifier, challenge = generate_pkce_pair()
    state = secrets.token_urlsafe(16)
    nonce = secrets.token_urlsafe(16)

    pending_pkce[state] = {
        "code_verifier": verifier,
        "nonce": nonce,
    }

    auth_url = (
        f"{AUTH_SERVER}/authorize"
        f"?response_type=code"
        f"&client_id=web-client"
        f"&redirect_uri={REDIRECT_URI}"
        f"&scope=openid%20profile%20email"
        f"&state={state}"
        f"&nonce={nonce}"
        f"&code_challenge={challenge}"
        f"&code_challenge_method=S256"
    )
    return RedirectResponse(url=auth_url, status_code=302)


@app.get("/callback")
async def callback(code: str, state: str):
    pkce_data = pending_pkce.pop(state, None)
    if not pkce_data:
        raise HTTPException(status_code=400, detail="Invalid or unknown state parameter")

    async with httpx.AsyncClient() as client:
        token_resp = await client.post(
            f"{AUTH_SERVER}/token",
            data={
                "grant_type": "authorization_code",
                "client_id": "web-client",
                "client_secret": "web-secret-123",
                "code": code,
                "redirect_uri": REDIRECT_URI,
                "code_verifier": pkce_data["code_verifier"],
            },
        )
    if token_resp.status_code != 200:
        raise HTTPException(status_code=400, detail=f"Token exchange failed: {token_resp.text}")

    tokens = token_resp.json()
    access_claims = verify_access_token(tokens["access_token"])

    id_claims = None
    if "id_token" in tokens:
        signing_key = jwks_client.get_signing_key_from_jwt(tokens["id_token"])
        id_claims = jwt.decode(
            tokens["id_token"],
            signing_key.key,
            algorithms=["RS256"],
            issuer=AUTH_SERVER,
            audience="web-client",
        )
        if id_claims.get("nonce") != pkce_data["nonce"]:
            raise HTTPException(status_code=400, detail="Nonce mismatch in ID Token")

    latest_session.clear()
    latest_session.update({
        "flow": "authorization_code_pkce",
        "id_token_claims": id_claims,
        "access_token_claims": access_claims,
        "raw_tokens": tokens,
    })
    return RedirectResponse(url="/", status_code=302)


@app.get("/m2m")
async def machine_to_machine():
    async with httpx.AsyncClient() as client:
        resp = await client.post(
            f"{AUTH_SERVER}/token",
            data={
                "grant_type": "client_credentials",
                "client_id": "service-client",
                "client_secret": "service-secret-456",
                "scope": "orders.read",
            },
        )
    if resp.status_code != 200:
        raise HTTPException(status_code=400, detail=f"Client credentials failed: {resp.text}")

    tokens = resp.json()
    claims = verify_access_token(tokens["access_token"])

    latest_session.clear()
    latest_session.update({
        "flow": "client_credentials",
        "access_token_claims": claims,
        "raw_tokens": tokens,
    })
    return RedirectResponse(url="/", status_code=302)


@app.get("/api/protected")
def protected_resource(authorization: str | None = Header(default=None)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing Bearer token")
    token = authorization.split(" ", 1)[1]
    try:
        claims = verify_access_token(token)
    except jwt.PyJWKClientError as exc:
        raise HTTPException(status_code=401, detail=f"JWKS error: {exc}") from exc
    except jwt.PyJWTError as exc:
        raise HTTPException(status_code=401, detail=f"Token validation failed: {exc}") from exc

    return {"message": "Достъпът до защитения ресурс е разрешен", "claims": claims}