import base64
import hashlib
import secrets
import time
from fastapi import FastAPI, Form, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
import jwt
from jwt.algorithms import RSAAlgorithm
from cryptography.hazmat.primitives.asymmetric import rsa

app = FastAPI(title="Coursework OAuth 2.0 & OIDC Auth Server")

ISSUER = "http://localhost:8001"
KID = "coursework-rsa-key-1"

# 1. Generate RSA keypair for JWS (RS256) and JWK (/.well-known/jwks.json)
private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
public_key = private_key.public_key()
public_jwk = RSAAlgorithm.to_jwk(public_key, as_dict=True)
public_jwk["kid"] = KID
public_jwk["use"] = "sig"
public_jwk["alg"] = "RS256"

# Demo users & registered clients (in-memory for coursework)
USERS = {
    "student": {
        "password": "secret123",
        "sub": "user-101",
        "name": "Иван Петров",
        "email": "ivan.petrov@example.bg",
    }
}

CLIENTS = {
    "web-client": {
        "client_secret": "web-secret-123",
        "redirect_uris": ["http://localhost:8002/callback"],
        "allowed_grants": ["authorization_code"],
    },
    "service-client": {
        "client_secret": "service-secret-456",
        "redirect_uris": [],
        "allowed_grants": ["client_credentials"],
    },
}

# Temporary stores: auth_codes[code] = {...}, issued_access_tokens[jti] = {...}
auth_codes: dict[str, dict] = {}


def s256_challenge(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def sign_jwt(payload: dict) -> str:
    return jwt.encode(payload, private_key, algorithm="RS256", headers={"kid": KID})


@app.get("/.well-known/jwks.json")
def jwks():
    return {"keys": [public_jwk]}


@app.get("/authorize", response_class=HTMLResponse)
def authorize_form(
    response_type: str,
    client_id: str,
    redirect_uri: str,
    code_challenge: str,
    code_challenge_method: str = "S256",
    scope: str = "openid profile email",
    state: str = "",
    nonce: str = "",
):
    if response_type != "code":
        raise HTTPException(status_code=400, detail="Unsupported response_type")
    client = CLIENTS.get(client_id)
    if not client or redirect_uri not in client["redirect_uris"]:
        raise HTTPException(status_code=400, detail="Invalid client_id or redirect_uri")
    if code_challenge_method != "S256" or not code_challenge:
        raise HTTPException(status_code=400, detail="PKCE S256 code_challenge is required")

    return f"""
    <html>
      <body style="font-family: Arial, sans-serif; max-width: 420px; margin: 40px auto;">
        <h2>Вход и съгласие (OAuth 2.0 / OIDC)</h2>
        <p><b>Клиент:</b> {client_id}<br><b>Обхвати (scope):</b> {scope}</p>
        <form method="post" action="/authorize">
          <input type="hidden" name="client_id" value="{client_id}" />
          <input type="hidden" name="redirect_uri" value="{redirect_uri}" />
          <input type="hidden" name="code_challenge" value="{code_challenge}" />
          <input type="hidden" name="code_challenge_method" value="{code_challenge_method}" />
          <input type="hidden" name="scope" value="{scope}" />
          <input type="hidden" name="state" value="{state}" />
          <input type="hidden" name="nonce" value="{nonce}" />
          <label>Потребител (demo: <code>student</code>):</label><br>
          <input type="text" name="username" value="student" required /><br><br>
          <label>Парола (demo: <code>secret123</code>):</label><br>
          <input type="password" name="password" value="secret123" required /><br><br>
          <button type="submit">Удостовери и разреши достъпа</button>
        </form>
      </body>
    </html>
    """


@app.post("/authorize")
def authorize_submit(
    username: str = Form(...),
    password: str = Form(...),
    client_id: str = Form(...),
    redirect_uri: str = Form(...),
    code_challenge: str = Form(...),
    code_challenge_method: str = Form("S256"),
    scope: str = Form("openid profile email"),
    state: str = Form(""),
    nonce: str = Form(""),
):
    user = USERS.get(username)
    if not user or user["password"] != password:
        raise HTTPException(status_code=401, detail="Invalid user credentials")

    code = secrets.token_urlsafe(24)
    auth_codes[code] = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "code_challenge": code_challenge,
        "code_challenge_method": code_challenge_method,
        "scope": scope,
        "nonce": nonce,
        "user": user,
        "expires_at": time.time() + 120,
        "used": False,
    }

    sep = "&" if "?" in redirect_uri else "?"
    target = f"{redirect_uri}{sep}code={code}"
    if state:
        target += f"&state={state}"
    return RedirectResponse(url=target, status_code=302)


@app.post("/token")
def token_endpoint(
    grant_type: str = Form(...),
    client_id: str = Form(...),
    client_secret: str = Form(""),
    code: str = Form(""),
    redirect_uri: str = Form(""),
    code_verifier: str = Form(""),
    scope: str = Form("api.read"),
):
    client = CLIENTS.get(client_id)
    if not client or client["client_secret"] != client_secret:
        raise HTTPException(status_code=401, detail="Invalid client credentials")
    if grant_type not in client["allowed_grants"]:
        raise HTTPException(status_code=400, detail="Grant type not allowed for client")

    now = int(time.time())

    # Flow 1: Authorization Code + PKCE
    if grant_type == "authorization_code":
        record = auth_codes.get(code)
        if not record or record["used"] or time.time() > record["expires_at"]:
            raise HTTPException(status_code=400, detail="Invalid or expired authorization code")
        if record["client_id"] != client_id or record["redirect_uri"] != redirect_uri:
            raise HTTPException(status_code=400, detail="Mismatched client_id or redirect_uri")

        # Verify PKCE S256
        if s256_challenge(code_verifier) != record["code_challenge"]:
            raise HTTPException(status_code=400, detail="PKCE code_verifier check failed")

        record["used"] = True
        user = record["user"]

        access_token = sign_jwt({
            "iss": ISSUER,
            "sub": user["sub"],
            "aud": "http://localhost:8002/api",
            "scope": record["scope"],
            "iat": now,
            "exp": now + 600,
        })

        response_body = {
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": 600,
            "scope": record["scope"],
        }

        # OIDC ID Token when 'openid' scope is requested
        if "openid" in record["scope"].split():
            id_payload = {
                "iss": ISSUER,
                "sub": user["sub"],
                "aud": client_id,
                "iat": now,
                "exp": now + 600,
                "name": user["name"],
                "email": user["email"],
            }
            if record["nonce"]:
                id_payload["nonce"] = record["nonce"]
            response_body["id_token"] = sign_jwt(id_payload)

        return response_body

    # Flow 2: Client Credentials (Machine-to-Machine)
    if grant_type == "client_credentials":
        access_token = sign_jwt({
            "iss": ISSUER,
            "sub": client_id,
            "aud": "http://localhost:8002/api",
            "scope": scope,
            "grant_type": "client_credentials",
            "iat": now,
            "exp": now + 600,
        })
        return {
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": 600,
            "scope": scope,
        }

    raise HTTPException(status_code=400, detail="Unsupported grant_type")


@app.get("/userinfo")
def userinfo(authorization: str | None = Header(default=None)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing Bearer token")
    token = authorization.split(" ", 1)[1]
    try:
        claims = jwt.decode(
            token,
            public_key,
            algorithms=["RS256"],
            issuer=ISSUER,
            audience="http://localhost:8002/api",
        )
    except jwt.PyJWTError as exc:
        raise HTTPException(status_code=401, detail=f"Invalid token: {exc}") from exc

    return {
        "sub": claims["sub"],
        "name": USERS["student"]["name"],
        "email": USERS["student"]["email"],
    }