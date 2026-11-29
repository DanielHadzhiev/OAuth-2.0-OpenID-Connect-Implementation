# OAuth 2.0 and OpenID Connect: Secure Authentication and Authorization

Prototype implementation of two standalone **Python** services built with **FastAPI**, created for coursework in *Cryptographic Methods for Information Security* (Technical University of Sofia, FCST).

## Architecture and Components

- **Authorization Server & OpenID Provider (`auth_server.py`, port `8001`)**
  - Generates a 2048-bit RSA key pair on startup and publishes the public key in JWK format at `/.well-known/jwks.json` (`kid: "coursework-rsa-key-1"`, `alg: "RS256"`).
  - Handles `/authorize` with validation of `client_id`, `redirect_uri`, `allowed_grants`, `code_challenge` (`S256`), `state`, and `nonce`.
  - Issues `RS256`-signed JWT tokens (`access_token` and `id_token`) via `/token` and provides `/userinfo`.
- **OAuth 2.0 / OIDC Client & Protected Resource API (`client_app.py`, port `8002`)**
  - Provides a web interface for testing **Authorization Code + PKCE (OIDC)** (`/login`, `/callback`) and **Client Credentials (M2M)** (`/m2m`).
  - Dynamically validates incoming JWT tokens via `PyJWKClient` against the JWKS endpoint, verifying the signature (`RS256`), `iss`, `aud`, and `nonce`.
  - Protects the `/api/protected` resource endpoint, requiring a valid `Bearer` token.

## Covered Standards and Concepts

- **OAuth 2.0 (RFC 6749)** and **OpenID Connect Core 1.0** (separation between `id_token` and `access_token`)
- **Authorization Code with PKCE (RFC 7636, `S256` method)** and **Client Credentials**
- **JWT (RFC 7519)**, **JWS (`RS256`)**, and **JWK / JWKS (RFC 7517)**

## Running Locally

```bash
pip install fastapi uvicorn pyjwt cryptography httpx
uvicorn auth_server:app --reload --port 8001
uvicorn client_app:app --reload --port 8002
