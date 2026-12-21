"""Second sample app: the same realm as identity-oidc, on another registrable domain.

Signing in here needs no passkey prompt when the person is already signed in to
the shop app: the realm session is shared. The OIDC client is the same as in
identity-oidc; only the names and the gated page differ.

Authlib does the protocol work: discovery, PKCE, state, nonce, and the ID
token's signature, issuer, audience and expiry checks. This file adds the
things it does not do for you: the RFC 9207 `iss` parameter check, serialised
refresh, and the decision about what a failed refresh means.

Sessions are server-side: the browser holds a random session id, nothing else.
This sample keeps them in memory, so a restart signs everyone out. A real app
would use its database.
"""
import hmac
import html
import os
import secrets
import threading
import time
from urllib.parse import urlencode

from authlib.integrations.base_client import OAuthError
from authlib.integrations.flask_client import OAuth
from flask import Flask, abort, redirect, request, session, url_for
from werkzeug.exceptions import HTTPException

APP_ORIGIN = os.environ["OIDC_APP_ORIGIN"]  # scheme + host, written by boxmunge in identity.env
ISSUER = os.environ["OIDC_ISSUER"]              # the issuer boxmunge configured; never taken from the response
CLIENT_ID = os.environ["OIDC_CLIENT_ID"]
TOKEN_SLACK = 30                            # refresh this many seconds before expiry

app = Flask(__name__)
# Flask's cookie session carries only the OIDC login state (state, nonce, PKCE)
# for the few seconds of a sign-in. The app session lives in SESSIONS below.
app.secret_key = secrets.token_bytes(32)
app.config.update(SESSION_COOKIE_SECURE=True, SESSION_COOKIE_SAMESITE="Lax")

oauth = OAuth(app)
oauth.register(
    name="idp",
    client_id=CLIENT_ID,
    client_secret=os.environ["OIDC_CLIENT_SECRET"],
    server_metadata_url=f"{ISSUER}/.well-known/openid-configuration",
    client_kwargs={"scope": "openid profile", "code_challenge_method": "S256"},
)

SESSIONS: dict[str, dict] = {}
COOKIE = "app_session"


def current() -> dict | None:
    """The signed-in user's session, refreshed if due; None when signed out.

    Only `invalid_grant` means signed out (the realm session ended elsewhere, or
    the user was disabled). Any other failure, such as the identity service being
    unreachable, propagates and fails this request; the session is kept.
    """
    sid = request.cookies.get(COOKIE)
    user = SESSIONS.get(sid) if sid else None
    if user is None:
        return None
    if time.time() < user["expires_at"] - TOKEN_SLACK:
        return user
    # One refresh at a time per session: a refresh token that is presented twice
    # revokes its whole family. The expiry is checked again once the lock is held,
    # because a concurrent request may have refreshed while this one waited.
    with user["lock"]:
        if SESSIONS.get(sid) is not user:
            return None
        if time.time() < user["expires_at"] - TOKEN_SLACK:
            return user
        try:
            token = oauth.idp.fetch_access_token(
                grant_type="refresh_token", refresh_token=user["refresh_token"])
        except OAuthError as error:
            if error.error != "invalid_grant":
                raise
            SESSIONS.pop(sid, None)
            return None
        user["refresh_token"] = token["refresh_token"]
        user["expires_at"] = time.time() + token["expires_in"]
    return user


@app.errorhandler(Exception)
def unavailable(error):
    if isinstance(error, HTTPException):
        return error
    app.logger.exception("request failed: %s", error)
    return "Sign-in is temporarily unavailable. Try again shortly.", 503


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/")
def index():
    user = current()
    if user is None:
        return '<h1>Forum</h1><p><a href="/login">Sign in</a></p>'
    name = html.escape(user["name"])  # a display name is user data: never trust it as HTML
    roles = html.escape(", ".join(user["roles"]) or "none")
    return (f"<h1>Forum</h1><p>Hello {name}. Roles: {roles}.</p>"
            '<p><a href="/members">Members area</a> (any realm member)</p>'
            '<form method="post" action="/logout">'
            f'<input type="hidden" name="csrf" value="{user["csrf"]}">'
            '<button>Sign out</button></form>')


@app.get("/members")
def members():
    # boxmunge's route gate has already checked realm membership before this
    # runs. The app does not need to, and never sees the gate's cookie.
    return "<h1>Members</h1><p>Anyone in the realm gets here, with no second sign-in.</p>"


@app.get("/login")
def login():
    return oauth.idp.authorize_redirect(APP_ORIGIN + url_for("callback"))


@app.get("/auth/callback")
def callback():
    # RFC 9207: the issuer that answered must be the one configured. Authlib checks
    # the ID token's own `iss` claim, but not this response parameter.
    if request.args.get("iss") != ISSUER:
        abort(400, "Sign-in response came from an unexpected issuer.")
    try:
        token = oauth.idp.authorize_access_token()  # checks state, PKCE and the ID token
    except OAuthError as error:
        abort(400, f"Sign-in failed ({error.error}). Start again from the sign-in link.")
    claims = token["userinfo"]
    sid = secrets.token_urlsafe(32)
    SESSIONS[sid] = {
        "sub": claims["sub"],  # stable per person; the same in every app of the realm
        "name": claims.get("name", "member"),
        "roles": claims.get("roles", []),
        "id_token": token["id_token"],
        "refresh_token": token["refresh_token"],
        "expires_at": time.time() + token["expires_in"],
        "lock": threading.Lock(),
        "csrf": secrets.token_urlsafe(32),
    }
    session.clear()
    response = redirect("/")
    response.set_cookie(COOKIE, sid, secure=True, httponly=True, samesite="Lax")
    return response


@app.post("/logout")
def logout():
    # POST with a token: a link on another site must not be able to sign anyone out.
    sid = request.cookies.get(COOKIE)
    user = SESSIONS.get(sid) if sid else None
    if user is None:
        return redirect("/")
    if not hmac.compare_digest(request.form.get("csrf", ""), user["csrf"]):
        abort(400, "Missing or wrong form token.")
    SESSIONS.pop(sid, None)
    # Ends the realm session, so the person is signed out of every app in the
    # realm at their next refresh or sign-in. post_logout_redirect_uri must be
    # one of this project's declared post_logout_paths.
    end = oauth.idp.load_server_metadata()["end_session_endpoint"]
    query = {"id_token_hint": user["id_token"], "client_id": CLIENT_ID,
             "post_logout_redirect_uri": APP_ORIGIN + "/"}
    response = redirect(f"{end}?{urlencode(query)}")
    response.delete_cookie(COOKIE)
    return response


if __name__ == "__main__":
    from waitress import serve
    serve(app, host="0.0.0.0", port=8000)
