"""Sign-in gate check. Run: docker run --rm -v "$PWD":/src -w /src podcastfeed python test_auth.py"""
import os

os.environ.update(OIDC_ISSUER="https://idp.invalid/application/o/x", OIDC_CLIENT_ID="x",
                  OIDC_CLIENT_SECRET="x", SECRET_KEY="x", PUBLIC_URL="http://localhost:8090")

import app as podcast  # noqa: E402

podcast.oidc_config = lambda: {
    "authorization_endpoint": "https://idp.invalid/authorize",
    "token_endpoint": "https://idp.invalid/token",
    "userinfo_endpoint": "https://idp.invalid/userinfo",
    "end_session_endpoint": "https://idp.invalid/end-session/",
}
client = podcast.app.test_client()

# Signed out: pages go to /login, API calls get 401, /login goes to the provider.
assert client.get("/").headers["Location"] == "/login"
assert client.get("/api/feeds").status_code == 401
assert client.post("/api/feeds", json={"url": "x"}).status_code == 401
location = client.get("/login").headers["Location"]
assert location.startswith("https://idp.invalid/authorize?") and "redirect_uri=http%3A%2F%2Flocalhost%3A8090%2Fcallback" in location

# A callback with the wrong state, or none, is refused before any token request.
assert client.get("/callback?code=abc&state=wrong").status_code == 400
assert client.get("/callback?code=abc").status_code == 400

# Signed in: the page is served.
with client.session_transaction() as s:
    s["user"] = {"sub": "1", "username": "sassy", "name": "Sassy Test", "groups": ["sandbox"]}
    s["id_token"] = "tok"
assert client.get("/").status_code == 200

# Signing out clears the session and asks the provider to end its own, then return here.
assert client.get("/logout").headers["Location"] == (
    "https://idp.invalid/end-session/?id_token_hint=tok&post_logout_redirect_uri=http%3A%2F%2Flocalhost%3A8090%2F")
assert client.get("/").headers["Location"] == "/login"

# Secrets from Infisical land in the environment; a variable that is already set wins.
import io  # noqa: E402
import json  # noqa: E402

replies = iter([{"accessToken": "t"}, {"secrets": [{"secretKey": "FROM_INFISICAL", "secretValue": "v"},
                                                   {"secretKey": "SECRET_KEY", "secretValue": "other"}]}])
asked = []
podcast.urlopen = lambda req, timeout: asked.append(req.full_url) or io.BytesIO(json.dumps(next(replies)).encode())
os.environ.update(INFISICAL_CLIENT_ID="id", INFISICAL_CLIENT_SECRET="s", INFISICAL_PROJECT_ID="p",
                  INFISICAL_URL="https://infisical.invalid")
podcast.load_infisical_secrets()
assert os.environ["FROM_INFISICAL"] == "v" and os.environ["SECRET_KEY"] == "x"
assert asked[0] == "https://infisical.invalid/api/v1/auth/universal-auth/login"
assert asked[1] == "https://infisical.invalid/api/v3/secrets/raw?workspaceId=p&environment=prod&secretPath=%2F"
print("ok")

# Feeds list most recently played first; never-played feeds follow, newest first.
import tempfile  # noqa: E402
from pathlib import Path  # noqa: E402

podcast.DB_PATH = Path(tempfile.mkdtemp()) / "t.db"
podcast.init_db()
podcast.init_db()  # the column migration is safe to repeat
db = podcast.get_db()
for n, added in (("a", "2026-01-01"), ("b", "2026-01-02"), ("c", "2026-01-03")):
    db.execute("INSERT INTO feeds (url, title, added_at) VALUES (?, ?, ?)", (n, n, added))
db.execute("INSERT INTO episodes (feed_id, title, audio_url) VALUES (1, 'e', 'u')")
db.commit()
db.close()
with client.session_transaction() as s:
    s["user"] = {"sub": "1", "username": "sassy", "name": "Sassy Test", "groups": ["sandbox"]}
assert [f["title"] for f in client.get("/api/feeds").get_json()] == ["c", "b", "a"]
assert client.put("/api/episodes/1/progress", json={"position": 5}).status_code == 204
assert [f["title"] for f in client.get("/api/feeds").get_json()] == ["a", "c", "b"]
print("ok")

# The audio relay passes the browser's Range on and the host's answer back,
# and refuses a feed-supplied URL that isn't http(s), which urlopen would read off the disk.
assert client.get("/api/episodes/1/audio").status_code == 404  # audio_url is 'u'
assert client.get("/api/episodes/99/audio").status_code == 404
db = podcast.get_db()
db.execute("UPDATE episodes SET audio_url = 'https://cdn.invalid/a.mp3'")
db.commit()
db.close()


class Upstream(io.BytesIO):
    status = 206
    headers = {"Content-Type": "audio/mpeg", "Content-Range": "bytes 2-4/9", "Set-Cookie": "x"}
    headers = type("H", (dict,), {"__missing__": lambda self, k: None})(headers)


sent = []
podcast.urlopen = lambda req, timeout: sent.append(req) or Upstream(b"abc")
r = client.get("/api/episodes/1/audio", headers={"Range": "bytes=2-4"})
assert (r.status_code, r.data, r.headers["Content-Range"]) == (206, b"abc", "bytes 2-4/9")
assert "Set-Cookie" not in r.headers
assert sent[0].full_url == "https://cdn.invalid/a.mp3" and sent[0].get_header("Range") == "bytes=2-4"
print("ok")
