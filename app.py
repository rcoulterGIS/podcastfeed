#!/usr/bin/env python3
"""Podcast Player - Self-contained podcast feed reader and player."""

import sqlite3
import json
import os
import secrets
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import urlopen, Request
from urllib.error import HTTPError, URLError
import re
import html

from flask import Flask, request, jsonify, Response, session, redirect

app = Flask(__name__)
DB_PATH = Path("/data/podcasts.db") if Path("/data").exists() else Path("podcasts.db")


# --- Settings from Infisical --------------------------------------------------
def load_infisical_secrets():
    """Copy this app's secrets from Infisical into the environment at startup.

    Off unless INFISICAL_CLIENT_ID is set. A variable already in the environment wins.
    """
    if not os.environ.get("INFISICAL_CLIENT_ID"):
        return
    base = os.environ.get("INFISICAL_URL", "https://infisical.bushwickgeospatial.com").rstrip("/")
    try:
        login = Request(
            f"{base}/api/v1/auth/universal-auth/login",
            data=json.dumps({
                "clientId": os.environ["INFISICAL_CLIENT_ID"],
                "clientSecret": os.environ["INFISICAL_CLIENT_SECRET"],
            }).encode(),
            headers={"Content-Type": "application/json"},
        )
        with urlopen(login, timeout=10) as r:
            token = json.load(r)["accessToken"]
        query = urlencode({
            "workspaceId": os.environ["INFISICAL_PROJECT_ID"],
            "environment": os.environ.get("INFISICAL_ENV", "prod"),
            "secretPath": "/",
        })
        listing = Request(f"{base}/api/v3/secrets/raw?{query}", headers={"Authorization": f"Bearer {token}"})
        with urlopen(listing, timeout=10) as r:
            secrets_found = json.load(r)["secrets"]
    except (URLError, KeyError, ValueError) as e:
        # Name the kind of failure only: the exception text could hold a credential.
        raise SystemExit(f"Could not read secrets from Infisical at {base}: {type(e).__name__}")
    for s in secrets_found:
        os.environ.setdefault(s["secretKey"], s["secretValue"])


load_infisical_secrets()

# --- Sign-in through Authentik (OpenID Connect) -------------------------------
# Off unless OIDC_ISSUER is set, so the app still runs alone on a developer machine.
OIDC_ISSUER = os.environ.get("OIDC_ISSUER", "").rstrip("/")
OIDC_CLIENT_ID = os.environ.get("OIDC_CLIENT_ID", "")
OIDC_CLIENT_SECRET = os.environ.get("OIDC_CLIENT_SECRET", "")
PUBLIC_URL = os.environ.get("PUBLIC_URL", "http://localhost:8090").rstrip("/")

if OIDC_ISSUER and not (OIDC_CLIENT_ID and OIDC_CLIENT_SECRET and os.environ.get("SECRET_KEY")):
    raise SystemExit("OIDC_ISSUER is set: OIDC_CLIENT_ID, OIDC_CLIENT_SECRET and SECRET_KEY are required too.")

app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=PUBLIC_URL.startswith("https://"),
    PERMANENT_SESSION_LIFETIME=timedelta(days=30),
)


@lru_cache(maxsize=1)
def oidc_config():
    """The provider's endpoints, read once from its discovery document."""
    with urlopen(f"{OIDC_ISSUER}/.well-known/openid-configuration", timeout=10) as r:
        return json.load(r)


@app.before_request
def require_login():
    """Every page and API call needs a signed-in session."""
    if not OIDC_ISSUER or "user" in session or request.endpoint in ("login", "callback", "logout"):
        return None
    if request.path.startswith("/api/"):
        return jsonify({"error": "Signed out"}), 401
    return redirect("/login")


@app.route("/login")
def login():
    if not OIDC_ISSUER:
        return redirect("/")
    session["oidc_state"] = secrets.token_urlsafe(32)
    return redirect(oidc_config()["authorization_endpoint"] + "?" + urlencode({
        "client_id": OIDC_CLIENT_ID,
        "response_type": "code",
        "scope": "openid profile email",
        "redirect_uri": f"{PUBLIC_URL}/callback",
        "state": session["oidc_state"],
    }))


@app.route("/callback")
def callback():
    state = session.pop("oidc_state", None)
    code = request.args.get("code")
    if not OIDC_ISSUER or not state or not code or not secrets.compare_digest(state, request.args.get("state", "")):
        return 'Sign-in failed. <a href="/login">Try again</a>', 400
    # ponytail: the user's identity is read from the userinfo endpoint over TLS, so the
    # ID token's signature is never checked. Verify it (authlib) if this app ever
    # accepts tokens handed to it by a browser or another service.
    try:
        token_request = Request(oidc_config()["token_endpoint"], data=urlencode({
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": f"{PUBLIC_URL}/callback",
            "client_id": OIDC_CLIENT_ID,
            "client_secret": OIDC_CLIENT_SECRET,
        }).encode())
        with urlopen(token_request, timeout=10) as r:
            token = json.load(r)
        access_token = token["access_token"]
        userinfo_request = Request(oidc_config()["userinfo_endpoint"],
                                   headers={"Authorization": f"Bearer {access_token}"})
        with urlopen(userinfo_request, timeout=10) as r:
            info = json.load(r)
        user = {
            "sub": info["sub"],
            "username": info.get("preferred_username", ""),
            "name": info.get("name", ""),
            "groups": info.get("groups", []),
        }
    except (URLError, KeyError, ValueError):
        return 'Sign-in failed. <a href="/login">Try again</a>', 502
    session.permanent = True
    session["user"] = user
    # Kept only to prove to the provider, at sign-out, which session is ending.
    session["id_token"] = token.get("id_token", "")
    return redirect("/")


@app.route("/logout")
def logout():
    """End this app's session and the provider's, then come back here.

    Coming back lands on the provider's sign-in form with this app as the
    destination, so the next person to sign in goes straight to the player.
    """
    id_token = session.get("id_token")
    session.clear()
    end_session = oidc_config().get("end_session_endpoint") if OIDC_ISSUER else None
    if not end_session:
        return redirect("/")
    if not id_token:  # a session from before id tokens were kept: the provider picks where to go
        return redirect(end_session)
    return redirect(end_session + "?" + urlencode({
        "id_token_hint": id_token,
        "post_logout_redirect_uri": f"{PUBLIC_URL}/",
    }))


def get_db():
    """Get database connection."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Initialize database schema."""
    conn = get_db()
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS feeds (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT UNIQUE NOT NULL,
            title TEXT NOT NULL,
            description TEXT,
            image_url TEXT,
            added_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS episodes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            feed_id INTEGER NOT NULL,
            guid TEXT,
            title TEXT NOT NULL,
            description TEXT,
            audio_url TEXT NOT NULL,
            pub_date TEXT,
            duration TEXT,
            played BOOLEAN DEFAULT 0,
            position REAL DEFAULT 0,
            FOREIGN KEY (feed_id) REFERENCES feeds(id) ON DELETE CASCADE,
            UNIQUE(feed_id, audio_url)
        );

        CREATE INDEX IF NOT EXISTS idx_episodes_feed ON episodes(feed_id);
    """)
    if "last_played_at" not in [c["name"] for c in conn.execute("PRAGMA table_info(feeds)")]:
        conn.execute("ALTER TABLE feeds ADD COLUMN last_played_at TIMESTAMP")
    conn.commit()
    conn.close()


def parse_duration(duration_str):
    """Parse various duration formats to human-readable string."""
    if not duration_str:
        return None

    duration_str = duration_str.strip()

    # Already in HH:MM:SS or MM:SS format
    if ":" in duration_str:
        return duration_str

    # Seconds as integer
    try:
        seconds = int(duration_str)
        h, remainder = divmod(seconds, 3600)
        m, s = divmod(remainder, 60)
        if h > 0:
            return f"{h}:{m:02d}:{s:02d}"
        return f"{m}:{s:02d}"
    except ValueError:
        return duration_str


def parse_date(date_str):
    """Parse RSS date to ISO format."""
    if not date_str:
        return None

    # Common RSS date formats
    formats = [
        "%a, %d %b %Y %H:%M:%S %z",
        "%a, %d %b %Y %H:%M:%S %Z",
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%d",
    ]

    for fmt in formats:
        try:
            dt = datetime.strptime(date_str.strip(), fmt)
            return dt.strftime("%Y-%m-%d %H:%M")
        except ValueError:
            continue

    return date_str[:25] if len(date_str) > 25 else date_str


def fetch_feed(url):
    """Fetch and parse RSS feed."""
    headers = {
        "User-Agent": "PodcastPlayer/1.0",
        "Accept": "application/rss+xml, application/xml, text/xml, */*"
    }

    req = Request(url, headers=headers)

    try:
        with urlopen(req, timeout=30) as response:
            content = response.read()
    except URLError as e:
        raise Exception(f"Failed to fetch feed: {e}")
    try:
        root = ET.fromstring(content)
    except ET.ParseError as e:
        raise Exception(f"Invalid RSS feed: {e}")

    # Handle different RSS formats
    channel = root.find("channel")
    if channel is None:
        channel = root.find(".//{http://www.w3.org/2005/Atom}feed")
        if channel is None:
            raise Exception("No channel found in feed")

    # Namespace handling for iTunes tags
    ns = {
        "itunes": "http://www.itunes.com/dtds/podcast-1.0.dtd",
        "content": "http://purl.org/rss/1.0/modules/content/",
        "atom": "http://www.w3.org/2005/Atom"
    }

    def find_text(elem, paths):
        for path in paths:
            el = elem.find(path, ns) if ":" in path else elem.find(path)
            if el is not None and el.text:
                return el.text.strip()
        return None

    # Extract feed info
    title = find_text(channel, ["title"]) or "Unknown Podcast"
    description = find_text(channel, ["description", "itunes:summary"])

    # Get feed image
    image_url = None
    itunes_image = channel.find("itunes:image", ns)
    if itunes_image is not None:
        image_url = itunes_image.get("href")
    if not image_url:
        image_el = channel.find("image/url")
        if image_el is not None:
            image_url = image_el.text

    # Extract episodes
    episodes = []
    for item in channel.findall("item"):
        enclosure = item.find("enclosure")
        audio_url = enclosure.get("url") if enclosure is not None else None

        if not audio_url:
            # Try media:content
            media = item.find(".//{http://search.yahoo.com/mrss/}content")
            if media is not None:
                audio_url = media.get("url")

        if not audio_url:
            continue

        ep_title = find_text(item, ["title"]) or "Untitled"
        ep_description = find_text(item, ["description", "content:encoded", "itunes:summary"])
        pub_date = find_text(item, ["pubDate", "published"])
        duration = find_text(item, ["itunes:duration", "duration"])
        guid = find_text(item, ["guid"]) or audio_url

        # Clean description: block tags become line breaks, the rest are stripped
        if ep_description:
            ep_description = re.sub(r'<(br|/p|/div|/li)\b[^>]*>', '\n', ep_description, flags=re.I)
            ep_description = html.unescape(re.sub(r'<[^>]+>', '', ep_description))
            ep_description = re.sub(r'\s*\n\s*', '\n', ep_description).strip()

        episodes.append({
            "guid": guid,
            "title": ep_title,
            "description": ep_description,
            "audio_url": audio_url,
            "pub_date": parse_date(pub_date),
            "duration": parse_duration(duration)
        })

    return {
        "title": title,
        "description": description,
        "image_url": image_url,
        "episodes": episodes
    }


@app.route("/")
def index():
    """Serve the main application."""
    return Response(HTML_TEMPLATE, mimetype="text/html")


@app.route("/api/feeds", methods=["GET"])
def list_feeds():
    """List all feeds."""
    conn = get_db()
    feeds = conn.execute(
        "SELECT id, url, title, description, image_url FROM feeds"
        " ORDER BY last_played_at DESC, added_at DESC"  # never played (NULL) sorts last
    ).fetchall()
    conn.close()
    return jsonify([dict(f) for f in feeds])


@app.route("/api/feeds", methods=["POST"])
def add_feed():
    """Add a new feed."""
    data = request.get_json()
    url = data.get("url", "").strip()

    if not url:
        return jsonify({"error": "URL is required"}), 400

    # Check if already exists
    conn = get_db()
    existing = conn.execute("SELECT id FROM feeds WHERE url = ?", (url,)).fetchone()
    if existing:
        conn.close()
        return jsonify({"error": "Feed already exists"}), 409

    # Fetch and parse feed
    try:
        feed_data = fetch_feed(url)
    except Exception as e:
        conn.close()
        return jsonify({"error": str(e)}), 400

    # Insert feed
    cursor = conn.execute(
        "INSERT INTO feeds (url, title, description, image_url) VALUES (?, ?, ?, ?)",
        (url, feed_data["title"], feed_data["description"], feed_data["image_url"])
    )
    feed_id = cursor.lastrowid

    # Insert episodes
    for ep in feed_data["episodes"]:
        conn.execute("""
            INSERT OR IGNORE INTO episodes
            (feed_id, guid, title, description, audio_url, pub_date, duration)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (feed_id, ep["guid"], ep["title"], ep["description"],
              ep["audio_url"], ep["pub_date"], ep["duration"]))

    conn.commit()
    conn.close()

    return jsonify({
        "id": feed_id,
        "url": url,
        "title": feed_data["title"],
        "description": feed_data["description"],
        "image_url": feed_data["image_url"],
        "episode_count": len(feed_data["episodes"])
    }), 201


@app.route("/api/feeds/<int:feed_id>", methods=["DELETE"])
def delete_feed(feed_id):
    """Delete a feed."""
    conn = get_db()
    conn.execute("DELETE FROM feeds WHERE id = ?", (feed_id,))
    conn.commit()
    conn.close()
    return "", 204


@app.route("/api/feeds/<int:feed_id>/refresh", methods=["POST"])
def refresh_feed(feed_id):
    """Refresh episodes for a feed."""
    conn = get_db()
    feed = conn.execute("SELECT url FROM feeds WHERE id = ?", (feed_id,)).fetchone()

    if not feed:
        conn.close()
        return jsonify({"error": "Feed not found"}), 404

    try:
        feed_data = fetch_feed(feed["url"])
    except Exception as e:
        conn.close()
        return jsonify({"error": str(e)}), 400

    # Update feed info
    conn.execute(
        "UPDATE feeds SET title = ?, description = ?, image_url = ? WHERE id = ?",
        (feed_data["title"], feed_data["description"], feed_data["image_url"], feed_id)
    )

    # Insert new episodes
    new_count = 0
    for ep in feed_data["episodes"]:
        cursor = conn.execute("""
            INSERT OR IGNORE INTO episodes
            (feed_id, guid, title, description, audio_url, pub_date, duration)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (feed_id, ep["guid"], ep["title"], ep["description"],
              ep["audio_url"], ep["pub_date"], ep["duration"]))
        if cursor.rowcount > 0:
            new_count += 1
        else:
            # Existing episode: backfill description (older rows were cut to 500 chars)
            conn.execute(
                "UPDATE episodes SET description = ? WHERE feed_id = ? AND audio_url = ?",
                (ep["description"], feed_id, ep["audio_url"])
            )

    conn.commit()
    conn.close()

    return jsonify({"new_episodes": new_count})


@app.route("/api/feeds/<int:feed_id>/episodes", methods=["GET"])
def list_episodes(feed_id):
    """List episodes for a feed."""
    conn = get_db()
    episodes = conn.execute("""
        SELECT id, title, description, audio_url, pub_date, duration, played, position
        FROM episodes WHERE feed_id = ?
        ORDER BY pub_date DESC, id DESC
    """, (feed_id,)).fetchall()
    conn.close()
    return jsonify([dict(e) for e in episodes])


@app.route("/api/episodes/<int:episode_id>/progress", methods=["PUT"])
def update_progress(episode_id):
    """Update playback progress for an episode."""
    data = request.get_json()
    position = data.get("position", 0)
    played = data.get("played", False)

    conn = get_db()
    conn.execute(
        "UPDATE episodes SET position = ?, played = ? WHERE id = ?",
        (position, played, episode_id)
    )
    conn.execute(
        "UPDATE feeds SET last_played_at = CURRENT_TIMESTAMP"
        " WHERE id = (SELECT feed_id FROM episodes WHERE id = ?)",
        (episode_id,)
    )
    conn.commit()
    conn.close()
    return "", 204


@app.route("/api/episodes/<int:episode_id>/played", methods=["PUT"])
def mark_played(episode_id):
    """Toggle played status."""
    conn = get_db()
    conn.execute(
        "UPDATE episodes SET played = NOT played WHERE id = ?",
        (episode_id,)
    )
    conn.commit()
    conn.close()
    return "", 204


@app.route("/api/episodes/<int:episode_id>/audio")
def episode_audio(episode_id):
    """Relay an episode's audio from this origin, for the visualizer.

    Web Audio plays silence for audio from another site unless that site
    allows it, and most podcast hosts don't.
    """
    conn = get_db()
    row = conn.execute("SELECT audio_url FROM episodes WHERE id = ?", (episode_id,)).fetchone()
    conn.close()
    # urlopen also opens file: URLs, and the URL came from a feed
    if row is None or not row["audio_url"].lower().startswith(("http://", "https://")):
        return jsonify({"error": "No such episode"}), 404

    headers = {"User-Agent": "PodcastPlayer/1.0"}
    if "Range" in request.headers:  # seeking
        headers["Range"] = request.headers["Range"]
    try:
        upstream = urlopen(Request(row["audio_url"], headers=headers), timeout=30)
    except HTTPError as e:
        return "", e.code
    except URLError:
        return "", 502

    def body():
        with upstream:
            while chunk := upstream.read(64 * 1024):
                yield chunk

    passed = ("Content-Type", "Content-Length", "Content-Range", "Accept-Ranges")
    return Response(body(), status=upstream.status,
                    headers={h: upstream.headers[h] for h in passed if upstream.headers[h]})


HTML_TEMPLATE = '''<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover">
    <meta name="theme-color" content="#0f0f1a">
    <title>Podcast Player</title>
    <style>
        :root {
            --bg-primary: #0f0f1a;
            --bg-secondary: #1a1a2e;
            --bg-tertiary: #252542;
            --accent: #e94560;
            --accent-hover: #ff6b6b;
            --text-primary: #ffffff;
            --text-secondary: #a0a0b0;
            --text-muted: #606070;
            --border: #303050;
            --success: #4ade80;
        }

        * { box-sizing: border-box; margin: 0; padding: 0; }

        body {
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
            background: var(--bg-primary);
            color: var(--text-primary);
            min-height: 100vh;
            display: flex;
        }

        /* Sidebar */
        .sidebar {
            width: 280px;
            background: var(--bg-secondary);
            border-right: 1px solid var(--border);
            display: flex;
            flex-direction: column;
            height: 100vh;
            position: fixed;
            left: 0;
            top: 0;
        }

        /* Collapsing (desktop): one button that sits in the sidebar's header, or the page corner when collapsed */
        .sidebar-toggle {
            position: fixed;
            top: 16px;
            left: 232px;
            z-index: 10;
            width: 32px;
            height: 32px;
            background: none;
            border: none;
            border-radius: 6px;
            color: var(--text-secondary);
            font-size: 18px;
            cursor: pointer;
        }
        .sidebar-toggle:hover { background: var(--bg-tertiary); color: var(--text-primary); }
        @media (min-width: 769px) {
            body.sidebar-collapsed .sidebar { display: none; }
            body.sidebar-collapsed .main-content { margin-left: 0; }
            body.sidebar-collapsed .player { left: 0; }
            body.sidebar-collapsed .sidebar-toggle { left: 8px; top: 8px; }
            body.sidebar-collapsed .content-header { padding-left: 48px; }
        }

        .sidebar-header {
            padding: 20px;
            border-bottom: 1px solid var(--border);
        }

        .sidebar-header h1 {
            font-size: 20px;
            font-weight: 600;
        }

        .add-feed-form {
            padding: 15px 20px;
            border-bottom: 1px solid var(--border);
        }

        .add-feed-form input {
            width: 100%;
            padding: 10px 12px;
            border: 1px solid var(--border);
            border-radius: 6px;
            background: var(--bg-tertiary);
            color: var(--text-primary);
            font-size: 13px;
            margin-bottom: 8px;
        }

        .add-feed-form input::placeholder { color: var(--text-muted); }
        .add-feed-form input:focus { outline: none; border-color: var(--accent); }

        .add-feed-form button {
            width: 100%;
            padding: 10px;
            background: var(--accent);
            color: white;
            border: none;
            border-radius: 6px;
            font-size: 13px;
            font-weight: 500;
            cursor: pointer;
            transition: background 0.2s;
        }

        .add-feed-form button:hover { background: var(--accent-hover); }
        .add-feed-form button:disabled { opacity: 0.5; cursor: not-allowed; }

        .feed-list {
            flex: 1;
            overflow-y: auto;
            padding: 10px;
        }

        .feed-item {
            display: flex;
            align-items: center;
            gap: 12px;
            padding: 12px;
            border-radius: 8px;
            cursor: pointer;
            transition: background 0.2s;
            margin-bottom: 4px;
        }

        .feed-item:hover { background: var(--bg-tertiary); }
        .feed-item.active { background: var(--bg-tertiary); border-left: 3px solid var(--accent); }

        .feed-image {
            width: 44px;
            height: 44px;
            border-radius: 6px;
            background: var(--bg-tertiary);
            object-fit: cover;
            flex-shrink: 0;
        }

        .feed-image.placeholder {
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 20px;
        }

        .feed-info { flex: 1; min-width: 0; }
        .feed-info h3 {
            font-size: 14px;
            font-weight: 500;
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
        }

        .feed-actions {
            opacity: 0;
            transition: opacity 0.2s;
        }

        .feed-item:hover .feed-actions { opacity: 1; }

        .feed-actions button {
            background: none;
            border: none;
            color: var(--text-muted);
            cursor: pointer;
            padding: 4px;
            font-size: 16px;
        }

        .feed-actions button:hover { color: var(--accent); }

        /* Main Content */
        .main-content {
            margin-left: 280px;
            flex: 1;
            display: flex;
            flex-direction: column;
            min-width: 0; /* shrink to the viewport instead of growing to fit long text */
            min-height: 100vh;
            padding-bottom: 100px;
        }

        .content-header {
            padding: 30px;
            background: linear-gradient(135deg, var(--bg-secondary) 0%, var(--bg-tertiary) 100%);
            border-bottom: 1px solid var(--border);
        }

        .content-header h2 {
            font-size: 28px;
            font-weight: 600;
            margin-bottom: 8px;
        }

        .content-header p {
            color: var(--text-secondary);
            font-size: 14px;
            line-height: 1.5;
            max-width: 600px;
        }

        .content-actions {
            margin-top: 15px;
            display: flex;
            gap: 10px;
        }

        .content-actions button {
            padding: 8px 16px;
            border-radius: 6px;
            font-size: 13px;
            cursor: pointer;
            transition: all 0.2s;
        }

        .btn-primary {
            background: var(--accent);
            color: white;
            border: none;
        }

        .btn-primary:hover { background: var(--accent-hover); }

        .btn-secondary {
            background: transparent;
            color: var(--text-secondary);
            border: 1px solid var(--border);
        }

        .btn-secondary:hover { background: var(--bg-tertiary); color: var(--text-primary); }

        .episode-list { padding: 20px 30px; }

        .episode-item {
            display: flex;
            align-items: center;
            gap: 15px;
            padding: 15px;
            background: var(--bg-secondary);
            border-radius: 10px;
            margin-bottom: 10px;
            cursor: pointer;
            transition: all 0.2s;
            border: 2px solid transparent;
        }

        .episode-item:hover { background: var(--bg-tertiary); }
        .episode-item.playing { border-color: var(--accent); }
        .episode-item.played { opacity: 0.6; }

        .episode-play-btn {
            width: 40px;
            height: 40px;
            border-radius: 50%;
            background: var(--accent);
            border: none;
            color: white;
            font-size: 14px;
            cursor: pointer;
            display: flex;
            align-items: center;
            justify-content: center;
            flex-shrink: 0;
            transition: transform 0.2s;
        }

        .episode-play-btn:hover { transform: scale(1.1); }

        .episode-info { flex: 1; min-width: 0; overflow-wrap: anywhere; }

        .episode-title {
            font-size: 15px;
            font-weight: 500;
            margin-bottom: 4px;
            display: flex;
            align-items: center;
            flex-wrap: wrap;
            gap: 8px;
        }

        .episode-title .played-badge {
            font-size: 10px;
            padding: 2px 6px;
            background: var(--success);
            color: var(--bg-primary);
            border-radius: 3px;
            font-weight: 600;
        }

        .episode-meta {
            font-size: 13px;
            color: var(--text-muted);
            display: flex;
            flex-wrap: wrap;
            gap: 4px 12px;
        }

        .episode-description {
            font-size: 13px;
            color: var(--text-secondary);
            margin-top: 6px;
            line-height: 1.4;
            display: -webkit-box;
            -webkit-line-clamp: 2;
            -webkit-box-orient: vertical;
            overflow: hidden;
        }

        .episode-item.expanded .episode-description { display: block; white-space: pre-line; }

        .episode-progress {
            width: 100px;
            height: 4px;
            background: var(--bg-tertiary);
            border-radius: 2px;
            overflow: hidden;
            margin-top: 8px;
        }

        .episode-progress-bar {
            height: 100%;
            background: var(--accent);
            border-radius: 2px;
        }

        /* Player */
        .player {
            position: fixed;
            bottom: 0;
            left: 280px;
            right: 0;
            background: var(--bg-secondary);
            border-top: 1px solid var(--border);
            padding: 15px 30px;
            display: none;
            align-items: center;
            gap: 20px;
        }

        .player.visible { display: flex; }

        .player-art { width: 44px; height: 44px; border-radius: 6px; object-fit: cover; flex-shrink: 0; }
        .player-close { display: none; }
        .sleep-timer { display: none; }

        .player-info { flex: 1; min-width: 0; }

        .player-title {
            font-size: 14px;
            font-weight: 500;
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
        }

        .player-podcast {
            font-size: 12px;
            color: var(--text-muted);
        }

        .player-controls {
            display: flex;
            align-items: center;
            gap: 15px;
        }

        .player-controls button, .viz-btn {
            background: none;
            border: none;
            color: var(--text-primary);
            cursor: pointer;
            font-size: 18px;
            padding: 8px;
            border-radius: 50%;
            transition: background 0.2s;
        }

        .player-controls button:hover, .viz-btn:hover { background: var(--bg-tertiary); }

        /* Visualizer: fills the window; the player bar floats over it and hides when the mouse rests */
        #viz { display: none; position: fixed; inset: 0; width: 100%; height: 100%; z-index: 50; background: #000; cursor: none; }
        body.viz-open #viz { display: block; }
        body.viz-open .player {
            left: 0;
            z-index: 51;
            background: rgba(15, 15, 26, 0.75);
            border-top: none;
            opacity: 0;
            pointer-events: none;
            transition: opacity 0.4s;
        }
        body.viz-open.viz-awake .player { opacity: 1; pointer-events: auto; }
        body.viz-open.viz-awake #viz { cursor: pointer; }
        #vizName {
            display: none;
            position: fixed;
            top: 16px;
            left: 20px;
            z-index: 51;
            font-size: 13px;
            color: var(--text-secondary);
            text-shadow: 0 0 4px #000;
            pointer-events: none;
            opacity: 0;
            transition: opacity 0.4s;
        }
        body.viz-open #vizName { display: block; }
        body.viz-open.viz-awake #vizName { opacity: 1; }

        .player-controls .play-pause {
            width: 44px;
            height: 44px;
            background: var(--accent);
            border-radius: 50%;
            display: flex;
            align-items: center;
            justify-content: center;
        }

        .player-controls .play-pause:hover { background: var(--accent-hover); }

        .player-progress {
            flex: 2;
            display: flex;
            align-items: center;
            gap: 10px;
        }

        .player-progress input[type="range"] {
            flex: 1;
            height: 4px;
            -webkit-appearance: none;
            background: var(--bg-tertiary);
            border-radius: 2px;
            cursor: pointer;
        }

        .player-progress input[type="range"]::-webkit-slider-thumb {
            -webkit-appearance: none;
            width: 12px;
            height: 12px;
            background: var(--accent);
            border-radius: 50%;
        }

        .player-time {
            font-size: 12px;
            color: var(--text-muted);
            min-width: 45px;
        }

        .player-volume {
            display: flex;
            align-items: center;
            gap: 8px;
        }

        .player-volume input[type="range"] {
            width: 80px;
            height: 4px;
            -webkit-appearance: none;
            background: var(--bg-tertiary);
            border-radius: 2px;
        }

        .player-volume input[type="range"]::-webkit-slider-thumb {
            -webkit-appearance: none;
            width: 10px;
            height: 10px;
            background: var(--text-secondary);
            border-radius: 50%;
        }

        /* Empty state */
        .empty-state {
            text-align: center;
            padding: 80px 20px;
            color: var(--text-muted);
        }

        .empty-state h3 {
            font-size: 18px;
            margin-bottom: 8px;
            color: var(--text-secondary);
        }

        /* Toast */
        .toast {
            position: fixed;
            bottom: 120px;
            right: 30px;
            background: var(--bg-tertiary);
            padding: 12px 20px;
            border-radius: 8px;
            font-size: 14px;
            opacity: 0;
            transform: translateY(10px);
            transition: all 0.3s;
            z-index: 1000;
        }

        .toast.visible { opacity: 1; transform: translateY(0); }
        .toast.error { background: #3d1f2a; color: #ff6b6b; }

        /* Loading */
        .loading {
            display: flex;
            align-items: center;
            justify-content: center;
            padding: 40px;
            color: var(--text-muted);
        }

        @keyframes spin {
            to { transform: rotate(360deg); }
        }

        .spinner {
            width: 24px;
            height: 24px;
            border: 2px solid var(--border);
            border-top-color: var(--accent);
            border-radius: 50%;
            animation: spin 0.8s linear infinite;
            margin-right: 10px;
        }

        /* Responsive */
        .back-btn { display: none; }

        @media (max-width: 768px) {
            /* Two screens: podcast list, or the open podcast's episodes */
            body { display: block; padding-bottom: 130px; }
            body.feed-open .sidebar { display: none; }
            body:not(.feed-open) #feedContent { display: none !important; }

            .sidebar { width: 100%; height: auto; position: static; border-right: none; }
            .sidebar-toggle { display: none; }
            .feed-list { overflow: visible; }
            .feed-actions { display: none; } /* removing is done from the podcast's screen, which confirms */
            .main-content { margin-left: 0; min-height: 0; padding-bottom: 0; }

            /* 16px stops iOS zooming the page when the input is focused */
            .add-feed-form input { font-size: 16px; padding: 12px; }
            .add-feed-form button { font-size: 15px; padding: 12px; }

            .back-btn {
                display: block;
                background: none;
                border: none;
                color: var(--text-secondary);
                font-size: 15px;
                min-height: 44px;
                margin: -10px 0 4px;
                cursor: pointer;
            }
            .content-header { padding: 16px; }
            .content-header h2 { font-size: 22px; overflow-wrap: anywhere; }
            .content-header p {
                display: -webkit-box;
                -webkit-line-clamp: 3;
                -webkit-box-orient: vertical;
                overflow: hidden;
            }
            .content-actions button { flex: 1; min-height: 44px; font-size: 15px; }

            .episode-list { padding: 12px; }
            .episode-item { align-items: flex-start; gap: 12px; padding: 12px; }
            .episode-play-btn { width: 44px; height: 44px; }

            .player {
                left: 0;
                flex-wrap: wrap;
                gap: 4px 12px;
                padding: 10px 16px calc(10px + env(safe-area-inset-bottom));
            }
            .player-podcast { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
            .player-controls { gap: 4px; }
            .player-controls button { min-width: 44px; min-height: 44px; }
            .player-progress { order: 3; width: 100%; flex: auto; }
            .viz-btn { display: none; } /* Web Audio stops iOS playing in the background */
            .player-volume { display: none; } /* phones use their hardware buttons; iOS ignores audio.volume */

            /* Finger-sized seek bar: tall hit area, thin visible track */
            .player-progress input[type="range"] { height: 32px; background: transparent; min-width: 0; }
            .player-progress input[type="range"]::-webkit-slider-runnable-track {
                height: 4px;
                background: var(--border);
                border-radius: 2px;
            }
            .player-progress input[type="range"]::-webkit-slider-thumb { width: 20px; height: 20px; margin-top: -8px; }
            .player-progress input[type="range"]::-moz-range-track {
                height: 4px;
                background: var(--border);
                border-radius: 2px;
            }
            .player-progress input[type="range"]::-moz-range-thumb {
                width: 20px;
                height: 20px;
                border: none;
                background: var(--accent);
                border-radius: 50%;
            }

            .toast { left: 16px; right: 16px; bottom: 140px; text-align: center; }

            /* Now-playing screen: tap the mini player to open it */
            .player.expanded {
                top: 0;
                z-index: 100;
                flex-direction: column;
                flex-wrap: nowrap;
                justify-content: center;
                gap: 24px;
                padding: calc(56px + env(safe-area-inset-top)) 24px calc(24px + env(safe-area-inset-bottom));
                background: var(--bg-primary);
                border-top: none;
                text-align: center;
            }
            .player.expanded .player-close {
                display: block;
                position: absolute;
                top: env(safe-area-inset-top);
                left: 8px;
                min-width: 44px;
                min-height: 44px;
                padding: 0 8px;
                background: none;
                border: none;
                color: var(--text-secondary);
                font-size: 15px;
            }
            /* Opposite Close, out of the column so short phones lose no room */
            .player.expanded .sleep-timer {
                display: block;
                position: absolute;
                top: env(safe-area-inset-top);
                right: 8px;
                min-height: 44px;
                padding: 0 8px;
                background: none;
                border: none;
                color: var(--text-secondary);
                font-size: 16px; /* 16px stops iOS zooming */
                text-align: right;
            }
            .player.expanded .player-art {
                width: min(80vw, 42vh);
                height: min(80vw, 42vh);
                border-radius: 14px;
                box-shadow: 0 12px 40px rgba(0, 0, 0, 0.5);
            }
            .player.expanded .player-info { flex: none; width: 100%; }
            .player.expanded .player-title {
                font-size: 20px;
                font-weight: 600;
                white-space: normal;
                display: -webkit-box;
                -webkit-line-clamp: 3;
                -webkit-box-orient: vertical;
            }
            .player.expanded .player-podcast { font-size: 15px; margin-top: 6px; color: var(--text-secondary); }
            .player.expanded .player-progress { flex: none; }
            .player.expanded .player-controls { order: 4; gap: 28px; }
            .player.expanded .player-controls button { font-size: 30px; min-width: 60px; min-height: 60px; }
            .player.expanded .player-controls .play-pause { width: 76px; height: 76px; }
        }
    </style>
</head>
<body>
    <button class="sidebar-toggle" id="sidebarToggle" title="Hide or show the podcast list" aria-label="Hide or show the podcast list">☰</button>
    <script>document.body.classList.toggle("sidebar-collapsed", localStorage.sidebarCollapsed === "1");</script>
    <aside class="sidebar">
        <div class="sidebar-header">
            <h1>Podcasts</h1>
            <a href="/logout" style="font-size: 12px; color: inherit; opacity: 0.6;">Sign out</a>
        </div>
        <div class="add-feed-form">
            <input type="text" id="feedUrl" placeholder="Paste RSS feed URL...">
            <button id="addFeedBtn">Add Podcast</button>
        </div>
        <div class="feed-list" id="feedList"></div>
    </aside>

    <main class="main-content">
        <div id="welcomeState" class="empty-state">
            <h3>Welcome to Podcast Player</h3>
            <p>Add a podcast feed to get started</p>
        </div>

        <div id="feedContent" style="display: none;">
            <div class="content-header" id="contentHeader">
                <button class="back-btn" id="backBtn">‹ Podcasts</button>
                <h2 id="feedTitle">Podcast Title</h2>
                <p id="feedDescription"></p>
                <div class="content-actions">
                    <button class="btn-primary" id="refreshBtn">Refresh</button>
                    <button class="btn-secondary" id="deleteBtn">Remove</button>
                </div>
            </div>
            <div class="episode-list" id="episodeList"></div>
        </div>

        <div id="loadingState" class="loading" style="display: none;">
            <div class="spinner"></div>
            Loading...
        </div>
    </main>

    <div class="player" id="player">
        <button class="player-close" id="playerClose">‹ Close</button>
        <select class="sleep-timer" id="sleepTimer" aria-label="Sleep timer">
            <option value="">🌙 Sleep timer</option>
            <option value="off" disabled>Turn off</option>
            <option value="5">5 minutes</option>
            <option value="15">15 minutes</option>
            <option value="30">30 minutes</option>
            <option value="45">45 minutes</option>
            <option value="60">60 minutes</option>
        </select>
        <img class="player-art" id="playerArt" alt="" hidden>
        <div class="player-info" id="playerInfo">
            <div class="player-title" id="playerTitle">-</div>
            <div class="player-podcast" id="playerPodcast">-</div>
        </div>
        <div class="player-controls">
            <button id="skipBack" title="Back 15s">⏪</button>
            <button class="play-pause" id="playPause">▶</button>
            <button id="skipForward" title="Forward 30s">⏩</button>
        </div>
        <div class="player-progress">
            <span class="player-time" id="currentTime">0:00</span>
            <input type="range" id="progressBar" min="0" max="100" value="0">
            <span class="player-time" id="duration">0:00</span>
        </div>
        <div class="player-volume">
            <span>🔊</span>
            <input type="range" id="volumeBar" min="0" max="100" value="100">
        </div>
        <button class="viz-btn" id="vizBtn" title="Visualizer">🌈</button>
    </div>

    <canvas id="viz"></canvas>
    <div id="vizName"></div>

    <div class="toast" id="toast"></div>

    <audio id="audio"></audio>

    <script>
        const API = "/api";
        let feeds = [];
        let currentFeed = null;
        let currentEpisode = null;
        let playingFeed = null; // feed of currentEpisode; currentFeed changes as you browse
        let episodes = [];
        const expanded = new Set(); // episode ids with full description shown

        const audio = document.getElementById("audio");
        const player = document.getElementById("player");
        const playPauseBtn = document.getElementById("playPause");
        const progressBar = document.getElementById("progressBar");
        const volumeBar = document.getElementById("volumeBar");
        const currentTimeEl = document.getElementById("currentTime");
        const durationEl = document.getElementById("duration");
        const playerTitle = document.getElementById("playerTitle");
        const playerPodcast = document.getElementById("playerPodcast");
        const playerArt = document.getElementById("playerArt");

        // Toast notifications
        function showToast(message, isError = false) {
            const toast = document.getElementById("toast");
            toast.textContent = message;
            toast.className = "toast visible" + (isError ? " error" : "");
            setTimeout(() => toast.className = "toast", 3000);
        }

        // Format time
        function formatTime(seconds) {
            if (!seconds || isNaN(seconds)) return "0:00";
            const h = Math.floor(seconds / 3600);
            const m = Math.floor((seconds % 3600) / 60);
            const s = Math.floor(seconds % 60);
            if (h > 0) return `${h}:${m.toString().padStart(2, "0")}:${s.toString().padStart(2, "0")}`;
            return `${m}:${s.toString().padStart(2, "0")}`;
        }

        // API helpers
        async function api(path, options = {}) {
            const res = await fetch(API + path, {
                headers: { "Content-Type": "application/json" },
                ...options,
                body: options.body ? JSON.stringify(options.body) : undefined
            });
            if (res.status === 401) {
                location.href = "/login";
                throw new Error("Signed out");
            }
            if (!res.ok && res.status !== 204) {
                const data = await res.json().catch(() => ({}));
                throw new Error(data.error || "Request failed");
            }
            if (res.status === 204) return null;
            return res.json();
        }

        // Load feeds
        async function loadFeeds() {
            feeds = await api("/feeds");
            renderFeeds();
        }

        // Render feed list
        function renderFeeds() {
            const list = document.getElementById("feedList");
            list.innerHTML = feeds.map(f => `
                <div class="feed-item ${currentFeed?.id === f.id ? 'active' : ''}" data-id="${f.id}">
                    ${f.image_url
                        ? `<img class="feed-image" src="${f.image_url}" alt="">`
                        : `<div class="feed-image placeholder">🎙️</div>`}
                    <div class="feed-info">
                        <h3>${escapeHtml(f.title)}</h3>
                    </div>
                    <div class="feed-actions">
                        <button class="delete-feed" title="Remove">×</button>
                    </div>
                </div>
            `).join("");

            document.getElementById("welcomeState").style.display = feeds.length ? "none" : "block";

            // Click handlers
            list.querySelectorAll(".feed-item").forEach(el => {
                el.addEventListener("click", (e) => {
                    if (!e.target.classList.contains("delete-feed")) {
                        selectFeed(parseInt(el.dataset.id));
                    }
                });
            });

            list.querySelectorAll(".delete-feed").forEach(btn => {
                btn.addEventListener("click", async (e) => {
                    e.stopPropagation();
                    const id = parseInt(btn.closest(".feed-item").dataset.id);
                    await api(`/feeds/${id}`, { method: "DELETE" });
                    if (currentFeed?.id === id) {
                        currentFeed = null;
                        closeFeedScreen();
                        document.getElementById("feedContent").style.display = "none";
                        document.getElementById("welcomeState").style.display = "block";
                    }
                    await loadFeeds();
                    showToast("Feed removed");
                });
            });
        }

        // Mobile screens. Each open feed is a history entry, so the phone's back
        // gesture returns to the list instead of leaving the page and stopping audio.
        function openFeedScreen() {
            if (!document.body.classList.contains("feed-open")) {
                document.body.classList.add("feed-open");
                history.pushState({ feed: true }, "");
            }
            window.scrollTo(0, 0);
        }

        function closeFeedScreen() {
            if (document.body.classList.contains("feed-open")) history.back();
        }

        // The now-playing screen is a history entry too, so back closes it.
        function expandPlayer() {
            if (player.classList.contains("expanded") || !matchMedia("(max-width: 768px)").matches) return;
            player.classList.add("expanded");
            history.pushState({ feed: document.body.classList.contains("feed-open"), player: true }, "");
        }

        window.addEventListener("popstate", (e) => {
            document.body.classList.toggle("feed-open", !!e.state?.feed);
            player.classList.toggle("expanded", !!e.state?.player);
        });
        document.getElementById("playerInfo").addEventListener("click", expandPlayer);
        playerArt.addEventListener("click", expandPlayer);
        document.getElementById("playerClose").addEventListener("click", () => history.back());
        document.getElementById("backBtn").addEventListener("click", closeFeedScreen);

        // Select feed
        async function selectFeed(id) {
            const feed = feeds.find(f => f.id === id);
            if (!feed) return;

            currentFeed = feed;
            renderFeeds();
            openFeedScreen();

            document.getElementById("welcomeState").style.display = "none";
            document.getElementById("feedContent").style.display = "none";
            document.getElementById("loadingState").style.display = "flex";

            try {
                episodes = await api(`/feeds/${id}/episodes`);
                renderFeedContent();
            } catch (e) {
                showToast(e.message, true);
            } finally {
                document.getElementById("loadingState").style.display = "none";
            }
        }

        // Render feed content
        function renderFeedContent() {
            document.getElementById("feedContent").style.display = "block";
            document.getElementById("feedTitle").textContent = currentFeed.title;
            document.getElementById("feedDescription").textContent = currentFeed.description || "";

            const list = document.getElementById("episodeList");
            list.innerHTML = episodes.map(ep => `
                <div class="episode-item ${currentEpisode?.id === ep.id ? 'playing' : ''} ${ep.played ? 'played' : ''} ${expanded.has(ep.id) ? 'expanded' : ''}" data-id="${ep.id}">
                    <button class="episode-play-btn">${currentEpisode?.id === ep.id && !audio.paused ? '⏸' : '▶'}</button>
                    <div class="episode-info">
                        <div class="episode-title">
                            ${escapeHtml(ep.title)}
                            ${ep.played ? '<span class="played-badge">PLAYED</span>' : ''}
                        </div>
                        <div class="episode-meta">
                            ${ep.pub_date ? `<span>${ep.pub_date}</span>` : ''}
                            ${ep.duration ? `<span>${ep.duration}</span>` : ''}
                        </div>
                        ${ep.description ? `<div class="episode-description">${escapeHtml(ep.description)}</div>` : ''}
                        ${ep.position > 0 && !ep.played ? `
                            <div class="episode-progress">
                                <div class="episode-progress-bar" style="width: ${Math.min(100, ep.position / 36)}%"></div>
                            </div>
                        ` : ''}
                    </div>
                </div>
            `).join("");

            list.querySelectorAll(".episode-item").forEach(el => {
                el.addEventListener("click", () => {
                    const ep = episodes.find(e => e.id === parseInt(el.dataset.id));
                    if (ep) playEpisode(ep);
                });
                el.addEventListener("contextmenu", (e) => {
                    e.preventDefault();
                    const id = parseInt(el.dataset.id);
                    if (!expanded.delete(id)) expanded.add(id);
                    el.classList.toggle("expanded", expanded.has(id));
                });
            });
        }

        // Play episode
        function playEpisode(episode) {
            const wasPlaying = currentEpisode?.id === episode.id;

            if (wasPlaying) {
                if (audio.paused) audio.play();
                else audio.pause();
                return;
            }

            currentEpisode = episode;
            playingFeed = currentFeed;
            feeds = [playingFeed, ...feeds.filter(f => f.id !== playingFeed.id)];
            renderFeeds();
            audio.src = audioSrc(episode); // resume position is applied on loadedmetadata
            audio.play();

            playerTitle.textContent = episode.title;
            playerPodcast.textContent = playingFeed.title;
            playerArt.hidden = !playingFeed.image_url;
            if (playingFeed.image_url) playerArt.src = playingFeed.image_url;
            player.classList.add("visible");

            // Lock screen / control centre
            if ("mediaSession" in navigator) {
                navigator.mediaSession.metadata = new MediaMetadata({
                    title: episode.title,
                    artist: playingFeed.title,
                    artwork: playingFeed.image_url ? [{ src: playingFeed.image_url }] : []
                });
            }

            renderFeedContent();
        }

        // Audio event handlers
        audio.addEventListener("play", () => {
            playPauseBtn.textContent = "⏸";
            renderFeedContent();
        });

        audio.addEventListener("pause", () => {
            playPauseBtn.textContent = "▶";
            saveProgress();
            renderFeedContent();
        });

        audio.addEventListener("timeupdate", () => {
            if (!audio.duration) return;
            const pct = (audio.currentTime / audio.duration) * 100;
            progressBar.value = pct;
            currentTimeEl.textContent = formatTime(audio.currentTime);
        });

        audio.addEventListener("loadedmetadata", () => {
            // iOS ignores currentTime set before metadata has loaded
            if (currentEpisode?.position) audio.currentTime = currentEpisode.position;
            durationEl.textContent = formatTime(audio.duration);
            updatePositionState();
        });
        audio.addEventListener("seeked", updatePositionState);

        // Gives the lock screen its scrubber
        function updatePositionState() {
            if (!("mediaSession" in navigator) || !isFinite(audio.duration)) return;
            navigator.mediaSession.setPositionState({
                duration: audio.duration,
                playbackRate: audio.playbackRate,
                position: Math.min(audio.currentTime, audio.duration)
            });
        }

        audio.addEventListener("ended", () => {
            if (currentEpisode) {
                api(`/episodes/${currentEpisode.id}/progress`, {
                    method: "PUT",
                    body: { position: 0, played: true }
                });
                currentEpisode.played = true;
                currentEpisode.position = 0;
                renderFeedContent();
            }
        });

        // Save progress periodically
        let lastSave = 0;
        audio.addEventListener("timeupdate", () => {
            const now = Date.now();
            if (now - lastSave > 10000 && currentEpisode) {
                lastSave = now;
                saveProgress();
            }
        });

        async function saveProgress() {
            // No metadata yet means currentTime is 0, not the real position: don't overwrite it
            if (!currentEpisode || audio.readyState < 1) return;
            currentEpisode.position = audio.currentTime;
            await api(`/episodes/${currentEpisode.id}/progress`, {
                method: "PUT",
                body: { position: audio.currentTime, played: false }
            });
        }

        // Sleep timer (phones). The deadline is checked on timeupdate, which keeps
        // firing while audio plays on a locked phone; setTimeout does not.
        const sleepSel = document.getElementById("sleepTimer");
        let sleepAt = 0;

        function showSleep() {
            const label = sleepAt ? `🌙 ${Math.ceil((sleepAt - Date.now()) / 60000)} min left` : "🌙 Sleep timer";
            if (sleepSel.options[0].textContent !== label) sleepSel.options[0].textContent = label;
            sleepSel.options[1].disabled = !sleepAt;
        }

        // The select always snaps back to its first option, which shows the time left,
        // so picking the same length again restarts the timer
        sleepSel.addEventListener("change", () => {
            const v = sleepSel.value;
            sleepSel.value = "";
            sleepAt = v === "off" ? 0 : Date.now() + v * 60000;
            showSleep();
        });

        audio.addEventListener("timeupdate", () => {
            if (!sleepAt) return;
            if (Date.now() >= sleepAt) {
                sleepAt = 0;
                audio.pause();
            }
            showSleep();
        });

        // A timer that ran out while paused must not stop the next play
        audio.addEventListener("play", () => {
            if (sleepAt && Date.now() >= sleepAt) { sleepAt = 0; showSleep(); }
        });

        document.getElementById("sidebarToggle").addEventListener("click", () => {
            localStorage.sidebarCollapsed = document.body.classList.toggle("sidebar-collapsed") ? "1" : "";
        });

        // Player controls
        playPauseBtn.addEventListener("click", () => {
            if (audio.paused) audio.play();
            else audio.pause();
        });

        function skip(seconds) {
            audio.currentTime = Math.max(0, Math.min(audio.duration || 0, audio.currentTime + seconds));
        }

        document.getElementById("skipBack").addEventListener("click", () => skip(-15));
        document.getElementById("skipForward").addEventListener("click", () => skip(30));

        // Lock screen buttons. Seek handlers make iOS show skip buttons instead of prev/next track.
        if ("mediaSession" in navigator) {
            const ms = navigator.mediaSession;
            ms.setActionHandler("play", () => audio.play());
            ms.setActionHandler("pause", () => audio.pause());
            ms.setActionHandler("seekbackward", () => skip(-15));
            ms.setActionHandler("seekforward", () => skip(30));
            ms.setActionHandler("seekto", (d) => { audio.currentTime = d.seekTime; });
        }

        progressBar.addEventListener("input", () => {
            if (audio.duration) {
                audio.currentTime = (progressBar.value / 100) * audio.duration;
            }
        });

        volumeBar.addEventListener("input", () => {
            audio.volume = volumeBar.value / 100;
        });

        // Visualizer (desktop). Web Audio only hears audio from this origin, so the
        // first open moves playback onto the server's relay until the page is reloaded.
        const viz = document.getElementById("viz");
        const g = viz.getContext("2d");
        const BARS = 48;
        const peaks = new Float32Array(BARS);
        let analyser = null, wave, freq, idleTimer;

        function audioSrc(episode) {
            return analyser ? `${API}/episodes/${episode.id}/audio` : episode.audio_url;
        }

        function wakeViz() {
            document.body.classList.add("viz-awake");
            clearTimeout(idleTimer);
            idleTimer = setTimeout(() => document.body.classList.remove("viz-awake"), 3000);
        }

        function sizeViz() {
            viz.width = innerWidth * devicePixelRatio;
            viz.height = innerHeight * devicePixelRatio;
        }

        function toggleViz() {
            if (document.body.classList.toggle("viz-open")) {
                if (!analyser) {
                    const ctx = new AudioContext();
                    analyser = ctx.createAnalyser();
                    analyser.fftSize = 4096;
                    ctx.createMediaElementSource(audio).connect(analyser).connect(ctx.destination);
                    wave = new Uint8Array(analyser.fftSize);
                    freq = new Uint8Array(analyser.frequencyBinCount);
                    // Reload the playing episode through the relay, at the same spot
                    const wasPlaying = !audio.paused;
                    if (audio.readyState) currentEpisode.position = audio.currentTime;
                    audio.src = audioSrc(currentEpisode);
                    if (wasPlaying) audio.play();
                }
                sizeViz();
                showVisual(0);
                requestAnimationFrame(drawViz);
            } else if (document.fullscreenElement) {
                document.exitFullscreen();
            }
        }

        // Each visual draws one frame from wave (the signal), freq (its spectrum),
        // and levels/peaks (the spectrum as BARS log-spaced bars up to ~15 kHz, 0 to 1).
        const levels = new Float32Array(BARS);
        let visual = Number(localStorage.vizVisual) || 0; // showVisual keeps it in range

        // Redraw the last frame slightly zoomed and turned, then dim it
        function trails(w, h, zoom, turn, fade) {
            g.save();
            g.translate(w / 2, h / 2);
            g.rotate(turn);
            g.scale(zoom, zoom);
            g.drawImage(viz, -w / 2, -h / 2);
            g.restore();
            g.fillStyle = `rgba(0, 0, 0, ${fade})`;
            g.fillRect(0, 0, w, h);
        }

        // Bars along the bottom, each with a falling white peak cap
        function bars(w, h, height, style) {
            const bw = w / BARS;
            for (let i = 0; i < BARS; i++) {
                g.fillStyle = style(i);
                g.fillRect(i * bw + 1, h * (1 - levels[i] * height), bw - 2, h);
                g.fillStyle = "#fff";
                g.fillRect(i * bw + 1, h * (1 - peaks[i] * height) - 3, bw - 2, 3);
            }
        }

        // The Lexus emblem's shapes, in units of half its width: a ring that is thicker
        // at the sides, the L (cut off by the oval), and the two slits where the ring
        // stops short of the L, beside its upright and under its foot.
        const EMBLEM = { oval: new Path2D(), ring: new Path2D(), l: new Path2D(), gaps: new Path2D() };
        EMBLEM.oval.ellipse(0, 0, 1, 0.65, 0, 0, 2 * Math.PI);
        EMBLEM.ring.addPath(EMBLEM.oval);
        EMBLEM.ring.ellipse(0, 0, 0.84, 0.57, 0, 0, 2 * Math.PI);
        EMBLEM.l.moveTo(0.186, -0.75);
        EMBLEM.l.lineTo(0.584, -0.75);
        EMBLEM.l.lineTo(-0.136, 0.15);
        EMBLEM.l.lineTo(1.1, 0.15);
        EMBLEM.l.lineTo(1.1, 0.33);
        EMBLEM.l.lineTo(0.9, 0.33);
        EMBLEM.l.quadraticCurveTo(0.2, 0.39, -0.36, 0.34);
        EMBLEM.l.quadraticCurveTo(-0.47, 0.33, -0.46, 0.15);
        EMBLEM.l.closePath();
        EMBLEM.gaps.rect(-2, -2, 4, 4); // everything, minus the slits (even-odd)
        EMBLEM.gaps.moveTo(0.584, -0.75);
        EMBLEM.gaps.lineTo(0.654, -0.75);
        EMBLEM.gaps.lineTo(0.374, -0.4);
        EMBLEM.gaps.lineTo(0.304, -0.4);
        EMBLEM.gaps.closePath();
        EMBLEM.gaps.rect(0.4, 0.355, 0.7, 0.045);

        const VISUALS = [
            function barsAndWaves(w, h, hue, t) {
                trails(w, h, 1.02, 0.006 * Math.sin(t / 5000), 0.08);
                g.beginPath();
                for (let i = 0; i < wave.length; i += 4) {
                    g.lineTo(i / (wave.length - 4) * w, h * 0.42 + (wave[i] - 128) / 128 * h * 0.35);
                }
                g.stroke();
                bars(w, h, 0.3, (i) => `hsl(${hue + 120 + i * 2}, 100%, 50%)`);
            },
            function tunnel(w, h) {
                trails(w, h, 1.05, 0.015, 0.04);
                const r = Math.min(w, h) * 0.2;
                g.beginPath();
                for (let i = 0; i < wave.length; i += 8) {
                    const a = i / wave.length * 2 * Math.PI, d = r * (1 + (wave[i] - 128) / 128 * 1.5);
                    g.lineTo(w / 2 + Math.cos(a) * d, h / 2 + Math.sin(a) * d);
                }
                g.closePath();
                g.stroke();
            },
            function starburst(w, h, hue, t) {
                trails(w, h, 1.03, -0.01, 0.12);
                const r = Math.min(w, h) * 0.1, reach = Math.min(w, h) * 0.4;
                g.lineWidth *= 2;
                for (let i = 0; i < BARS * 2; i++) {
                    const l = levels[i < BARS ? i : BARS * 2 - 1 - i]; // mirrored, so the ring has no seam
                    const a = i / BARS * Math.PI + t / 3000, x = Math.cos(a), y = Math.sin(a);
                    g.strokeStyle = `hsl(${hue + l * 120}, 100%, 55%)`;
                    g.beginPath();
                    g.moveTo(w / 2 + x * r, h / 2 + y * r);
                    g.lineTo(w / 2 + x * (r + l * reach), h / 2 + y * (r + l * reach));
                    g.stroke();
                }
            },
            function spectrogram(w, h) {
                // Scroll left and paint the newest slice down the right edge: low notes at the bottom
                const dx = Math.ceil(2 * devicePixelRatio), row = Math.ceil(h / 240);
                g.drawImage(viz, -dx, 0);
                for (let y = 0; y < h; y += row) {
                    const v = freq[Math.floor(4 * 350 ** (1 - y / h))] / 255;
                    g.fillStyle = `hsl(${260 - v * 260}, 100%, ${v * 60}%)`;
                    g.fillRect(w - dx, y, dx, row);
                }
            },
            function classicBars(w, h) {
                g.fillStyle = "#000";
                g.fillRect(0, 0, w, h);
                const grad = g.createLinearGradient(0, h, 0, h * 0.15);
                grad.addColorStop(0, "#0c0");
                grad.addColorStop(0.6, "#cc0");
                grad.addColorStop(1, "#c00");
                bars(w, h, 0.85, () => grad);
            },
            function lexus(w, h, hue, t) {
                // The emblem, with echoes that spread further out the louder the sound is
                let loud = 0;
                for (let i = 0; i < BARS / 2; i++) loud += levels[i] / (BARS / 2);
                g.fillStyle = "#000";
                g.fillRect(0, 0, w, h);
                const size = Math.min(w, h) * (0.22 + loud * 0.12), ECHOES = 5;
                for (let k = ECHOES; k >= 0; k--) {
                    const age = k && (t / 2500 + k / ECHOES) % 1; // k = 0 is the emblem itself
                    const scale = size * (1 + age * loud * 6);
                    g.save();
                    g.translate(w / 2, h / 2);
                    g.scale(scale, scale);
                    g.fillStyle = `hsla(${hue}, 20%, ${65 + loud * 35}%, ${k ? (1 - age) * 0.25 : 1})`;
                    g.save();
                    g.clip(EMBLEM.gaps, "evenodd");
                    g.fill(EMBLEM.ring, "evenodd");
                    g.restore();
                    g.clip(EMBLEM.oval);
                    g.fill(EMBLEM.l);
                    g.restore();
                }
            },
        ];

        // Move on by step visuals, and say which one is showing
        function showVisual(step) {
            visual = (visual + step + VISUALS.length) % VISUALS.length;
            localStorage.vizVisual = visual;
            const name = VISUALS[visual].name.replace(/[A-Z]/g, " $&").toLowerCase();
            document.getElementById("vizName").textContent =
                `${visual + 1}/${VISUALS.length} · ${name} · click the picture or press → for the next · F full screen · Esc close`;
            wakeViz();
        }

        function drawViz(t) {
            if (!document.body.classList.contains("viz-open")) return;
            requestAnimationFrame(drawViz);
            const w = viz.width, h = viz.height, hue = t / 60;
            analyser.getByteTimeDomainData(wave);
            analyser.getByteFrequencyData(freq);
            const edge = (i) => Math.floor(4 * 350 ** (i / BARS));
            for (let i = 0; i < BARS; i++) {
                let v = 0;
                for (let b = edge(i); b < Math.max(edge(i) + 1, edge(i + 1)); b++) v = Math.max(v, freq[b]);
                levels[i] = v / 255;
                peaks[i] = Math.max(peaks[i] - 0.01, levels[i]);
            }
            g.strokeStyle = `hsl(${hue}, 100%, 60%)`;
            g.lineWidth = Math.max(2, h / 300);
            VISUALS[visual](w, h, hue, t);
        }

        document.getElementById("vizBtn").addEventListener("click", toggleViz);
        viz.addEventListener("click", () => showVisual(1));
        window.addEventListener("mousemove", () => { if (document.body.classList.contains("viz-open")) wakeViz(); });
        window.addEventListener("resize", () => { if (document.body.classList.contains("viz-open")) sizeViz(); });
        window.addEventListener("keydown", (e) => {
            if (!document.body.classList.contains("viz-open")) return;
            if (e.key === "Escape") toggleViz();
            if (e.key === "ArrowRight") showVisual(1);
            if (e.key === "ArrowLeft") showVisual(-1);
            if (e.key === "f") {
                if (document.fullscreenElement) document.exitFullscreen();
                else document.documentElement.requestFullscreen();
            }
        });

        // Add feed
        document.getElementById("addFeedBtn").addEventListener("click", addFeed);
        document.getElementById("feedUrl").addEventListener("keypress", (e) => {
            if (e.key === "Enter") addFeed();
        });

        async function addFeed() {
            const input = document.getElementById("feedUrl");
            const url = input.value.trim();
            if (!url) return;

            const btn = document.getElementById("addFeedBtn");
            btn.disabled = true;
            btn.textContent = "Adding...";

            try {
                const feed = await api("/feeds", { method: "POST", body: { url } });
                input.value = "";
                await loadFeeds();
                selectFeed(feed.id);
                showToast(`Added "${feed.title}"`);
            } catch (e) {
                showToast(e.message, true);
            } finally {
                btn.disabled = false;
                btn.textContent = "Add Podcast";
            }
        }

        // Refresh feed
        document.getElementById("refreshBtn").addEventListener("click", async () => {
            if (!currentFeed) return;
            const btn = document.getElementById("refreshBtn");
            btn.disabled = true;
            btn.textContent = "Refreshing...";

            try {
                const result = await api(`/feeds/${currentFeed.id}/refresh`, { method: "POST" });
                episodes = await api(`/feeds/${currentFeed.id}/episodes`);
                renderFeedContent();
                showToast(result.new_episodes ? `Found ${result.new_episodes} new episode(s)` : "No new episodes");
            } catch (e) {
                showToast(e.message, true);
            } finally {
                btn.disabled = false;
                btn.textContent = "Refresh";
            }
        });

        // Delete feed
        document.getElementById("deleteBtn").addEventListener("click", async () => {
            if (!currentFeed || !confirm("Remove this podcast?")) return;
            await api(`/feeds/${currentFeed.id}`, { method: "DELETE" });
            currentFeed = null;
            closeFeedScreen();
            document.getElementById("feedContent").style.display = "none";
            document.getElementById("welcomeState").style.display = "block";
            await loadFeeds();
            showToast("Feed removed");
        });

        // Escape HTML
        function escapeHtml(text) {
            if (!text) return "";
            const div = document.createElement("div");
            div.textContent = text;
            return div.innerHTML;
        }

        // Initialize
        loadFeeds();
    </script>
</body>
</html>
'''

if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=8090)
