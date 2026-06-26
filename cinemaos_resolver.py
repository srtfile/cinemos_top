#!/usr/bin/env python3
"""
Local resolver/testing API for CinemaOS-style player captures.

This tool reproduces the observed public browser flow as far as a normal HTTP
client can:
  player URL -> metadata -> provider API -> decrypted source list -> media URLs.

It does not bypass DRM, CAPTCHA, login walls, or anti-bot systems. Optional
Playwright support only observes URLs that a normal browser is allowed to load.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import hmac
import json
import os
import re
import sys
import time
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, quote, unquote, urlencode, urljoin, urlparse

try:
    import requests
except ImportError as exc:  # pragma: no cover
    raise SystemExit("This script needs requests: python -m pip install requests") from exc

DEFAULT_TEST_URL = "https://cinemaos.tech/player/254"
BASE_ORIGIN = "https://cinemaos.tech"
GT_VALUE = "2549b22d9bf0d91847a2811baac98d0079e02dba592aea94"
MAX_CAPTURE_HINT_URLS = 200

HASH_PRIMARY = "a7f3b9c2e8d4f1a6b5c9e2d7f4a8b3c6e1d9f7a4b2c8e5d3f9a6b4c1e7d2f8a5"
HASH_SECONDARY = "d3f8a5b2c9e6d1f7a4b8c5e2d9f3a6b1c7e4d8f2a9b5c3e7d4f1a8b6c2e9d5f3"
DEFAULT_ENCRYPTION_KEY = "a1b2c3d4e4f6477658455678901477567890abcdef1234567890abcdef123456"

SCRAPERS = [
    ("s7", "Vidrock"),
    ("n3", "Vidzee-Duke"),
    ("k9", "Icefy"),
    ("q4", "Multimovies"),
    ("z2", "Rive"),
    ("f8", "Castle"),
    ("w6", "Vidlink"),
    ("b5", "Videasy"),
    ("j1", "Pkaystream"),
    ("h0", "Xpass"),
]

MEDIA_RE = re.compile(
    r"https?://[^\s\"'<>\\]+?(?:\.m3u8|\.mpd|\.mp4|/api/proxy|/tcloud|/api\?url=)[^\s\"'<>\\]*",
    re.IGNORECASE,
)
IFRAME_RE = re.compile(r"<iframe[^>]+src=[\"']([^\"']+)", re.IGNORECASE)


def now_ms() -> int:
    return int(time.time() * 1000)


def add_unique(items: list[Any], value: Any) -> None:
    if value and value not in items:
        items.append(value)


def browser_headers(referer: str | None = None, origin: str | None = None) -> dict[str, str]:
    headers = {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/147.0.0.0 Safari/537.36"
        ),
        "Accept": "*/*",
        "Accept-Language": "en-US,en;q=0.9",
    }
    if referer:
        headers["Referer"] = referer
    if origin:
        headers["Origin"] = origin
    return headers


def make_session() -> requests.Session:
    session = requests.Session()
    session.headers.update(browser_headers())
    return session


def generate_content_hash(
    tmdb_id: str | int | None,
    imdb_id: str | None = None,
    season_id: str | int | None = None,
    episode_id: str | int | None = None,
) -> str:
    parts: list[str] = []
    if tmdb_id:
        parts.append(f"tmdbId:{tmdb_id}")
    if imdb_id:
        parts.append(f"imdbId:{imdb_id}")
    if season_id not in (None, ""):
        parts.append(f"seasonId:{season_id}")
    if episode_id not in (None, ""):
        parts.append(f"episodeId:{episode_id}")
    if not parts:
        raise ValueError("No valid content info for hash generation")
    content = "|".join(parts).encode()
    first = hmac.new(HASH_PRIMARY.encode(), content, hashlib.sha256).hexdigest()
    return hmac.new(HASH_SECONDARY.encode(), first.encode(), hashlib.sha256).hexdigest()


def decrypt_provider_data(data: dict[str, Any]) -> Any:
    encrypted = data.get("encrypted")
    iv_hex = data.get("cin")
    tag_hex = data.get("mao")
    if not (encrypted and iv_hex and tag_hex):
        raise ValueError("Encrypted provider object missing encrypted/cin/mao fields")

    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError as exc:  # pragma: no cover
        raise RuntimeError("cryptography is required to decrypt provider responses") from exc

    key_hex = os.environ.get("ENCRYPTION_KEY", DEFAULT_ENCRYPTION_KEY)
    raw_key = bytes.fromhex(key_hex)
    iv = bytes.fromhex(iv_hex)
    tag = bytes.fromhex(tag_hex)
    ciphertext = bytes.fromhex(encrypted)

    if data.get("salt"):
        salt = bytes.fromhex(str(data["salt"]))
    else:
        salt = hashlib.sha256(iv).digest()[:32]

    use_kdf = not ("version" in data and not (int(data.get("version") or 0) >= 1))
    key = hashlib.pbkdf2_hmac("sha256", key_hex.encode(), salt, 100000, 32) if use_kdf else raw_key

    plaintext = AESGCM(key).decrypt(iv, ciphertext + tag, None)
    text = plaintext.decode("utf-8", errors="replace")
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return text


def maybe_decrypt_provider_response(payload: Any) -> Any:
    if isinstance(payload, dict):
        if payload.get("encrypted") and isinstance(payload.get("data"), dict):
            return decrypt_provider_data(payload["data"])
        if {"encrypted", "cin", "mao"}.issubset(payload.keys()):
            return decrypt_provider_data(payload)
        if isinstance(payload.get("data"), dict) and {"encrypted", "cin", "mao"}.issubset(payload["data"].keys()):
            return decrypt_provider_data(payload["data"])
    return payload


def extract_player_id(input_url: str) -> str | None:
    parsed = urlparse(input_url)
    match = re.search(r"/player/([^/?#]+)", parsed.path)
    if match:
        return unquote(match.group(1))
    qs = parse_qs(parsed.query)
    for key in ("tmdbId", "id"):
        if qs.get(key):
            return qs[key][0]
    if input_url.isdigit():
        return input_url
    return None


def normalize_media_type(value: str | None) -> str:
    if value and value.lower() in {"tv", "series", "show"}:
        return "tv"
    return "movie"


def fetch_json(session: requests.Session, url: str, steps: list[dict[str, Any]], timeout: int = 20) -> Any:
    started = now_ms()
    response = session.get(url, timeout=timeout, allow_redirects=True)
    steps.append(
        {
            "method": "GET",
            "url": url,
            "status": response.status_code,
            "final_url": response.url,
            "elapsed_ms": now_ms() - started,
            "content_type": response.headers.get("content-type", ""),
        }
    )
    response.raise_for_status()
    return response.json()


def fetch_text(session: requests.Session, url: str, steps: list[dict[str, Any]], timeout: int = 20) -> str:
    started = now_ms()
    response = session.get(url, timeout=timeout, allow_redirects=True)
    steps.append(
        {
            "method": "GET",
            "url": url,
            "status": response.status_code,
            "final_url": response.url,
            "elapsed_ms": now_ms() - started,
            "content_type": response.headers.get("content-type", ""),
        }
    )
    response.raise_for_status()
    return response.text


def unwrap_tmdb_payload(payload: Any) -> dict[str, Any]:
    if isinstance(payload, dict):
        for key in ("data", "result", "movie", "tv", "item"):
            if isinstance(payload.get(key), dict):
                return payload[key]
        return payload
    return {}


def parse_year(metadata: dict[str, Any]) -> str:
    for key in ("release_year", "year"):
        if metadata.get(key):
            return str(metadata[key])
    for key in ("release_date", "first_air_date"):
        value = metadata.get(key)
        if value:
            match = re.match(r"(\d{4})", str(value))
            if match:
                return match.group(1)
    return ""


def find_metadata_in_html(html: str) -> dict[str, Any]:
    # Next.js pages often contain useful JSON blobs inside script tags.
    candidates = []
    for match in re.finditer(r"<script[^>]*>(.*?)</script>", html, re.DOTALL | re.IGNORECASE):
        text = match.group(1)
        if "imdb" in text.lower() or "tmdb" in text.lower() or "release_date" in text:
            candidates.append(text)
    joined = "\n".join(candidates)
    metadata: dict[str, Any] = {}
    for key, pattern in {
        "imdb_id": r'"imdb_id"\s*:\s*"([^"]+)"',
        "title": r'"title"\s*:\s*"([^"]+)"',
        "name": r'"name"\s*:\s*"([^"]+)"',
        "release_date": r'"release_date"\s*:\s*"([^"]+)"',
        "first_air_date": r'"first_air_date"\s*:\s*"([^"]+)"',
    }.items():
        found = re.search(pattern, joined)
        if found:
            metadata[key] = found.group(1)
    return metadata


def fetch_metadata(
    session: requests.Session,
    tmdb_id: str,
    media_type: str,
    input_url: str,
    steps: list[dict[str, Any]],
) -> dict[str, Any]:
    request_id = "tvData" if media_type == "tv" else "movieData"
    candidates = [
        f"{BASE_ORIGIN}/api/tmdb?{urlencode({'id': tmdb_id, 'requestID': request_id, 'language': 'en-US'})}",
        f"{BASE_ORIGIN}/api/tmdb?{urlencode({'requestID': request_id, 'id': tmdb_id, 'language': 'en-US'})}",
    ]
    errors: list[str] = []
    for url in candidates:
        try:
            payload = fetch_json(session, url, steps)
            metadata = unwrap_tmdb_payload(payload)
            if metadata:
                return metadata
        except Exception as exc:
            errors.append(f"{url}: {exc}")

    try:
        html = fetch_text(session, input_url, steps)
        metadata = find_metadata_in_html(html)
        if metadata:
            return metadata
    except Exception as exc:
        errors.append(f"{input_url}: {exc}")

    raise RuntimeError("Could not fetch metadata. " + " | ".join(errors[-3:]))


def build_provider_params(
    tmdb_id: str,
    media_type: str,
    metadata: dict[str, Any],
    season: str | None = None,
    episode: str | None = None,
) -> dict[str, str]:
    imdb_id = (
        metadata.get("imdb_id")
        or metadata.get("imdbId")
        or (metadata.get("external_ids") or {}).get("imdb_id")
        or ""
    )
    title = metadata.get("title") or metadata.get("name") or metadata.get("original_title") or metadata.get("original_name") or ""
    params = {
        "type": media_type,
        "tmdbId": str(tmdb_id),
        "imdbId": str(imdb_id),
        "t": str(title),
        "ry": parse_year(metadata),
    }
    if media_type == "tv":
        params["seasonId"] = str(season or 1)
        params["episodeId"] = str(episode or 1)
    params = {key: value for key, value in params.items() if value not in ("", "None")}
    params["secret"] = generate_content_hash(
        params.get("tmdbId"), params.get("imdbId"), params.get("seasonId"), params.get("episodeId")
    )
    params["_gt"] = GT_VALUE
    return params


def fetch_provider(
    session: requests.Session,
    params: dict[str, str],
    steps: list[dict[str, Any]],
    scraper_id: str | None = None,
) -> Any:
    endpoint = "/api/providerv4/scrape" if scraper_id else "/api/providerv4"
    query = dict(params)
    if scraper_id:
        query["scraper"] = scraper_id
    url = f"{BASE_ORIGIN}{endpoint}?{urlencode(query)}"
    session.headers.update(browser_headers(referer=f"{BASE_ORIGIN}/player/{query.get('tmdbId')}", origin=None))
    payload = fetch_json(session, url, steps, timeout=30)
    return maybe_decrypt_provider_response(payload)


def walk_values(value: Any) -> list[Any]:
    out: list[Any] = []
    if isinstance(value, dict):
        for item in value.values():
            out.extend(walk_values(item))
    elif isinstance(value, list):
        for item in value:
            out.extend(walk_values(item))
    else:
        out.append(value)
    return out


def decode_base64_url(value: str) -> str | None:
    try:
        padded = value + "=" * (-len(value) % 4)
        return base64.urlsafe_b64decode(padded.encode()).decode("utf-8", errors="replace")
    except Exception:
        try:
            padded = value + "=" * (-len(value) % 4)
            return base64.b64decode(padded.encode()).decode("utf-8", errors="replace")
        except Exception:
            return None


def decode_proxy_url(url: str) -> dict[str, Any] | None:
    parsed = urlparse(url)
    qs = parse_qs(parsed.query)
    if parsed.netloc.endswith("tcloud.lordflix.club") and qs.get("u"):
        decoded = decode_base64_url(qs["u"][0])
        return {"proxy": "tcloud", "target_url": decoded} if decoded else None
    if "play.cinemaos.workers.dev" in parsed.netloc and qs.get("url"):
        return {"proxy": "cinemaos_worker", "target_url": qs["url"][0], "referer": (qs.get("referer") or [None])[0]}
    if "missourimonster-vyla.hf.space" in parsed.netloc and qs.get("url"):
        info: dict[str, Any] = {"proxy": "hf_proxy", "target_url": qs["url"][0]}
        if qs.get("proxyHeaders"):
            try:
                info["proxy_headers"] = json.loads(qs["proxyHeaders"][0])
            except json.JSONDecodeError:
                info["proxy_headers_raw"] = qs["proxyHeaders"][0]
        return info
    return None


def classify_urls(urls: list[str]) -> dict[str, list[str]]:
    groups = {
        "m3u8": [],
        "mpd": [],
        "mp4": [],
        "iframe_or_embed": [],
        "proxy_urls": [],
        "decoded_proxy_targets": [],
        "other_resources": [],
    }
    for url in urls:
        lower = url.lower()
        if ".m3u8" in lower:
            add_unique(groups["m3u8"], url)
        elif ".mpd" in lower:
            add_unique(groups["mpd"], url)
        elif ".mp4" in lower:
            add_unique(groups["mp4"], url)
        elif any(marker in lower for marker in ("embed", "iframe", "/player/")):
            add_unique(groups["iframe_or_embed"], url)
        else:
            add_unique(groups["other_resources"], url)
        proxy_info = decode_proxy_url(url)
        if proxy_info:
            add_unique(groups["proxy_urls"], url)
            if proxy_info.get("target_url"):
                add_unique(groups["decoded_proxy_targets"], proxy_info["target_url"])
    return groups


def extract_urls_from_any(payload: Any) -> list[str]:
    urls: list[str] = []
    for value in walk_values(payload):
        if isinstance(value, str):
            if value.startswith(("http://", "https://")):
                add_unique(urls, value)
            for found in MEDIA_RE.findall(value):
                add_unique(urls, found)
            for found in IFRAME_RE.findall(value):
                add_unique(urls, found)
    return urls


def source_list(provider_payload: Any) -> dict[str, Any]:
    if isinstance(provider_payload, dict):
        sources = provider_payload.get("sources")
        if isinstance(sources, dict):
            return sources
        if isinstance(sources, list):
            return {str(i): item for i, item in enumerate(sources)}
    return {}


def probe_playlist(session: requests.Session, url: str, referer: str, steps: list[dict[str, Any]]) -> dict[str, Any]:
    result = {"url": url, "ok": False, "media_urls": []}
    try:
        headers = browser_headers(referer=referer, origin=BASE_ORIGIN)
        response = session.get(url, headers=headers, timeout=20, allow_redirects=True)
        steps.append(
            {
                "method": "GET",
                "url": url,
                "status": response.status_code,
                "final_url": response.url,
                "elapsed_ms": None,
                "content_type": response.headers.get("content-type", ""),
                "probe": "playlist",
            }
        )
        result["ok"] = response.ok
        result["status"] = response.status_code
        result["final_url"] = response.url
        text = response.text[:200000]
        result["media_urls"] = extract_urls_from_any(text)
    except Exception as exc:
        result["error"] = str(exc)
    return result


async def browser_observe(input_url: str, timeout_ms: int = 30000) -> dict[str, Any]:
    try:
        from playwright.async_api import async_playwright
    except ImportError:
        return {"status": "unavailable", "error": "playwright is not installed"}

    captured: list[str] = []
    responses: list[dict[str, Any]] = []
    try:
        async with async_playwright() as pw:
            browser = await pw.chromium.launch(headless=True)
            page = await browser.new_page(user_agent=browser_headers()["User-Agent"])

            def on_request(request: Any) -> None:
                url = request.url
                if MEDIA_RE.search(url) or any(x in url for x in ("providerv4", "sub.vdrk", "tcloud", "proxy")):
                    add_unique(captured, url)

            async def on_response(response: Any) -> None:
                url = response.url
                if MEDIA_RE.search(url) or any(x in url for x in ("providerv4", "sub.vdrk", "tcloud", "proxy")):
                    add_unique(captured, url)
                    responses.append({"url": url, "status": response.status})

            page.on("request", on_request)
            page.on("response", lambda response: asyncio.create_task(on_response(response)))
            await page.goto(input_url, wait_until="domcontentloaded", timeout=timeout_ms)
            await page.wait_for_timeout(min(timeout_ms, 15000))
            await browser.close()
        return {"status": "observed", "urls": captured, "responses": responses, "classified": classify_urls(captured)}
    except Exception as exc:
        return {"status": "blocked_or_failed", "error": str(exc)}


def load_capture_hints(capture_dir: Path, tmdb_id: str) -> dict[str, Any]:
    hints: dict[str, Any] = {
        "enabled": True,
        "matched": False,
        "urls": [],
        "classified": {},
        "total_urls_seen": 0,
        "max_urls_returned": MAX_CAPTURE_HINT_URLS,
        "notes": [],
    }
    endpoints_path = capture_dir / "api_endpoints.json"
    media_path = capture_dir / "media_urls.json"
    if not endpoints_path.exists() or not media_path.exists():
        hints["notes"].append("Capture summary files not found.")
        return hints

    endpoints_text = endpoints_path.read_text(encoding="utf-8", errors="ignore")
    if f"/player/{tmdb_id}" not in endpoints_text and f"tmdbId={tmdb_id}" not in endpoints_text:
        hints["notes"].append("Capture data is for a different TMDB/player id; not reusing captured media URLs.")
        return hints

    hints["matched"] = True
    try:
        media = json.loads(media_path.read_text(encoding="utf-8", errors="ignore"))
        for key in ("m3u8_playlists", "mpd_streams", "segments"):
            if isinstance(media.get(key), list):
                for url in media[key]:
                    if isinstance(url, str):
                        hints["total_urls_seen"] += 1
                        if len(hints["urls"]) >= MAX_CAPTURE_HINT_URLS:
                            continue
                        add_unique(hints["urls"], url)
        hints["classified"] = classify_urls(hints["urls"])
        hints["notes"].append("Capture URLs are only reported as hints for the same captured id.")
        if hints["total_urls_seen"] > len(hints["urls"]):
            hints["notes"].append("Capture hint URL list was capped to keep API/CLI responses manageable.")
    except Exception as exc:
        hints["notes"].append(f"Could not parse media_urls.json: {exc}")
    return hints


def resolve(
    input_url: str,
    *,
    media_type: str | None = None,
    season: str | None = None,
    episode: str | None = None,
    include_capture: bool = False,
    use_browser: bool = False,
    probe: bool = False,
    capture_dir: Path | None = None,
) -> dict[str, Any]:
    started = now_ms()
    steps: list[dict[str, Any]] = []
    errors: list[str] = []
    result: dict[str, Any] = {
        "original_input_url": input_url,
        "resolved_redirect_url": None,
        "status": "started",
        "ids": {},
        "tokens_or_hashes": {},
        "metadata": {},
        "source_servers": [],
        "sources": {},
        "iframe_player_urls": [],
        "media_urls": {"m3u8": [], "mpd": [], "mp4": [], "iframe_or_embed": [], "proxy_urls": [], "decoded_proxy_targets": [], "other_resources": []},
        "request_steps": steps,
        "errors": errors,
        "blocked_status": None,
        "notes": [
            "This resolver observes and reproduces normal public browser/API requests only.",
            "It does not solve or bypass CAPTCHA, DRM, login, or anti-bot protections.",
        ],
    }

    tmdb_id = extract_player_id(input_url)
    if not tmdb_id:
        result["status"] = "error"
        errors.append("Could not extract a player/TMDB id from the input URL.")
        return result

    parsed = urlparse(input_url)
    qs = parse_qs(parsed.query)
    media_type = normalize_media_type(media_type or (qs.get("type") or [None])[0])
    season = season or (qs.get("season") or qs.get("seasonId") or [None])[0]
    episode = episode or (qs.get("episode") or qs.get("episodeId") or [None])[0]
    result["ids"] = {"tmdb_id": tmdb_id, "type": media_type, "season": season, "episode": episode}

    session = make_session()
    try:
        metadata = fetch_metadata(session, tmdb_id, media_type, input_url, steps)
        result["metadata"] = {
            "title": metadata.get("title") or metadata.get("name"),
            "imdb_id": metadata.get("imdb_id") or (metadata.get("external_ids") or {}).get("imdb_id"),
            "year": parse_year(metadata),
        }
        provider_params = build_provider_params(tmdb_id, media_type, metadata, season, episode)
        result["tokens_or_hashes"] = {
            "secret": provider_params.get("secret"),
            "_gt": provider_params.get("_gt"),
            "secret_algorithm": "HMAC-SHA256(primary, content-id-string), then HMAC-SHA256(secondary, first-hash)",
        }
        provider_payload = fetch_provider(session, provider_params, steps)
        sources = source_list(provider_payload)

        if not sources:
            aggregate_sources: dict[str, Any] = {}
            aggregate_payloads: list[Any] = []
            for scraper_id, scraper_name in SCRAPERS:
                try:
                    scraper_payload = fetch_provider(session, provider_params, steps, scraper_id=scraper_id)
                    scraper_sources = source_list(scraper_payload)
                    if scraper_sources:
                        aggregate_sources.update(scraper_sources)
                        aggregate_payloads.append({"scraper": scraper_name, "payload": scraper_payload})
                except Exception as exc:
                    errors.append(f"scraper {scraper_name} failed: {exc}")
            sources = aggregate_sources
            provider_payload = {"sources": sources, "scraper_payloads": aggregate_payloads}

        result["sources"] = sources
        result["source_servers"] = [{"name": key, "details": value if isinstance(value, dict) else {}} for key, value in sources.items()]
        urls = extract_urls_from_any(provider_payload)
        classified = classify_urls(urls)
        result["media_urls"] = classified
        result["iframe_player_urls"] = classified["iframe_or_embed"]

        if probe:
            probe_urls = classified["m3u8"][:5] + classified["decoded_proxy_targets"][:5]
            result["playlist_probes"] = [probe_playlist(session, url, BASE_ORIGIN + "/", steps) for url in probe_urls]

        if sources or any(classified.values()):
            result["status"] = "resolved"
        else:
            result["status"] = "no_sources_found"
            result["blocked_status"] = "Raw provider flow returned no playable sources."
    except Exception as exc:
        result["status"] = "raw_failed"
        errors.append(str(exc))
        result["blocked_status"] = "Raw Python flow could not complete. Browser fallback may observe allowed network URLs."

    if include_capture:
        result["capture_hints"] = load_capture_hints(capture_dir or Path.cwd(), tmdb_id)

    if use_browser and result["status"] != "resolved":
        try:
            result["browser_fallback"] = asyncio.run(browser_observe(input_url))
            browser_urls = result["browser_fallback"].get("urls") or []
            merged = extract_urls_from_any(result.get("sources", {})) + list(browser_urls)
            result["media_urls"] = classify_urls(merged)
            if browser_urls and result["status"] != "resolved":
                result["status"] = "browser_observed"
        except Exception as exc:
            result["browser_fallback"] = {"status": "failed", "error": str(exc)}

    result["elapsed_ms"] = now_ms() - started
    result["resolved_redirect_url"] = steps[0].get("final_url") if steps else input_url
    return result


class ResolveHandler(BaseHTTPRequestHandler):
    server_version = "CinemaOSResolver/1.0"

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path not in {"/", "/resolve", "/health"}:
            self.send_json({"error": "not found"}, status=404)
            return
        if parsed.path == "/health":
            self.send_json({"ok": True})
            return
        if parsed.path == "/":
            self.send_json({"ok": True, "resolve": "/resolve?url=" + quote(DEFAULT_TEST_URL, safe="")})
            return

        query = parse_qs(parsed.query)
        input_url = (query.get("url") or [DEFAULT_TEST_URL])[0]
        try:
            payload = resolve(
                input_url,
                media_type=(query.get("type") or [None])[0],
                season=(query.get("season") or [None])[0],
                episode=(query.get("episode") or [None])[0],
                include_capture=(query.get("include_capture") or ["0"])[0] in {"1", "true", "yes"},
                use_browser=(query.get("browser") or ["0"])[0] in {"1", "true", "yes"},
                probe=(query.get("probe") or ["0"])[0] in {"1", "true", "yes"},
                capture_dir=Path.cwd(),
            )
            self.send_json(payload)
        except Exception as exc:
            self.send_json({"status": "error", "error": str(exc), "trace": traceback.format_exc()}, status=500)

    def log_message(self, fmt: str, *args: Any) -> None:
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

    def send_json(self, payload: Any, status: int = 200) -> None:
        body = json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)


def serve(host: str, port: int) -> None:
    httpd = ThreadingHTTPServer((host, port), ResolveHandler)
    print(f"Resolver API listening on http://{host}:{port}")
    print(f"Try: http://{host}:{port}/resolve?url={quote(DEFAULT_TEST_URL, safe='')}")
    httpd.serve_forever()


def main() -> int:
    parser = argparse.ArgumentParser(description="Resolve CinemaOS-style player URLs into discovered media/resource URLs.")
    parser.add_argument("--url", default=DEFAULT_TEST_URL, help="Input player URL or TMDB id")
    parser.add_argument("--type", choices=["movie", "tv"], default=None, help="Media type; default movie")
    parser.add_argument("--season", default=None, help="TV season number")
    parser.add_argument("--episode", default=None, help="TV episode number")
    parser.add_argument("--include-capture", action="store_true", help="Include captured media hints only when the id matches the capture")
    parser.add_argument("--browser", action="store_true", help="Use Playwright observation fallback if raw flow fails")
    parser.add_argument("--probe", action="store_true", help="Fetch a few discovered playlists to extract nested variants")
    parser.add_argument("--serve", action="store_true", help="Start the local /resolve API server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8787)
    args = parser.parse_args()

    if args.serve:
        serve(args.host, args.port)
        return 0

    output = resolve(
        args.url,
        media_type=args.type,
        season=args.season,
        episode=args.episode,
        include_capture=args.include_capture,
        use_browser=args.browser,
        probe=args.probe,
        capture_dir=Path.cwd(),
    )
    print(json.dumps(output, indent=2, ensure_ascii=False))
    return 0 if output.get("status") in {"resolved", "browser_observed", "no_sources_found"} else 2


if __name__ == "__main__":
    raise SystemExit(main())
