"""Publish the last complete MISP update as a Check Point IPv4 Network Feed."""

import logging
import os
import sqlite3
import threading
import time
from contextlib import closing
from pathlib import Path

from flask import Flask, Response, jsonify
from waitress import serve

from misp_feed import FeedConfig, FeedError, FeedSource, positive_env


LOG = logging.getLogger(__name__)


class FeedStore:
    def __init__(self, path):
        self.path = path
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS feed (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    body TEXT,
                    ipv4_count INTEGER NOT NULL DEFAULT 0,
                    last_success_at INTEGER NOT NULL DEFAULT 0,
                    last_attempt_at INTEGER NOT NULL DEFAULT 0,
                    consecutive_errors INTEGER NOT NULL DEFAULT 0,
                    last_error TEXT NOT NULL DEFAULT '',
                    ignored_ipv6 INTEGER NOT NULL DEFAULT 0,
                    invalid INTEGER NOT NULL DEFAULT 0,
                    duplicates INTEGER NOT NULL DEFAULT 0
                )
            """)
            db.execute("INSERT OR IGNORE INTO feed (id) VALUES (1)")

    def snapshot(self):
        with closing(sqlite3.connect(self.path)) as db:
            return db.execute("SELECT body FROM feed WHERE id = 1").fetchone()[0]

    def status(self):
        with closing(sqlite3.connect(self.path)) as db:
            db.row_factory = sqlite3.Row
            row = db.execute("""
                SELECT (body IS NOT NULL) AS has_snapshot, ipv4_count,
                    last_success_at, last_attempt_at, consecutive_errors, last_error,
                    ignored_ipv6, invalid, duplicates
                FROM feed WHERE id = 1
            """).fetchone()
        status = dict(row)
        status["feed_age_seconds"] = (
            max(0, int(time.time()) - status["last_success_at"]) if status["has_snapshot"] else 0
        )
        return status

    def publish(self, result, attempted_at):
        body = result.text()
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("""
                UPDATE feed SET body = ?, ipv4_count = ?, last_success_at = ?,
                    last_attempt_at = ?, consecutive_errors = 0, last_error = '',
                    ignored_ipv6 = ?, invalid = ?, duplicates = ?
                WHERE id = 1
            """, (
                body, len(result.addresses), int(time.time()), attempted_at,
                result.ignored_ipv6, result.invalid, result.duplicates,
            ))

    def record_failure(self, error, attempted_at):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("""
                UPDATE feed SET last_attempt_at = ?, consecutive_errors = consecutive_errors + 1,
                    last_error = ?
                WHERE id = 1
            """, (attempted_at, error))


def refresh_feed(source, store):
    started = time.monotonic()
    attempted_at = int(time.time())
    try:
        result = source.fetch()
        store.publish(result, attempted_at)
    except FeedError as error:
        LOG.warning("misp_update_failed reason=%s duration_seconds=%.2f", error, time.monotonic() - started)
        store.record_failure(str(error), attempted_at)
    else:
        LOG.info(
            "misp_update_ok ipv4=%d ipv6_ignored=%d invalid=%d duplicates=%d duration_seconds=%.2f",
            len(result.addresses), result.ignored_ipv6, result.invalid, result.duplicates,
            time.monotonic() - started,
        )


def poll_feed(source, store, interval):
    while True:
        try:
            refresh_feed(source, store)
        except sqlite3.Error:
            LOG.error("misp_update_failed reason=storage_error")
        time.sleep(interval)


def create_app(store):
    app = Flask(__name__)

    @app.after_request
    def prevent_caching(response):
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.errorhandler(sqlite3.Error)
    def storage_error(_error):
        LOG.error("endpoint_failed reason=storage_error")
        return jsonify(error="storage_error"), 503

    @app.get("/")
    def feed():
        body = store.snapshot()
        if body is None:
            return Response(status=503, mimetype="text/plain")
        return Response(body, mimetype="text/plain")

    @app.get("/health")
    def health():
        store.status()
        return Response("OK\n", mimetype="text/plain")

    @app.get("/status")
    def status():
        return jsonify(store.status())

    return app


def main():
    logging.basicConfig(
        level=os.getenv("LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s [%(levelname)s] %(message)s",
    )
    try:
        config = FeedConfig.from_env()
        source = FeedSource(config)
        interval = positive_env("POLL_INTERVAL", 300)
        port = positive_env("WEB_PORT", 8080, maximum=65535)
        data_dir = Path(os.getenv("DATA_DIR", "/data"))
        store = FeedStore(data_dir / "misp_feed.sqlite3")
    except ValueError as error:
        LOG.error("configuration_error: %s", error)
        return 2
    except (OSError, sqlite3.Error):
        LOG.error("configuration_error: DATA_DIR must be writable")
        return 2

    app = create_app(store)
    if not config.verify_tls:
        LOG.warning("misp_tls_verification_disabled")
    worker = threading.Thread(target=poll_feed, args=(source, store, interval), daemon=True)
    worker.start()
    LOG.info("misp_worker_started format=%s interval_seconds=%s", config.source_format, interval)
    serve(app, host="0.0.0.0", port=port, expose_tracebacks=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
