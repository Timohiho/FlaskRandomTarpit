import json
import logging
import os
import secrets
import time
from datetime import datetime, timezone
from threading import Lock

from flask import (
    Response,
    current_app,
    render_template_string,
    request,
    send_from_directory,
)


class IgnoreTarpitAccessLogs(logging.Filter):
    def __init__(self, ignored_path_parts=None):
        super().__init__()
        self.ignored_path_parts = ignored_path_parts or []

    def filter(self, record):
        message = record.getMessage()
        return not any(path in message for path in self.ignored_path_parts)


class RandomTarpit:
    def __init__(
        self,
        *,
        chunk_size=1024,
        delay_between_chunks=0.25,
        stats_update_interval=5,
        stats_file="scanner_waste_stats.json",
        stats_route="/scanner-stats/<token>",
        stats_token=None,
        stats_enabled=True,
        catch_all_enabled=True,
        favicon_enabled=True,
        serve_missing_static=False,
        static_url_prefix="/static",
        static_folder="static",
        attachment_download=True,
        default_filename="download.bin",
        log_unknown_paths=True,
        suppress_stats_access_log=True,
        suppress_favicon_access_log=True,
    ):
        self.chunk_size = chunk_size
        self.delay_between_chunks = delay_between_chunks
        self.stats_update_interval = stats_update_interval

        self.stats_file = stats_file
        self.stats_route = stats_route
        self.stats_token = stats_token
        self.stats_enabled = stats_enabled

        self.catch_all_enabled = catch_all_enabled
        self.favicon_enabled = favicon_enabled

        self.serve_missing_static = serve_missing_static
        self.static_url_prefix = static_url_prefix.rstrip("/")
        self.static_folder = static_folder

        self.attachment_download = attachment_download
        self.default_filename = default_filename

        self.log_unknown_paths = log_unknown_paths

        self.suppress_stats_access_log = suppress_stats_access_log
        self.suppress_favicon_access_log = suppress_favicon_access_log

        self._stats_lock = Lock()

    def init_app(self, app):
        app.extensions = getattr(app, "extensions", {})
        app.extensions["random_tarpit"] = self

        if self.suppress_stats_access_log or self.suppress_favicon_access_log:
            ignored = []

            if self.suppress_stats_access_log:
                ignored.append(self.stats_route.split("<", 1)[0])

            if self.suppress_favicon_access_log:
                ignored.append("/favicon.ico")

            logging.getLogger("werkzeug").addFilter(
                IgnoreTarpitAccessLogs(ignored)
            )

        if self.favicon_enabled:
            app.add_url_rule(
                "/favicon.ico",
                endpoint="random_tarpit_favicon",
                view_func=self._favicon,
                methods=["GET", "HEAD"],
            )

        if self.stats_enabled:
            app.add_url_rule(
                self.stats_route,
                endpoint="random_tarpit_stats",
                view_func=self._stats_page,
                methods=["GET"],
            )

        if self.serve_missing_static:
            app.add_url_rule(
                f"{self.static_url_prefix}/<path:filename>",
                endpoint="random_tarpit_static",
                view_func=self._static_or_tarpit,
                methods=["GET", "HEAD"],
            )

        if self.catch_all_enabled:
            app.add_url_rule(
                "/<path:unknown_path>",
                endpoint="random_tarpit_catch_all",
                view_func=self._catch_all,
                methods=[
                    "GET",
                    "POST",
                    "PUT",
                    "PATCH",
                    "DELETE",
                    "OPTIONS",
                    "HEAD",
                ],
            )

    def response(self, path=None):
        """
        Return a tarpit response manually from your own route.

        Example:
            @app.route("/some/custom/path")
            def custom():
                return tarpit.response("/some/custom/path")
        """

        path = path or request.path

        ip = self._get_client_ip()
        method = request.method
        user_agent = request.headers.get("User-Agent", "")

        if self.log_unknown_paths:
            current_app.logger.warning(
                "Unknown path hit: ip=%s method=%s path=%s user_agent=%s",
                ip,
                method,
                path,
                user_agent,
            )

        headers = self._build_headers(path)

        if method == "HEAD":
            stream_id = secrets.token_hex(16)

            self._start_stream(
                stream_id=stream_id,
                ip=ip,
                method=method,
                path=path,
                user_agent=user_agent,
            )

            self._finish_stream(
                stream_id=stream_id,
                ip=ip,
                method=method,
                path=path,
                user_agent=user_agent,
            )

            return Response(status=200, headers=headers)

        return Response(
            self._random_byte_stream(ip, method, path, user_agent),
            status=200,
            headers=headers,
            direct_passthrough=True,
        )

    def _catch_all(self, unknown_path):
        return self.response("/" + unknown_path)

    def _favicon(self):
        static_path = os.path.join(current_app.root_path, self.static_folder)
        favicon_file = os.path.join(static_path, "favicon.ico")

        if os.path.isfile(favicon_file):
            return send_from_directory(
                static_path,
                "favicon.ico",
                mimetype="image/vnd.microsoft.icon",
            )

        return Response(status=204)

    def _static_or_tarpit(self, filename):
        static_path = os.path.join(current_app.root_path, self.static_folder)
        requested_file = os.path.join(static_path, filename)

        if os.path.isfile(requested_file):
            return send_from_directory(static_path, filename)

        return self.response(f"{self.static_url_prefix}/{filename}")

    def _stats_page(self, token):
        if not self.stats_token or token != self.stats_token:
            return "Not found", 404

        stats = self._load_stats()

        total_bytes = stats.get("total_bytes_sent", 0)
        total_seconds = stats.get("total_seconds_wasted", 0.0)
        active_streams = stats.get("active_streams", {})

        sorted_ips = sorted(
            stats.get("by_ip", {}).items(),
            key=lambda item: item[1].get("seconds_wasted", 0.0),
            reverse=True,
        )

        sorted_paths = sorted(
            stats.get("by_path", {}).items(),
            key=lambda item: item[1].get("seconds_wasted", 0.0),
            reverse=True,
        )

        sorted_methods = sorted(
            stats.get("by_method", {}).items(),
            key=lambda item: item[1].get("seconds_wasted", 0.0),
            reverse=True,
        )

        recent_hits = list(reversed(stats.get("recent_hits", [])))

        return render_template_string(
            self._stats_template(),
            total_hits=stats.get("total_hits", 0),
            total_completed_streams=stats.get("total_completed_streams", 0),
            active_count=len(active_streams),
            active_streams=active_streams,
            total_bytes_pretty=self._format_bytes(total_bytes),
            total_seconds_pretty=self._format_seconds(total_seconds),
            sorted_ips=sorted_ips,
            sorted_paths=sorted_paths,
            sorted_methods=sorted_methods,
            recent_hits=recent_hits,
            format_bytes=self._format_bytes,
            format_seconds=self._format_seconds,
        )

    def _random_byte_stream(self, ip, method, path, user_agent):
        stream_id = secrets.token_hex(16)

        self._start_stream(
            stream_id=stream_id,
            ip=ip,
            method=method,
            path=path,
            user_agent=user_agent,
        )

        bytes_since_last_update = 0
        seconds_since_last_update = 0.0
        last_update_time = time.time()

        try:
            while True:
                chunk = secrets.token_bytes(self.chunk_size)
                bytes_since_last_update += len(chunk)

                yield chunk

                time.sleep(self.delay_between_chunks)

                now = time.time()
                seconds_since_last_update += now - last_update_time
                last_update_time = now

                if seconds_since_last_update >= self.stats_update_interval:
                    self._update_stream(
                        stream_id=stream_id,
                        ip=ip,
                        method=method,
                        path=path,
                        bytes_delta=bytes_since_last_update,
                        seconds_delta=seconds_since_last_update,
                    )

                    bytes_since_last_update = 0
                    seconds_since_last_update = 0.0

        finally:
            if bytes_since_last_update > 0 or seconds_since_last_update > 0:
                self._update_stream(
                    stream_id=stream_id,
                    ip=ip,
                    method=method,
                    path=path,
                    bytes_delta=bytes_since_last_update,
                    seconds_delta=seconds_since_last_update,
                )

            self._finish_stream(
                stream_id=stream_id,
                ip=ip,
                method=method,
                path=path,
                user_agent=user_agent,
            )

    def _utc_now_iso(self):
        return datetime.now(timezone.utc).isoformat()

    def _create_empty_stats(self):
        return {
            "created_at": self._utc_now_iso(),
            "updated_at": self._utc_now_iso(),

            "total_hits": 0,
            "total_completed_streams": 0,
            "total_bytes_sent": 0,
            "total_seconds_wasted": 0.0,

            "active_streams": {},

            "by_ip": {},
            "by_path": {},
            "by_method": {},

            "recent_hits": [],
        }

    def _load_stats(self):
        if not os.path.exists(self.stats_file):
            return self._create_empty_stats()

        try:
            with open(self.stats_file, "r", encoding="utf-8") as file:
                return json.load(file)
        except Exception:
            return self._create_empty_stats()

    def _save_stats(self, stats):
        stats["updated_at"] = self._utc_now_iso()

        directory = os.path.dirname(os.path.abspath(self.stats_file))
        if directory:
            os.makedirs(directory, exist_ok=True)

        temporary_file = self.stats_file + ".tmp"

        with open(temporary_file, "w", encoding="utf-8") as file:
            json.dump(stats, file, indent=2, sort_keys=True)

        os.replace(temporary_file, self.stats_file)

    def _ensure_bucket(self, parent, key):
        if key not in parent:
            parent[key] = {
                "hits": 0,
                "completed_streams": 0,
                "bytes_sent": 0,
                "seconds_wasted": 0.0,
                "first_seen": self._utc_now_iso(),
                "last_seen": None,
            }

        return parent[key]

    def _start_stream(self, stream_id, ip, method, path, user_agent):
        if not self.stats_enabled:
            return

        with self._stats_lock:
            stats = self._load_stats()

            stats["total_hits"] += 1

            ip_bucket = self._ensure_bucket(stats["by_ip"], ip)
            path_bucket = self._ensure_bucket(stats["by_path"], path)
            method_bucket = self._ensure_bucket(stats["by_method"], method)

            ip_bucket["hits"] += 1
            path_bucket["hits"] += 1
            method_bucket["hits"] += 1

            now = self._utc_now_iso()

            ip_bucket["last_seen"] = now
            path_bucket["last_seen"] = now
            method_bucket["last_seen"] = now

            stats["active_streams"][stream_id] = {
                "started_at": now,
                "last_update": now,
                "ip": ip,
                "method": method,
                "path": path,
                "user_agent": user_agent,
                "bytes_sent": 0,
                "seconds_wasted": 0.0,
            }

            stats["recent_hits"].append({
                "time": now,
                "ip": ip,
                "method": method,
                "path": path,
                "user_agent": user_agent,
                "status": "started",
                "bytes_sent": 0,
                "seconds_wasted": 0.0,
            })

            stats["recent_hits"] = stats["recent_hits"][-100:]

            self._save_stats(stats)

    def _update_stream(self, stream_id, ip, method, path, bytes_delta, seconds_delta):
        if not self.stats_enabled:
            return

        with self._stats_lock:
            stats = self._load_stats()

            stats["total_bytes_sent"] += bytes_delta
            stats["total_seconds_wasted"] += seconds_delta

            ip_bucket = self._ensure_bucket(stats["by_ip"], ip)
            path_bucket = self._ensure_bucket(stats["by_path"], path)
            method_bucket = self._ensure_bucket(stats["by_method"], method)

            now = self._utc_now_iso()

            for bucket in (ip_bucket, path_bucket, method_bucket):
                bucket["bytes_sent"] += bytes_delta
                bucket["seconds_wasted"] += seconds_delta
                bucket["last_seen"] = now

            if stream_id in stats["active_streams"]:
                stats["active_streams"][stream_id]["bytes_sent"] += bytes_delta
                stats["active_streams"][stream_id]["seconds_wasted"] += seconds_delta
                stats["active_streams"][stream_id]["last_update"] = now

            self._save_stats(stats)

    def _finish_stream(self, stream_id, ip, method, path, user_agent):
        if not self.stats_enabled:
            return

        with self._stats_lock:
            stats = self._load_stats()

            active_stream = stats["active_streams"].pop(stream_id, None)

            stats["total_completed_streams"] += 1

            ip_bucket = self._ensure_bucket(stats["by_ip"], ip)
            path_bucket = self._ensure_bucket(stats["by_path"], path)
            method_bucket = self._ensure_bucket(stats["by_method"], method)

            now = self._utc_now_iso()

            for bucket in (ip_bucket, path_bucket, method_bucket):
                bucket["completed_streams"] += 1
                bucket["last_seen"] = now

            if active_stream:
                stats["recent_hits"].append({
                    "time": now,
                    "ip": ip,
                    "method": method,
                    "path": path,
                    "user_agent": user_agent,
                    "status": "finished_or_disconnected",
                    "bytes_sent": active_stream.get("bytes_sent", 0),
                    "seconds_wasted": active_stream.get("seconds_wasted", 0.0),
                })

                stats["recent_hits"] = stats["recent_hits"][-100:]

            self._save_stats(stats)

    def _get_client_ip(self):
        forwarded_for = request.headers.get("X-Forwarded-For")

        if forwarded_for:
            return forwarded_for.split(",")[0].strip()

        real_ip = request.headers.get("X-Real-IP")

        if real_ip:
            return real_ip.strip()

        return request.remote_addr or "unknown"

    def _safe_download_filename(self, path):
        filename = os.path.basename(path.strip("/"))

        if not filename:
            return self.default_filename

        filename = filename.replace('"', "").replace("\\", "")

        return filename or self.default_filename

    def _build_headers(self, path):
        headers = {
            "Content-Type": "application/octet-stream",
            "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
            "X-Content-Type-Options": "nosniff",
        }

        if self.attachment_download:
            filename = self._safe_download_filename(path)
            headers["Content-Disposition"] = f'attachment; filename="{filename}"'

        return headers

    def _format_bytes(self, num_bytes):
        num_bytes = float(num_bytes)

        for unit in ["B", "KB", "MB", "GB", "TB"]:
            if num_bytes < 1024:
                return f"{num_bytes:.2f} {unit}"
            num_bytes /= 1024

        return f"{num_bytes:.2f} PB"

    def _format_seconds(self, seconds):
        seconds = float(seconds)

        if seconds < 60:
            return f"{seconds:.2f} seconds"

        minutes = seconds / 60

        if minutes < 60:
            return f"{minutes:.2f} minutes"

        hours = minutes / 60

        if hours < 24:
            return f"{hours:.2f} hours"

        days = hours / 24

        return f"{days:.2f} days"

    def _stats_template(self):
        return """
        <!doctype html>
        <html>
        <head>
            <title>Scanner Waste Stats</title>
            <meta charset="utf-8">
            <meta http-equiv="refresh" content="5">
            <style>
                body {
                    font-family: Arial, sans-serif;
                    background: #111827;
                    color: #e5e7eb;
                    margin: 0;
                    padding: 24px;
                }

                h1, h2 {
                    margin-top: 0;
                }

                h2 {
                    margin-top: 32px;
                }

                .muted {
                    color: #9ca3af;
                }

                .grid {
                    display: grid;
                    grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
                    gap: 16px;
                    margin-bottom: 24px;
                }

                .card {
                    background: #1f2937;
                    border: 1px solid #374151;
                    border-radius: 12px;
                    padding: 16px;
                    box-shadow: 0 8px 20px rgba(0, 0, 0, 0.2);
                }

                .card .label {
                    color: #9ca3af;
                    font-size: 13px;
                    margin-bottom: 8px;
                }

                .card .value {
                    font-size: 24px;
                    font-weight: bold;
                }

                table {
                    width: 100%;
                    border-collapse: collapse;
                    margin-bottom: 24px;
                    background: #1f2937;
                    border-radius: 12px;
                    overflow: hidden;
                }

                th, td {
                    text-align: left;
                    padding: 10px 12px;
                    border-bottom: 1px solid #374151;
                    vertical-align: top;
                }

                th {
                    background: #374151;
                    color: #f9fafb;
                    position: sticky;
                    top: 0;
                }

                tr:last-child td {
                    border-bottom: none;
                }

                .path {
                    word-break: break-all;
                    font-family: Consolas, monospace;
                }

                .small {
                    font-size: 13px;
                }

                .badge {
                    display: inline-block;
                    padding: 3px 8px;
                    border-radius: 999px;
                    background: #374151;
                    color: #e5e7eb;
                    font-size: 12px;
                }

                .active {
                    background: #065f46;
                }

                .finished {
                    background: #4b5563;
                }

                .section {
                    overflow-x: auto;
                }
            </style>
        </head>
        <body>
            <h1>Scanner Waste Stats</h1>

            <p class="muted">
                Auto-refreshes every 5 seconds. Infinite streams update while the client is still connected.
            </p>

            <div class="grid">
                <div class="card">
                    <div class="label">Total hits</div>
                    <div class="value">{{ total_hits }}</div>
                </div>

                <div class="card">
                    <div class="label">Completed or disconnected streams</div>
                    <div class="value">{{ total_completed_streams }}</div>
                </div>

                <div class="card">
                    <div class="label">Active streams right now</div>
                    <div class="value">{{ active_count }}</div>
                </div>

                <div class="card">
                    <div class="label">Total data sent</div>
                    <div class="value">{{ total_bytes_pretty }}</div>
                </div>

                <div class="card">
                    <div class="label">Total time wasted</div>
                    <div class="value">{{ total_seconds_pretty }}</div>
                </div>
            </div>

            <h2>Active Streams</h2>
            <div class="section">
                <table>
                    <tr>
                        <th>IP</th>
                        <th>Method</th>
                        <th>Path</th>
                        <th>Data sent</th>
                        <th>Time wasted</th>
                        <th>Started</th>
                        <th>User agent</th>
                    </tr>
                    {% for stream_id, stream in active_streams.items() %}
                    <tr>
                        <td>{{ stream.ip }}</td>
                        <td>{{ stream.method }}</td>
                        <td class="path">{{ stream.path }}</td>
                        <td>{{ format_bytes(stream.bytes_sent) }}</td>
                        <td>{{ format_seconds(stream.seconds_wasted) }}</td>
                        <td class="small">{{ stream.started_at }}</td>
                        <td class="small">{{ stream.user_agent }}</td>
                    </tr>
                    {% else %}
                    <tr>
                        <td colspan="7" class="muted">No active scanner streams right now.</td>
                    </tr>
                    {% endfor %}
                </table>
            </div>

            <h2>Top IPs by Time Wasted</h2>
            <div class="section">
                <table>
                    <tr>
                        <th>IP</th>
                        <th>Hits</th>
                        <th>Completed</th>
                        <th>Data sent</th>
                        <th>Time wasted</th>
                        <th>Last seen</th>
                    </tr>
                    {% for ip, item in sorted_ips[:25] %}
                    <tr>
                        <td>{{ ip }}</td>
                        <td>{{ item.hits }}</td>
                        <td>{{ item.completed_streams }}</td>
                        <td>{{ format_bytes(item.bytes_sent) }}</td>
                        <td>{{ format_seconds(item.seconds_wasted) }}</td>
                        <td class="small">{{ item.last_seen }}</td>
                    </tr>
                    {% else %}
                    <tr>
                        <td colspan="6" class="muted">No IP data yet.</td>
                    </tr>
                    {% endfor %}
                </table>
            </div>

            <h2>Top Paths by Time Wasted</h2>
            <div class="section">
                <table>
                    <tr>
                        <th>Path</th>
                        <th>Hits</th>
                        <th>Completed</th>
                        <th>Data sent</th>
                        <th>Time wasted</th>
                        <th>Last seen</th>
                    </tr>
                    {% for path, item in sorted_paths[:25] %}
                    <tr>
                        <td class="path">{{ path }}</td>
                        <td>{{ item.hits }}</td>
                        <td>{{ item.completed_streams }}</td>
                        <td>{{ format_bytes(item.bytes_sent) }}</td>
                        <td>{{ format_seconds(item.seconds_wasted) }}</td>
                        <td class="small">{{ item.last_seen }}</td>
                    </tr>
                    {% else %}
                    <tr>
                        <td colspan="6" class="muted">No path data yet.</td>
                    </tr>
                    {% endfor %}
                </table>
            </div>

            <h2>Methods</h2>
            <div class="section">
                <table>
                    <tr>
                        <th>Method</th>
                        <th>Hits</th>
                        <th>Completed</th>
                        <th>Data sent</th>
                        <th>Time wasted</th>
                        <th>Last seen</th>
                    </tr>
                    {% for method, item in sorted_methods %}
                    <tr>
                        <td>{{ method }}</td>
                        <td>{{ item.hits }}</td>
                        <td>{{ item.completed_streams }}</td>
                        <td>{{ format_bytes(item.bytes_sent) }}</td>
                        <td>{{ format_seconds(item.seconds_wasted) }}</td>
                        <td class="small">{{ item.last_seen }}</td>
                    </tr>
                    {% else %}
                    <tr>
                        <td colspan="6" class="muted">No method data yet.</td>
                    </tr>
                    {% endfor %}
                </table>
            </div>

            <h2>Recent Hits</h2>
            <div class="section">
                <table>
                    <tr>
                        <th>Time</th>
                        <th>Status</th>
                        <th>IP</th>
                        <th>Method</th>
                        <th>Path</th>
                        <th>Data sent</th>
                        <th>Time wasted</th>
                        <th>User agent</th>
                    </tr>
                    {% for hit in recent_hits[:50] %}
                    <tr>
                        <td class="small">{{ hit.time }}</td>
                        <td>
                            {% if hit.status == "started" %}
                                <span class="badge active">started</span>
                            {% else %}
                                <span class="badge finished">{{ hit.status }}</span>
                            {% endif %}
                        </td>
                        <td>{{ hit.ip }}</td>
                        <td>{{ hit.method }}</td>
                        <td class="path">{{ hit.path }}</td>
                        <td>{{ format_bytes(hit.bytes_sent) }}</td>
                        <td>{{ format_seconds(hit.seconds_wasted) }}</td>
                        <td class="small">{{ hit.user_agent }}</td>
                    </tr>
                    {% else %}
                    <tr>
                        <td colspan="8" class="muted">No recent hits yet.</td>
                    </tr>
                    {% endfor %}
                </table>
            </div>
        </body>
        </html>
        """
