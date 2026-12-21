"""Authenticated HTTPS download and parsing of MISP feeds."""

import base64
import csv
import hashlib
import http.client
import io
import ipaddress
import json
import os
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass, field
from pathlib import Path


IP_TYPES = ("ip-src", "ip-dst")
FORMATS = ("text", "csv", "misp-json", "misp-feed", "misp-api")
CHECK_POINT_MAX_IPV4 = 50_000


class FeedError(Exception):
    """An update failure described by a code safe to expose in logs and status."""


def positive_env(name, default, *, maximum=None):
    try:
        value = int(os.getenv(name, str(default)))
    except ValueError:
        raise ValueError(f"{name} must be a positive integer") from None
    if value < 1 or (maximum is not None and value > maximum):
        bounds = f"1–{maximum}" if maximum is not None else "at least 1"
        raise ValueError(f"{name} must be {bounds}")
    return value


def authorization_header():
    mode = os.getenv("MISP_AUTH_MODE", "api-key")
    if mode not in ("api-key", "bearer", "basic"):
        raise ValueError("MISP_AUTH_MODE must be api-key, bearer or basic")
    try:
        secret_file = Path(os.environ["MISP_AUTH_FILE"])
        secret = secret_file.read_text(encoding="utf-8").rstrip("\r\n")
    except (KeyError, OSError, UnicodeError):
        raise ValueError("MISP_AUTH_FILE must point to a readable credential file") from None
    if not secret.strip() or "\r" in secret or "\n" in secret:
        raise ValueError("MISP_AUTH_FILE must contain a single non-empty credential")
    if mode == "basic":
        username = os.getenv("MISP_AUTH_USERNAME", "")
        if not username or any(char in username for char in ":\r\n"):
            raise ValueError("MISP_AUTH_USERNAME must be set for Basic authentication")
        encoded = base64.b64encode(f"{username}:{secret}".encode()).decode("ascii")
        return f"Basic {encoded}"
    if not secret.isascii() or any(not 33 <= ord(char) <= 126 for char in secret):
        raise ValueError("MISP_AUTH_FILE must contain an ASCII token without whitespace")
    if mode == "bearer":
        return f"Bearer {secret}"
    return secret


@dataclass(frozen=True)
class FeedConfig:
    url: str = field(repr=False)
    source_format: str
    authorization: str = field(repr=False)
    ca_file: str | None = None
    verify_tls: bool = True
    csv_value_column: str = "value"
    request_timeout: int = 15
    update_timeout: int = 180
    max_bytes: int = 64 * 1024 * 1024
    max_requests: int = 1000
    max_ipv4: int = CHECK_POINT_MAX_IPV4
    api_page_size: int = 1000

    @classmethod
    def from_env(cls):
        url = os.getenv("MISP_FEED_URL", "")
        try:
            parts = urllib.parse.urlsplit(url)
            if (parts.scheme != "https" or not parts.hostname or parts.username is not None
                    or parts.port == 0 or parts.fragment or any(char.isspace() for char in url)):
                raise ValueError
        except ValueError:
            raise ValueError("MISP_FEED_URL must be an HTTPS URL without user info or a fragment") from None

        source_format = os.getenv("MISP_FEED_FORMAT", "misp-api")
        if source_format not in FORMATS:
            raise ValueError(f"MISP_FEED_FORMAT must be one of {', '.join(FORMATS)}")
        if source_format == "misp-feed" and (
            not parts.path.endswith("/manifest.json") or parts.query
        ):
            raise ValueError("For misp-feed, MISP_FEED_URL must end in /manifest.json without a query")
        if source_format == "misp-api" and not parts.path.rstrip("/").endswith("/attributes/restSearch"):
            raise ValueError("For misp-api, MISP_FEED_URL must point to /attributes/restSearch")

        verify_tls = os.getenv("MISP_TLS_VERIFY", "true").strip().lower()
        if verify_tls not in ("true", "false"):
            raise ValueError("MISP_TLS_VERIFY must be true or false")

        return cls(
            url=url,
            source_format=source_format,
            authorization=authorization_header(),
            ca_file=os.getenv("MISP_CA_FILE") or None,
            verify_tls=verify_tls == "true",
            csv_value_column=os.getenv("MISP_CSV_VALUE_COLUMN", "value"),
            request_timeout=positive_env("MISP_REQUEST_TIMEOUT", 15),
            update_timeout=positive_env("MISP_UPDATE_TIMEOUT", 180),
            max_bytes=positive_env("MISP_MAX_BYTES", 64 * 1024 * 1024),
            max_requests=positive_env("MISP_MAX_REQUESTS", 1000),
            max_ipv4=positive_env("MISP_MAX_IPV4", CHECK_POINT_MAX_IPV4, maximum=CHECK_POINT_MAX_IPV4),
            api_page_size=positive_env("MISP_API_PAGE_SIZE", 1000, maximum=5000),
        )


class RejectRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Download:
    def __init__(self, opener, config):
        self.opener = opener
        self.config = config
        self.deadline = time.monotonic() + config.update_timeout
        self.remaining_bytes = config.max_bytes
        self.remaining_requests = config.max_requests

    def seconds_left(self):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise FeedError("update_timeout")
        return remaining

    def request(self, url, *, json_body=None):
        if not self.remaining_requests:
            raise FeedError("request_limit")
        self.remaining_requests -= 1
        headers = {"Authorization": self.config.authorization, "Accept-Encoding": "identity"}
        data = None
        if json_body is not None:
            data = json.dumps(json_body).encode()
            headers.update({"Content-Type": "application/json", "Accept": "application/json"})
        elif self.config.source_format in ("misp-feed", "misp-json"):
            headers["Accept"] = "application/json"
        request = urllib.request.Request(url, data=data, headers=headers)
        timeout = min(self.config.request_timeout, self.seconds_left())
        try:
            with self.opener.open(request, timeout=timeout) as response:
                if response.status != 200:
                    raise FeedError(f"http_{response.status}")
                return self.read_body(response)
        except urllib.error.HTTPError as error:
            error.close()
            raise FeedError(f"http_{error.code}") from None
        except urllib.error.URLError as error:
            if isinstance(error.reason, ssl.SSLError):
                raise FeedError("tls_error") from None
            if isinstance(error.reason, TimeoutError):
                raise FeedError("request_timeout") from None
            raise FeedError("network_error") from None
        except ssl.SSLError:
            raise FeedError("tls_error") from None
        except TimeoutError:
            raise FeedError("request_timeout") from None
        except (OSError, http.client.HTTPException):
            raise FeedError("incomplete_download") from None

    def read_body(self, response):
        if response.headers.get_content_type() in ("text/html", "application/xhtml+xml"):
            raise FeedError("unexpected_html")
        if response.headers.get("Content-Encoding", "identity").lower() != "identity":
            raise FeedError("unexpected_content_encoding")
        length_header = response.headers.get("Content-Length")
        expected_bytes = None
        if length_header is not None:
            try:
                expected_bytes = int(length_header)
            except ValueError:
                raise FeedError("invalid_content_length") from None
            if expected_bytes < 0:
                raise FeedError("invalid_content_length")
            if expected_bytes > self.remaining_bytes:
                raise FeedError("download_size_limit")

        body = bytearray()
        while True:
            self.seconds_left()
            chunk = response.read1(min(65536, self.remaining_bytes + 1))
            self.seconds_left()
            if not chunk:
                break
            self.remaining_bytes -= len(chunk)
            if self.remaining_bytes < 0:
                raise FeedError("download_size_limit")
            body.extend(chunk)
        if expected_bytes is not None and len(body) != expected_bytes:
            raise FeedError("incomplete_download")
        return bytes(body)


def decode_text(body):
    try:
        return body.decode("utf-8-sig")
    except UnicodeError:
        raise FeedError("invalid_encoding") from None


def decode_json(body):
    try:
        return json.loads(decode_text(body))
    except (ValueError, RecursionError):
        raise FeedError("invalid_json") from None


def csv_values(body, column):
    try:
        reader = csv.DictReader(io.StringIO(decode_text(body), newline=""), strict=True)
        headers = reader.fieldnames or []
        if column not in headers or len(headers) != len(set(headers)):
            raise FeedError("invalid_csv_header")
        for row in reader:
            if None in row or None in row.values():
                raise FeedError("invalid_csv_row")
            if "type" not in row or row["type"] in IP_TYPES:
                yield row[column]
    except csv.Error:
        raise FeedError("invalid_csv_row") from None


def attributes_from(document):
    """Extract attributes from supported MISP response and event wrappers."""
    if isinstance(document, list):
        for event in document:
            if not isinstance(event, dict) or "Event" not in event:
                raise FeedError("invalid_misp_json")
            yield from event_attributes(event["Event"])
        return
    if not isinstance(document, dict):
        raise FeedError("invalid_misp_json")
    if "response" in document:
        document = document["response"]
        if isinstance(document, list):
            yield from attributes_from(document)
            return
        if not isinstance(document, dict):
            raise FeedError("invalid_misp_json")
    if "Event" in document:
        yield from event_attributes(document["Event"])
    elif isinstance(document.get("Attribute"), list):
        yield from document["Attribute"]
    else:
        raise FeedError("invalid_misp_json")


def event_attributes(event):
    if not isinstance(event, dict) or not ({"Attribute", "Object"} & event.keys()):
        raise FeedError("invalid_misp_event")
    if not isinstance(event.get("Attribute", []), list) or not isinstance(event.get("Object", []), list):
        raise FeedError("invalid_misp_event")
    yield from event.get("Attribute", [])
    for obj in event.get("Object", []):
        if not isinstance(obj, dict) or not isinstance(obj.get("Attribute"), list):
            raise FeedError("invalid_misp_event")
        if obj.get("deleted") not in (True, "1", "true"):
            yield from obj["Attribute"]


def attribute_values(attributes):
    for attribute in attributes:
        if not isinstance(attribute, dict) or not isinstance(attribute.get("type"), str):
            raise FeedError("invalid_misp_attribute")
        if attribute.get("deleted") in (True, "1", "true"):
            continue
        if attribute["type"] in IP_TYPES:
            if not isinstance(attribute.get("value"), str):
                raise FeedError("invalid_misp_attribute")
            yield attribute["value"]


def native_values(download, manifest_body):
    manifest = decode_json(manifest_body)
    if not isinstance(manifest, dict):
        raise FeedError("invalid_misp_manifest")
    for event_id, metadata in manifest.items():
        try:
            if str(uuid.UUID(event_id)) != event_id or not isinstance(metadata, dict):
                raise ValueError
        except ValueError:
            raise FeedError("invalid_misp_manifest") from None
    base_url = download.config.url.removesuffix("manifest.json")
    for event_id in manifest:
        document = decode_json(download.request(f"{base_url}{event_id}.json"))
        event = document.get("Event") if isinstance(document, dict) else None
        if not isinstance(event, dict) or event.get("uuid") != event_id:
            raise FeedError("invalid_misp_event")
        yield from attribute_values(event_attributes(event))


def api_values(download):
    config = download.config
    seen_pages = set()
    for page in range(1, config.max_requests + 1):
        body = download.request(config.url, json_body={
            "returnFormat": "json", "type": list(IP_TYPES), "deleted": False,
            "limit": config.api_page_size, "page": page, "order": "Attribute.id ASC",
        })
        document = decode_json(body)
        if isinstance(document, dict) and isinstance(document.get("response"), dict):
            document = document["response"]
        attributes = document.get("Attribute") if isinstance(document, dict) else None
        if not isinstance(attributes, list):
            raise FeedError("invalid_misp_json")
        if not attributes:
            return
        fingerprint = hashlib.sha256(body).digest()
        if fingerprint in seen_pages:
            raise FeedError("repeated_api_page")
        seen_pages.add(fingerprint)
        yield from attribute_values(attributes)
    raise FeedError("request_limit")


def source_values(download):
    source_format = download.config.source_format
    if source_format == "misp-api":
        yield from api_values(download)
        return
    body = download.request(download.config.url)
    if source_format == "misp-feed":
        yield from native_values(download, body)
    elif source_format == "misp-json":
        yield from attribute_values(attributes_from(decode_json(body)))
    elif source_format == "csv":
        yield from csv_values(body, download.config.csv_value_column)
    else:
        body_text = decode_text(body).lstrip()
        if body_text.startswith("<"):
            raise FeedError("unexpected_html")
        for line in body_text.splitlines():
            value = line.strip()
            if value and not value.startswith("#"):
                yield value


@dataclass
class NormalizedFeed:
    addresses: set[ipaddress.IPv4Address] = field(default_factory=set)
    ignored_ipv6: int = 0
    invalid: int = 0
    duplicates: int = 0

    def text(self):
        return "".join(f"{address}\n" for address in sorted(self.addresses))


class FeedSource:
    def __init__(self, config):
        context = ssl.create_default_context()
        if not config.verify_tls:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        elif config.ca_file:
            try:
                context.load_verify_locations(cafile=config.ca_file)
            except (OSError, ssl.SSLError):
                raise ValueError("MISP_CA_FILE must point to a readable CA bundle") from None
        self.config = config
        self.opener = urllib.request.build_opener(
            RejectRedirects(), urllib.request.HTTPSHandler(context=context)
        )

    def fetch(self):
        download = Download(self.opener, self.config)
        result = NormalizedFeed()
        for value in source_values(download):
            value = value.strip()
            try:
                address = ipaddress.ip_address(value)
            except ValueError:
                if "/" in value:
                    try:
                        network = ipaddress.ip_network(value, strict=False)
                    except ValueError:
                        pass
                    else:
                        if network.version == 6:
                            result.ignored_ipv6 += 1
                            continue
                result.invalid += 1
                continue
            if address.version == 6:
                result.ignored_ipv6 += 1
            elif address in result.addresses:
                result.duplicates += 1
            else:
                result.addresses.add(address)
                if len(result.addresses) > self.config.max_ipv4:
                    raise FeedError("checkpoint_address_limit")
        download.seconds_left()
        if not result.addresses:
            raise FeedError("no_ipv4")
        return result
