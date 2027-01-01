#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Scan with kraai and fail when a deployment opened a new path.

Standard library only, and nothing of any CI system: each one wraps this script.

Exit codes: 0 no new path, 1 new paths, 2 it could not be checked. A check that could
not run is never a pass.
"""

import asyncio
import json
import os
import secrets
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

PASSED, NEW_PATHS, NOT_CHECKED = 0, 1, 2
PAGE = 200
ATTEMPTS = 5
MAX_PAGES = 500
LONGEST = timedelta(days=30)
# Whoever is not one of yours: anyone, an account that was not read, other code.
STRANGERS = frozenset({"outsider", "outside_account", "foreign_code"})
EXEMPT = frozenset({"mitigated", "accepted"})
FAIL_ON = ("escalation", "any")

Json = dict[str, object]
Send = Callable[
    [str, str, Mapping[str, str], bytes | None], Awaitable[tuple[int, bytes]]
]
Sleep = Callable[[float], Awaitable[object]]


class NotChecked(Exception):
    """Why it cannot be told whether a path is new."""


@dataclass(frozen=True)
class Settings:
    api_url: str
    org_id: str
    token: str
    fail_on: str
    since: datetime | None
    window: timedelta
    timeout: timedelta
    allow_unread: bool

    def __repr__(self) -> str:
        return f"Settings(api_url={self.api_url!r}, org_id={self.org_id!r})"


def settings_from(env: Mapping[str, str]) -> Settings:
    def read(name: str, default: str = "") -> str:
        return env.get(name, "").strip() or default

    api_url = read("KRAAI_API_URL", "https://api.kraai.dev").rstrip("/")
    if urllib.parse.urlsplit(api_url).scheme != "https":
        raise NotChecked("KRAAI_API_URL has to be an https address")
    token = read("KRAAI_TOKEN")
    if not token:
        raise NotChecked("KRAAI_TOKEN is empty")
    # Anything else would fail in the request, with the token in the error.
    if not (token.isascii() and token.isprintable() and " " not in token):
        raise NotChecked("KRAAI_TOKEN has characters that no token has")
    allow_unread = read("KRAAI_ALLOW_UNREAD", "false")
    if allow_unread not in ("true", "false"):
        raise NotChecked("KRAAI_ALLOW_UNREAD has to be true or false")
    fail_on = read("KRAAI_FAIL_ON", "escalation")
    if fail_on not in FAIL_ON:
        raise NotChecked(f"KRAAI_FAIL_ON has to be one of: {', '.join(FAIL_ON)}")
    try:
        org_id = str(uuid.UUID(read("KRAAI_ORG_ID")))
        since = _time(read("KRAAI_SINCE")) if read("KRAAI_SINCE") else None
        window = timedelta(minutes=int(read("KRAAI_WINDOW_MINUTES", "60")))
        timeout = timedelta(minutes=int(read("KRAAI_TIMEOUT_MINUTES", "30")))
    except (ValueError, OverflowError) as error:
        raise NotChecked(
            "KRAAI_ORG_ID, KRAAI_SINCE or a number of minutes is not valid"
        ) from error
    if not (timedelta(0) <= window <= LONGEST and timedelta(0) < timeout <= LONGEST):
        raise NotChecked("a number of minutes is negative, zero or far too large")
    return Settings(
        api_url, org_id, token, fail_on, since, window, timeout, allow_unread == "true"
    )


def _time(text: str) -> datetime:
    found = datetime.fromisoformat(text)
    if found.tzinfo is None:
        raise ValueError("a time needs its zone")
    return found


def scan_id(now: datetime) -> str:
    """A UUIDv7, which Python has only from 3.14 on."""
    millis = int(now.timestamp() * 1000)
    value = (millis << 80) | secrets.randbits(80)
    value = (value & ~(0xF << 76)) | (0x7 << 76)
    value = (value & ~(0x3 << 62)) | (0x2 << 62)
    return str(uuid.UUID(int=value))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would take the token along to wherever it points."""

    def redirect_request(self, *args: object, **kwargs: object) -> None:
        return None


def _send(
    method: str, url: str, headers: Mapping[str, str], body: bytes | None
) -> tuple[int, bytes]:
    request = urllib.request.Request(
        url, data=body, headers=dict(headers), method=method
    )
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(request, timeout=30) as answer:
            return answer.status, answer.read()
    except urllib.error.HTTPError as error:
        return error.code, error.read()


async def send_over_https(
    method: str, url: str, headers: Mapping[str, str], body: bytes | None
) -> tuple[int, bytes]:
    """The standard library has no client that can be awaited, so a thread waits."""
    return await asyncio.to_thread(_send, method, url, headers, body)


class Api:
    def __init__(self, settings: Settings, send: Send, sleep: Sleep) -> None:
        self._base = f"{settings.api_url}/app/tenants/{settings.org_id}"
        self._headers = {
            "authorization": f"Bearer {settings.token}",
            "content-type": "application/json",
            "user-agent": "kraai-gate",
        }
        self._send = send
        self._sleep = sleep

    async def call(
        self, method: str, path: str, body: Json | None = None
    ) -> tuple[int, Json]:
        """Ask, and try again what can pass. Every request here is safe to repeat."""
        data = None if body is None else json.dumps(body).encode()
        status, answer = 0, b""
        for attempt in range(ATTEMPTS):
            try:
                status, answer = await self._send(
                    method, self._base + path, self._headers, data
                )
            except OSError:
                status, answer = 0, b""
            if status not in (0, 429, 500, 502, 503, 504):
                break
            if attempt + 1 < ATTEMPTS:
                await self._sleep(2**attempt)
        if status == 0:
            raise NotChecked("kraai did not answer")
        try:
            found = json.loads(answer) if answer else None
        except ValueError as error:
            raise NotChecked(f"kraai answered {status} without JSON") from error
        # Starting a scan is answered with `null`.
        if found is None:
            found = {}
        if not isinstance(found, dict):
            raise NotChecked(f"kraai answered {status} with something unexpected")
        return status, found

    async def get(self, path: str) -> Json:
        status, found = await self.call("GET", path)
        if status != 200:
            raise NotChecked(_refusal(status, found))
        return found


def _refusal(status: int, answer: Json) -> str:
    code = _plain(answer.get("code", ""))
    hints = {
        "plan_required": "the CI gate needs the Team plan",
        "not_found": "check the organization id and the token",
        "forbidden": "the agent and the role limit of its token both need Member",
    }
    hint = hints.get(code, "")
    if status == 401:
        hint = "the token is wrong, revoked or expired"
    return f"kraai answered {status} {code}. {hint}".strip()


def _plain(value: object) -> str:
    """Text from outside, made harmless for a log that a CI system reads."""
    # `##[` and `##vso[` are commands too, wherever they stand in a line.
    return "".join(
        one if one.isprintable() and one != "#" else "?" for one in str(value)
    )


async def scan(
    api: Api,
    new_id: str,
    deadline: datetime,
    now: Callable[[], datetime],
    sleep: Sleep,
    say: Callable[[str], None],
) -> Json:
    """Start a scan, after one that already runs, and wait for its end."""
    while True:
        status, answer = await api.call("POST", "/scans", {"id": new_id})
        if status == 202:
            break
        if answer.get("code") != "scan_running":
            raise NotChecked(_refusal(status, answer))
        say("Another scan is running. Waiting for it to end.")
        await _wait(deadline, now, sleep)
    say("Scanning.")
    while True:
        found = (await api.get(f"/scans/{new_id}"))["scan"]
        assert isinstance(found, dict)
        if found["state"] == "done":
            return found
        if found["state"] != "running":
            problem = _plain(found.get("problem") or "an account is missing in it")
            raise NotChecked(f"the scan is {_plain(found['state'])}: {problem}")
        await _wait(deadline, now, sleep)


async def _wait(
    deadline: datetime,
    now: Callable[[], datetime],
    sleep: Sleep,
) -> None:
    if now() >= deadline:
        raise NotChecked("the scan took longer than the timeout")
    await sleep(10)


async def _rows(
    api: Api, path: str, query: str, report_of: str | None = None
) -> AsyncIterator[Json]:
    """Every row, and with `report_of`, only of the report of that scan."""
    for page in range(1, MAX_PAGES + 1):
        found = await api.get(f"{path}?{query}size={PAGE}&page={page}")
        table = found.get("table")
        if not isinstance(table, dict) or found.get("is_outdated"):
            raise NotChecked("the report cannot be read")
        if report_of is not None:
            of = found.get("scan")
            if not isinstance(of, dict) or of.get("id") != report_of:
                raise NotChecked("another scan ended meanwhile. Run the check again")
        for row in table["rows"]:
            yield row
        if page * PAGE >= table["total"]:
            return
    raise NotChecked("there are too many rows to read")


async def scans_since(api: Api, since: datetime, ours: Json) -> dict[str, datetime]:
    """The scans that ended since then, and when each was asked for.

    A change is dated by when its scan was asked for. One that was already running
    during the deployment was asked for before it, and can still have seen it.
    """
    found = {str(ours["id"]): _time(str(ours["requested_at"]))}
    async for row in _rows(api, "/scans", "order=requested_at.desc&"):
        if row["ended_at"] is None:
            continue
        # Only one runs at a time, so all before this one ended earlier still.
        if _time(str(row["ended_at"])) < since:
            break
        found[str(row["id"])] = _time(str(row["requested_at"]))
    return found


async def new_paths(api: Api, since: datetime, ours: Json, fail_on: str) -> list[Json]:
    """The paths that appeared or changed, are still there, and nobody exempted.

    Changed counts, because a path whose review was removed is not a new one.
    """
    counted = await scans_since(api, since, ours)
    oldest = min(counted.values())
    own = str(ours["id"])
    found: dict[str, Json] = {}
    async for row in _rows(api, "/changes", "", own):
        # The newest come first.
        if _time(str(row["scan_started_at"])) < oldest:
            break
        if str(row["scan_id"]) not in counted or row["change"] == "gone":
            continue
        if fail_on == "any" or _is_serious(row):
            found[str(row["path_digest"])] = row
    # Read also with nothing found, so that a newer report is noticed.
    current = {
        str(row["path_digest"])
        async for row in _rows(api, "/paths", "", own)
        if row["acceptance"] not in EXEMPT
    }
    return [row for digest, row in found.items() if digest in current]


def _is_serious(row: Json) -> bool:
    """Ends able to grant access, or lets a stranger do more than read."""
    capabilities = row["capabilities"]
    assert isinstance(capabilities, list)
    stranger = row["principal_kind"] in STRANGERS and set(capabilities) != {"read"}
    return row["escalation"] == "vertical" or stranger


async def run(
    settings: Settings,
    send: Send,
    now: Callable[[], datetime],
    sleep: Sleep,
    say: Callable[[str], None],
) -> int:
    api = Api(settings, send, sleep)
    started = now()
    ours = await scan(
        api, scan_id(started), started + settings.timeout, now, sleep, say
    )
    if ours.get("grade") is None:
        # kraai gives none when something that can hide a path was not read.
        unread = (
            "something that could hide a path was not read. See the report in kraai"
        )
        if not settings.allow_unread:
            raise NotChecked(f"{unread}, or set allow-unread")
        say(f"Warning: {unread}.")
    if ours.get("compared_scan_id") is None:
        raise NotChecked(
            "this is the first report, so there is nothing to compare it with. "
            "The paths in it are what later runs compare against, so look at them "
            "in kraai"
        )
    # By kraai's clock, not the runner's.
    asked = _time(str(ours["requested_at"]))
    if settings.since is not None and settings.since > asked:
        raise NotChecked("since is later than the scan, so nothing would count")
    since = settings.since or asked - settings.window
    found = await new_paths(api, since, ours, settings.fail_on)
    if not found:
        say(f"No new paths since {since.isoformat()}.")
        return PASSED
    say(f"New or changed paths since {since.isoformat()}: {len(found)}")
    for row in found:
        say(
            f"- {_plain(row['change'])}: {_plain(row['principal_name'])} -> "
            f"{_plain(row['account_name'])} ({_plain(row['escalation'])}, "
            f"cause: {_plain(row['cause'])}) path {_plain(row['path_digest'])}"
        )
    return NEW_PATHS


def main() -> int:
    try:
        return asyncio.run(
            run(
                settings_from(os.environ),
                send_over_https,
                lambda: datetime.now(UTC),
                asyncio.sleep,
                lambda line: print(line, flush=True),
            )
        )
    except NotChecked as error:
        print(f"kraai could not check: {error}.", file=sys.stderr)
    except Exception as error:  # noqa: BLE001
        # Exit 1 means new paths, and the words of an error can quote the token.
        print(f"kraai could not check: {type(error).__name__}.", file=sys.stderr)
    return NOT_CHECKED


if __name__ == "__main__":
    sys.exit(main())
