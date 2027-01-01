import json
import unittest
import uuid
from datetime import UTC, datetime, timedelta

import kraai_gate as gate

ORG = str(uuid.uuid4())
TOKEN = "secret-token"
NOW = datetime(2030, 1, 1, 12, tzinfo=UTC)
ENV = {"KRAAI_ORG_ID": ORG, "KRAAI_TOKEN": TOKEN}


def change(digest="a", *, escalation="vertical", kind="user", caps=("grant",), at=NOW):
    return {
        "path_digest": digest,
        "escalation": escalation,
        "principal_kind": kind,
        "capabilities": list(caps),
        "principal_name": "bob\n::error::x",
        "account_name": "prod",
        "cause": "settings",
        "scan_started_at": at.isoformat(),
    }


class Fake:
    """kraai as the script sees it. Scripted answers come before the usual ones."""

    def __init__(self, changes=(), paths=None, scan=None):
        self.changes = list(changes)
        self.paths = paths
        self.scan = {
            "state": "done",
            "compared_scan_id": "x",
            "requested_at": NOW.isoformat(),
            **(scan or {}),
        }
        self.scripted = []
        self.asked = []
        self.clock = NOW
        self.said = []

    async def send(self, method, url, headers, body):
        assert headers["authorization"] == f"Bearer {TOKEN}"
        self.asked.append((method, url))
        if self.scripted:
            answer = self.scripted.pop(0)
            if isinstance(answer, Exception):
                raise answer
            return answer
        path = url.split(ORG)[1]
        if method == "POST":
            return 202, b""
        if path.startswith("/scans/"):
            return 200, json.dumps({"scan": self.scan}).encode()
        rows = self.changes
        if path.startswith("/paths"):
            rows = self.paths
            if rows is None:
                rows = [
                    {"path_digest": one["path_digest"], "acceptance": "none"}
                    for one in self.changes
                ]
        page = int(url.rsplit("page=", 1)[1])
        cut = rows[(page - 1) * gate.PAGE : page * gate.PAGE]
        return 200, json.dumps({"table": {"rows": cut, "total": len(rows)}}).encode()

    async def sleep(self, seconds):
        self.clock += timedelta(seconds=seconds)

    async def run(self, **env):
        return await gate.run(
            gate.settings_from({**ENV, **env}),
            self.send,
            lambda: self.clock,
            self.sleep,
            self.said.append,
        )


class Judging(unittest.IsolatedAsyncioTestCase):
    async def test_nothing_new_passes(self):
        self.assertEqual(await Fake().run(), gate.PASSED)

    async def test_what_fails_by_default(self):
        cases = [
            (change(), gate.NEW_PATHS),
            (change(escalation="lateral", kind="outsider", caps=["change"]), 1),
            (change(escalation="lateral", kind="outsider", caps=["read"]), 0),
            (change(escalation="lateral", caps=["change"]), 0),
        ]
        for row, expected in cases:
            with self.subTest(row=row):
                self.assertEqual(await Fake([row]).run(), expected)
                self.assertEqual(await Fake([row]).run(KRAAI_FAIL_ON="any"), 1)

    async def test_exempted_and_gone_paths_pass(self):
        for paths in ([], [{"path_digest": "a", "acceptance": "mitigated"}]):
            self.assertEqual(await Fake([change()], paths).run(), gate.PASSED)
        held = [{"path_digest": "a", "acceptance": "expired"}]
        self.assertEqual(await Fake([change()], held).run(), gate.NEW_PATHS)

    async def test_the_window_counts_from_the_scan(self):
        old = change(at=NOW - timedelta(minutes=61))
        earlier = change(at=NOW - timedelta(minutes=59))
        self.assertEqual(await Fake([old]).run(), gate.PASSED)
        self.assertEqual(await Fake([earlier]).run(), gate.NEW_PATHS)
        since = (NOW - timedelta(hours=2)).isoformat()
        self.assertEqual(await Fake([old]).run(KRAAI_SINCE=since), gate.NEW_PATHS)

    async def test_reads_every_page(self):
        rows = [change(str(n), escalation="lateral") for n in range(gate.PAGE)]
        rows.append(change("last"))
        self.assertEqual(await Fake(rows).run(), gate.NEW_PATHS)

    async def test_text_from_the_cloud_cannot_command_the_runner(self):
        fake = Fake([change()])
        await fake.run()
        for line in fake.said:
            self.assertNotIn("\n", line)
            self.assertFalse(line.lstrip().startswith("::"))


class Failing(unittest.IsolatedAsyncioTestCase):
    async def assert_not_checked(self, fake, words, **env):
        with self.assertRaisesRegex(gate.NotChecked, words) as caught:
            await fake.run(**env)
        self.assertNotIn(TOKEN, str(caught.exception))

    async def test_a_scan_that_did_not_work_is_no_pass(self):
        for state in ("failed", "incomplete"):
            await self.assert_not_checked(Fake(scan={"state": state}), state)

    async def test_a_first_report_is_no_pass(self):
        await self.assert_not_checked(
            Fake(scan={"compared_scan_id": None}), "first report"
        )

    async def test_a_scan_without_an_end_times_out(self):
        await self.assert_not_checked(
            Fake(scan={"state": "running"}), "timeout", KRAAI_TIMEOUT_MINUTES="1"
        )

    async def test_waits_for_a_scan_that_already_runs(self):
        fake = Fake()
        fake.scripted = [(409, b'{"code": "scan_running"}')]
        self.assertEqual(await fake.run(), gate.PASSED)
        posts = [url for method, url in fake.asked if method == "POST"]
        self.assertEqual(len(posts), 2)

    async def test_tries_again_what_can_pass(self):
        fake = Fake()
        fake.scripted = [(429, b""), OSError("dropped"), (503, b"{}")]
        self.assertEqual(await fake.run(), gate.PASSED)

    async def test_gives_up(self):
        fake = Fake()
        fake.scripted = [OSError("down")] * gate.ATTEMPTS
        await self.assert_not_checked(fake, "did not answer")

    async def test_refusals_and_nonsense(self):
        for answer, words in [
            ((403, b'{"code": "plan_required"}'), "Team plan"),
            ((404, b'{"code": "not_found"}'), "organization id"),
            ((302, b""), "302"),
            ((200, b"<html>"), "without JSON"),
            ((200, b"[]"), "unexpected"),
        ]:
            fake = Fake()
            fake.scripted = [answer]
            with self.subTest(answer=answer):
                await self.assert_not_checked(fake, words)

    def test_settings(self):
        for env in [
            {"KRAAI_API_URL": "http://api.kraai.dev"},
            {"KRAAI_TOKEN": " "},
            {"KRAAI_ORG_ID": "../x"},
            {"KRAAI_FAIL_ON": "never"},
            {"KRAAI_SINCE": "2030-01-01T00:00:00"},
        ]:
            with self.subTest(env=env), self.assertRaises(gate.NotChecked):
                gate.settings_from({**ENV, **env})
        self.assertNotIn(TOKEN, repr(gate.settings_from(ENV)))

    def test_ids_are_uuid7(self):
        found = uuid.UUID(gate.scan_id(NOW))
        self.assertEqual((found.version, found.variant), (7, uuid.RFC_4122))


if __name__ == "__main__":
    unittest.main()
