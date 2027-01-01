import contextlib
import io
import json
import unittest
import uuid
from datetime import UTC, datetime, timedelta
from unittest import mock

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
        "principal_name": "bob\n::error::x ##vso[task.complete]",
        "account_name": "prod",
        "cause": "settings",
        "scan_started_at": at.isoformat(),
        "scan_id": "ours",
        "change": "new",
    }


class Fake:
    """kraai as the script sees it. Scripted answers come before the usual ones."""

    def __init__(self, changes=(), paths=None, scan=None):
        self.changes = list(changes)
        self.paths = paths
        self.earlier = []
        self.report_of = "ours"
        self.scan = {
            "id": "ours",
            "grade": {"letter": "A"},
            "ended_at": NOW.isoformat(),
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
            return 202, b"null"
        if path.startswith("/scans/"):
            return 200, json.dumps({"scan": self.scan}).encode()
        rows = self.changes
        if path.startswith("/scans?"):
            rows = [self.scan, *self.earlier]
        elif path.startswith("/paths"):
            rows = self.paths
            if rows is None:
                rows = [
                    {"path_digest": one["path_digest"], "acceptance": "none"}
                    for one in self.changes
                ]
        page = int(url.rsplit("page=", 1)[1])
        cut = rows[(page - 1) * gate.PAGE : page * gate.PAGE]
        table = {"rows": cut, "total": len(rows)}
        of = {"id": self.report_of}
        return 200, json.dumps({"scan": of, "table": table}).encode()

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

    async def test_changed_paths_count_and_gone_ones_do_not(self):
        changed = {**change(), "change": "changed"}
        self.assertEqual(await Fake([changed]).run(), gate.NEW_PATHS)
        gone = {**change(), "change": "gone"}
        self.assertEqual(await Fake([gone]).run(), gate.PASSED)

    async def test_strangers_are_all_outside_of_what_was_read(self):
        for kind in ("outsider", "outside_account", "foreign_code"):
            row = change(escalation="lateral", kind=kind, caps=["destroy"])
            self.assertEqual(await Fake([row]).run(), gate.NEW_PATHS, kind)

    async def test_a_scan_that_ran_during_the_deployment_counts(self):
        asked = NOW - timedelta(hours=3)
        row = {**change(at=asked), "scan_id": "daily"}
        daily = {
            "id": "daily",
            "requested_at": asked.isoformat(),
            "ended_at": (NOW - timedelta(minutes=5)).isoformat(),
        }
        fake = Fake([row])
        fake.earlier = [daily]
        since = (NOW - timedelta(minutes=10)).isoformat()
        self.assertEqual(await fake.run(KRAAI_SINCE=since), gate.NEW_PATHS)
        fake = Fake([row])
        fake.earlier = [{**daily, "ended_at": asked.isoformat()}]
        self.assertEqual(await fake.run(KRAAI_SINCE=since), gate.PASSED)

    async def test_the_window_counts_from_the_scan(self):
        old = change(at=NOW - timedelta(minutes=61))
        earlier = change(at=NOW - timedelta(minutes=59))

        def fake(row, minutes):
            found = Fake([{**row, "scan_id": "earlier"}])
            at = (NOW - timedelta(minutes=minutes)).isoformat()
            found.earlier = [{"id": "earlier", "requested_at": at, "ended_at": at}]
            return found

        self.assertEqual(await fake(old, 61).run(), gate.PASSED)
        self.assertEqual(await fake(earlier, 59).run(), gate.NEW_PATHS)
        since = (NOW - timedelta(hours=2)).isoformat()
        self.assertEqual(await fake(old, 61).run(KRAAI_SINCE=since), gate.NEW_PATHS)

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
            self.assertNotIn("##", line)


class Failing(unittest.IsolatedAsyncioTestCase):
    async def assert_not_checked(self, fake, words, **env):
        with self.assertRaisesRegex(gate.NotChecked, words) as caught:
            await fake.run(**env)
        self.assertNotIn(TOKEN, str(caught.exception))

    async def test_a_scan_that_did_not_work_is_no_pass(self):
        for state in ("failed", "incomplete"):
            await self.assert_not_checked(Fake(scan={"state": state}), state)

    async def test_something_unread_is_no_pass_unless_allowed(self):
        await self.assert_not_checked(Fake(scan={"grade": None}), "could hide")
        fake = Fake(scan={"grade": None})
        self.assertEqual(await fake.run(KRAAI_ALLOW_UNREAD="true"), gate.PASSED)
        self.assertTrue(any(line.startswith("Warning") for line in fake.said))

    async def test_a_report_of_another_scan_is_no_pass(self):
        fake = Fake()
        fake.report_of = "newer"
        await self.assert_not_checked(fake, "another scan ended")

    async def test_a_time_to_come_is_no_pass(self):
        since = (NOW + timedelta(minutes=2)).isoformat()
        await self.assert_not_checked(Fake(), "later than", KRAAI_SINCE=since)

    def test_a_crash_is_not_taken_for_new_paths(self):
        broken = mock.patch.object(gate, "settings_from", side_effect=KeyError(TOKEN))
        errors = io.StringIO()
        with broken, contextlib.redirect_stderr(errors):
            self.assertEqual(gate.main(), gate.NOT_CHECKED)
        self.assertNotIn(TOKEN, errors.getvalue())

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
            {"KRAAI_TOKEN": "one\ntwo"},
            {"KRAAI_TOKEN": "caf\u00e9"},
            {"KRAAI_WINDOW_MINUTES": "-1"},
            {"KRAAI_WINDOW_MINUTES": "9" * 30},
            {"KRAAI_TIMEOUT_MINUTES": "0"},
            {"KRAAI_ALLOW_UNREAD": "yes"},
        ]:
            with self.subTest(env=env), self.assertRaises(gate.NotChecked):
                gate.settings_from({**ENV, **env})
        self.assertNotIn(TOKEN, repr(gate.settings_from(ENV)))

    def test_ids_are_uuid7(self):
        found = uuid.UUID(gate.scan_id(NOW))
        self.assertEqual((found.version, found.variant), (7, uuid.RFC_4122))


if __name__ == "__main__":
    unittest.main()
