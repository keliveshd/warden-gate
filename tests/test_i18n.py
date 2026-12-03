"""Copy/i18n tests: the server module must carry no user-facing literals."""

from __future__ import annotations

import re
import unittest

import conftest  # noqa: F401
import app as broker
import i18n

CJK = re.compile(r"[\u4e00-\u9fff]")


class LocaleTables(unittest.TestCase):
    def test_zh_and_en_define_the_same_keys(self) -> None:
        self.assertEqual(set(i18n.ZH), set(i18n.EN), "locales drifted apart")

    def test_english_table_is_ascii(self) -> None:
        offenders = {k: v for k, v in i18n.EN.items() if CJK.search(v)}
        self.assertEqual(offenders, {}, "EN copy still contains CJK")

    def test_placeholders_match_between_locales(self) -> None:
        pattern = re.compile(r"\{(\w+)\}")
        for key, zh in i18n.ZH.items():
            self.assertEqual(
                set(pattern.findall(zh)),
                set(pattern.findall(i18n.EN[key])),
                f"placeholder mismatch for {key}",
            )

    def test_unknown_locale_falls_back_to_english(self) -> None:
        table = i18n.load("de")
        self.assertEqual(table["decide.denied"], i18n.EN["decide.denied"])

    def test_chinese_locale_overrides(self) -> None:
        self.assertEqual(i18n.load("zh")["decide.denied"], "已拒绝")


class ServerUsesTheTable(unittest.TestCase):
    def setUp(self) -> None:
        broker.init_db()
        self._original = broker.T

    def tearDown(self) -> None:
        broker.T = self._original

    def test_server_module_has_no_hardcoded_cjk(self) -> None:
        source = (conftest.BROKER / "app.py").read_text(encoding="utf-8")
        hits = [line.strip()[:80] for line in source.splitlines() if CJK.search(line)]
        self.assertEqual(hits, [], "move user-facing copy into i18n.py")

    def test_console_renders_english(self) -> None:
        broker.T = i18n.load("en")
        html = broker.render_ui().decode()
        self.assertIn("collection access approvals", html)
        self.assertIn("reason:", html)
        self.assertFalse(CJK.search(html), "english console leaked CJK")

    def test_console_renders_chinese(self) -> None:
        broker.T = i18n.load("zh")
        html = broker.render_ui().decode()
        self.assertIn("集合访问审批", html)
        self.assertIn("理由：", html)

    def test_push_block_follows_locale(self) -> None:
        broker.T = i18n.load("en")
        block = broker.localize(broker.SW_REGISTER)
        self.assertIn("Enable notifications", block)
        self.assertFalse(CJK.search(block), "english push block leaked CJK")

        broker.T = i18n.load("zh")
        block = broker.localize(broker.SW_REGISTER)
        self.assertIn("开启通知", block)

    def test_service_worker_title_follows_locale(self) -> None:
        broker.T = i18n.load("en")
        self.assertEqual(broker.SW_JS.replace("__PUSH_TITLE__", broker.tr("approve.title")).count("Password access request"), 1)

    def test_decide_messages_follow_locale(self) -> None:
        broker.T = i18n.load("en")
        ok, msg = broker.decide("missing-request", "once")
        self.assertFalse(ok)
        self.assertEqual(msg, "request not found")


if __name__ == "__main__":
    unittest.main()
