import os
import sys
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

os.environ.setdefault("SLACK_WEBHOOK_URL", "https://hooks.slack.invalid/test")
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import security_digest_agent as agent  # noqa: E402
from deep_translator.exceptions import TooManyRequests  # noqa: E402


def make_item(uid: str, severity: str = "INFO", title: str = "Some title") -> dict:
    return {
        "uid": uid, "source": "Test", "title": title, "title_ko": "",
        "link": "https://example.com", "severity": severity, "tags": [], "published": "unknown",
    }


class ChunkedTest(unittest.TestCase):
    def test_splits_into_fixed_size_chunks(self):
        self.assertEqual(agent.chunked([1, 2, 3, 4, 5], 2), [[1, 2], [3, 4], [5]])

    def test_empty_list_returns_no_chunks(self):
        self.assertEqual(agent.chunked([], 3), [])

    def test_rejects_non_positive_size(self):
        with self.assertRaises(ValueError):
            agent.chunked([1], 0)


class SendToSlackTest(unittest.TestCase):
    def test_marks_seen_only_after_successful_send(self):
        items = [make_item(f"uid{index}") for index in range(3)]
        seen = set()
        with mock.patch.object(agent, "post_to_slack", return_value=200):
            agent.send_to_slack(items, seen)
        self.assertEqual(seen, {"uid0", "uid1", "uid2"})

    def test_failed_send_leaves_items_unseen(self):
        items = [make_item("uid0")]
        seen = set()
        with mock.patch.object(agent, "post_to_slack", side_effect=OSError("network down")):
            with self.assertRaises(OSError):
                agent.send_to_slack(items, seen)
        self.assertEqual(seen, set())

    def test_partial_failure_keeps_only_sent_chunks(self):
        items = [make_item(f"uid{index}") for index in range(agent.MAX_ITEMS_PER_MESSAGE + 1)]
        seen = set()
        with mock.patch.object(agent, "post_to_slack", side_effect=[200, OSError("fail")]):
            with self.assertRaises(OSError):
                agent.send_to_slack(items, seen)
        self.assertEqual(len(seen), agent.MAX_ITEMS_PER_MESSAGE)

    def test_each_message_stays_within_slack_block_limit(self):
        items = [make_item(f"uid{index}") for index in range(45)]
        sent_blocks = []
        with mock.patch.object(agent, "post_to_slack", side_effect=lambda blocks: sent_blocks.append(blocks) or 200):
            agent.send_to_slack(items, set())
        self.assertEqual(len(sent_blocks), 3)
        self.assertTrue(all(len(blocks) <= 50 for blocks in sent_blocks))


class BuildSlackBlocksTest(unittest.TestCase):
    def test_omits_duplicate_line_when_translation_equals_title(self):
        item = make_item("uid0", title="Same")
        item["title_ko"] = "Same"
        text = agent.build_slack_blocks([item])[2]["text"]["text"]
        self.assertEqual(text.count("Same"), 1)

    def test_includes_korean_title_when_translated(self):
        item = make_item("uid0", title="Hello")
        item["title_ko"] = "안녕"
        text = agent.build_slack_blocks([item])[2]["text"]["text"]
        self.assertIn("안녕", text)


class TranslateTitlesTest(unittest.TestCase):
    def test_fills_title_ko_from_translation(self):
        items = [make_item("uid0", title="Hello")]
        with mock.patch.object(agent, "translate_with_google", return_value=["안녕"]):
            agent.translate_titles(items)
        self.assertEqual(items[0]["title_ko"], "안녕")

    def test_skips_korean_items(self):
        english = make_item("uid0", title="Hello")
        korean = make_item("uid1", title="오라클 취약점")
        korean["lang"] = "ko"
        with mock.patch.object(agent, "translate_with_google", return_value=["안녕"]) as translate:
            agent.translate_titles([english, korean])
        translate.assert_called_once_with(["Hello"])
        self.assertEqual(english["title_ko"], "안녕")
        self.assertEqual(korean["title_ko"], "")

    def test_all_korean_items_make_no_translation_call(self):
        korean = make_item("uid0", title="보안 뉴스")
        korean["lang"] = "ko"
        with mock.patch.object(agent, "translate_with_google") as translate:
            agent.translate_titles([korean])
        translate.assert_not_called()

    def test_google_stops_after_rate_limit_and_keeps_originals(self):
        translator = mock.Mock()
        translator.translate.side_effect = ["하나", TooManyRequests()]
        with mock.patch.object(agent, "GoogleTranslator", return_value=translator):
            result = agent.translate_with_google(["one", "two", "three"])
        self.assertEqual(result, ["하나", "two", "three"])
        self.assertEqual(translator.translate.call_count, 2)


class ParsePublishedTest(unittest.TestCase):
    PARSED_0936 = time.struct_time((2026, 12, 17, 9, 36, 20, 3, 351, 0))

    def test_defaults_to_utc(self):
        result = agent.parse_published({"published_parsed": self.PARSED_0936})
        self.assertEqual(result, datetime(2026, 12, 17, 9, 36, 20, tzinfo=timezone.utc))

    def test_reinterprets_naive_time_as_kst(self):
        result = agent.parse_published({"published_parsed": self.PARSED_0936}, agent.KST)
        self.assertEqual(result, datetime(2026, 12, 17, 0, 36, 20, tzinfo=timezone.utc))

    def test_missing_date_returns_none(self):
        self.assertIsNone(agent.parse_published({}, agent.KST))


class ClassifyKoreanTest(unittest.TestCase):
    def test_korean_rce_is_critical_with_rce_tag(self):
        severity, tags = agent.classify("오라클 DB 인증 없이 원격 코드 실행 가능", "")
        self.assertEqual(severity, "CRITICAL")
        self.assertIn("rce", tags)

    def test_korean_ransomware_is_high(self):
        severity, tags = agent.classify("병원 노린 랜섬웨어 공격", "")
        self.assertEqual(severity, "HIGH")
        self.assertIn("ransomware", tags)

    def test_korean_vulnerability_is_medium(self):
        severity, _ = agent.classify("리눅스 커널 취약점 발견", "")
        self.assertEqual(severity, "MEDIUM")


class FetchNewItemsTest(unittest.TestCase):
    def test_korean_feed_items_carry_lang_and_kst_time(self):
        now_kst = datetime.now(agent.KST).replace(microsecond=0)
        entry = {
            "title": "오라클 DB 원격 코드 실행 취약점",
            "link": "https://www.boannews.com/news/articleView.html?idxno=1",
            "summary": "",
            # feedparser는 시간대 없는 KST 시각을 UTC로 읽어 그대로 struct_time에 담는다
            "published_parsed": now_kst.replace(tzinfo=None).timetuple(),
        }
        feeds = {"보안뉴스": {"url": "https://example.invalid/rss", "lang": "ko", "naive_tz": agent.KST}}
        with mock.patch.object(agent, "FEEDS", feeds), \
             mock.patch.object(agent.feedparser, "parse", return_value=mock.Mock(entries=[entry])):
            items = agent.fetch_new_items(set())
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["lang"], "ko")
        self.assertEqual(items[0]["severity"], "CRITICAL")
        self.assertEqual(datetime.fromisoformat(items[0]["published"]), now_kst)

    def test_korean_item_older_than_lookback_is_skipped(self):
        old_kst = datetime.now(agent.KST) - timedelta(hours=agent.LOOKBACK_HOURS + 1)
        entry = {"title": "오래된 기사", "link": "https://example.invalid/old", "summary": "",
                 "published_parsed": old_kst.replace(tzinfo=None).timetuple()}
        feeds = {"데일리시큐": {"url": "https://example.invalid/rss", "lang": "ko", "naive_tz": agent.KST}}
        with mock.patch.object(agent, "FEEDS", feeds), \
             mock.patch.object(agent.feedparser, "parse", return_value=mock.Mock(entries=[entry])):
            self.assertEqual(agent.fetch_new_items(set()), [])


if __name__ == "__main__":
    unittest.main()
