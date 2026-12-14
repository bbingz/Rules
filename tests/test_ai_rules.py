import fnmatch
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_rules(name):
    out = []
    for raw in (ROOT / name).read_text(encoding="utf-8").splitlines():
        s = raw.strip()
        if s and not s.startswith("#"):
            out.append(s)
    return out


def matches_host(rule, host):
    parts = rule.split(",", 1)
    if len(parts) != 2:
        return False
    kind, val = parts[0].strip().upper(), parts[1].strip().lower()
    h = host.lower()
    if kind == "DOMAIN":
        return h == val
    if kind == "DOMAIN-SUFFIX":
        return h == val or h.endswith("." + val)
    if kind == "DOMAIN-KEYWORD":
        return val in h
    if kind == "DOMAIN-WILDCARD":
        return fnmatch.fnmatchcase(h, val)
    return False


class AiRulesInventoryTest(unittest.TestCase):
    ALL_LISTS = (
        "claude.list",
        "cursor.list",
        "googleai.list",
        "ibkr.list",
        "metaai.list",
        "openai.list",
        "aigc.list",
        "ai-telemetry-auth.list",
    )

    def test_no_duplicate_rules_and_valid_prefixes(self):
        valid = ("DOMAIN,", "DOMAIN-SUFFIX,", "DOMAIN-KEYWORD,", "DOMAIN-WILDCARD,", "PROCESS-NAME,")
        for fname in self.ALL_LISTS:
            rules = load_rules(fname)
            self.assertTrue(rules, f"{fname} is empty")
            self.assertEqual(len(rules), len(set(rules)), f"{fname} contains duplicates")
            for r in rules:
                self.assertTrue(r.startswith(valid), f"{fname}: invalid rule {r!r}")

    def test_ibkr_excludes_overbroad_s3_and_launchdarkly(self):
        rules = load_rules("ibkr.list")
        self.assertFalse(any(matches_host(r, "s3.amazonaws.com") for r in rules))
        self.assertFalse(any(matches_host(r, "grok-bot-marketplace-public-assets.s3.amazonaws.com") for r in rules))
        self.assertFalse(any(matches_host(r, "launchdarkly.com") for r in rules))
        self.assertTrue(any(matches_host(r, "api3x.firstrade.com") for r in rules))

    def test_metaai_coverage_and_exclusions(self):
        rules = load_rules("metaai.list")
        for must_match in (
            "api.meta.ai",
            "dev.meta.ai",
            "muse.ai",
            "api.llama.com",
            "download.llamameta.net",
            "vibes.ai",
            "ohttp-gateway.atmeta.com",
            "graph.fbpigeon.com",
            "a.s.ecto1usercontent.com",
            "meta-ohttp-config-prod.fastly-edge.com",
            "meta.privacy-gateway.cloudflare.com",
            "o4509963614355457.ingest.us.sentry.io",
        ):
            self.assertTrue(any(matches_host(r, must_match) for r in rules), must_match)
        for must_not_match in ("metamuseai.site", "llama.app", "dit.whatsapp.net", "web.whatsapp.com"):
            self.assertFalse(any(matches_host(r, must_not_match) for r in rules), must_not_match)

    def test_claude_coverage_and_native_cli_process(self):
        rules = load_rules("claude.list")
        for must_match in (
            "api.anthropic.com",
            "claude.ai",
            "claude.app",
            "clau.de",
            "claude.site",
            "claude.design",
            "browser-intake-us5-datadoghq.com",
            "o1158394.ingest.us.sentry.io",
            "mcp-server-gcal-586545259222.us-central1.run.app",
        ):
            self.assertTrue(any(matches_host(r, must_match) for r in rules), must_match)
        self.assertIn("PROCESS-NAME,/Users/*/.local/share/claude/versions/*", rules)
        self.assertFalse(any(matches_host(r, "claude.gg") for r in rules))

    def test_googleai_scoped_updater_does_not_hijack_anthropic_mcp(self):
        rules = load_rules("googleai.list")
        self.assertTrue(
            any(matches_host(r, "antigravity-hub-auto-updater-974169037036.us-central1.run.app") for r in rules)
        )
        self.assertFalse(
            any(matches_host(r, "mcp-server-gcal-586545259222.us-central1.run.app") for r in rules)
        )
        self.assertTrue(any(matches_host(r, "daily-cloudcode-pa.sandbox.googleapis.com") for r in rules))
        self.assertTrue(any(matches_host(r, "aida.googleapis.com") for r in rules))

    def test_aigc_excludes_domestic_cn_ai_and_shared_platforms(self):
        rules = load_rules("aigc.list")
        for protected in (
            "minimaxi.com",
            "minimax.cn",
            "trae.cn",
            "trae-api-cn.mchost.guru",
            "deepseek.com",
            "volcengineapi.com",
            "volces.com",
            "doubao.com",
            "dashscope.aliyuncs.com",
            "copilot.tencent.com",
            "openai.weixin.qq.com",
            "github.com",
            "api.github.com",
            "x.com",
            "s3.amazonaws.com",
        ):
            self.assertFalse(any(matches_host(r, protected) for r in rules), protected)
        for must_match in (
            "grok.x.com",
            "accounts.spacexsi.com",
            "api.githubcopilot.com",
            "trae-api-sg.mchost.guru",
            "api.together.xyz",
            "mcp.tavily.com",
            "grok-bot-marketplace-public-assets.s3.amazonaws.com",
        ):
            self.assertTrue(any(matches_host(r, must_match) for r in rules), must_match)


if __name__ == "__main__":
    unittest.main()
