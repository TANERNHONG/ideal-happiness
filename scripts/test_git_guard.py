"""The git guard and the name filter, in a throwaway repository with made-up names only.

    .venv/Scripts/python.exe -m unittest discover -s scripts -p "test_*.py" -v
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
import git_guard  # noqa: E402

KEY = "made-up-key"
NAMES = {"stnalpha": "server", "stnbravo": "server", "10.9.8.7": "source_ip", "jdoe.made": "username"}
TEXT = "Login to stnalpha from 10.9.8.7 by jdoe.made.\r\nSTNALPHA again; stnbravo/10.9.8.7 too.\r\nroot and srv stay.\r\n"


class GuardRepo(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="huh-guard-"))
        self.repo = self.tmp / "repo"
        for rel in ("scripts/git_guard.py", "scripts/git_names_filter.py", "pipeline/shared/runlog.py",
                    ".gitattributes", ".gitignore", ".githooks/pre-commit", ".githooks/pre-push"):
            (self.repo / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / rel, self.repo / rel)
        (self.repo / "scripts" / "check.py").write_text("raise SystemExit(0)\n", encoding="utf-8")
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.email", "test@example.invalid")
        self.git("config", "user.name", "Test")
        self.git("config", "core.autocrlf", "true")
        self.git("config", "core.hooksPath", ".githooks")
        self.git("config", "filter.huh-names.process", f'"{Path(sys.executable).as_posix()}" scripts/git_names_filter.py')
        self.git("config", "filter.huh-names.required", "true")
        hashes = {git_guard._digest(KEY, value): kind for value, kind in NAMES.items()}
        (self.repo / ".git" / "identifier_hashes.json").write_text(json.dumps({"key": KEY, "hashes": hashes}), encoding="utf-8")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def git(self, *args, check=True, input=None):
        env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
        return subprocess.run(["git", *args], cwd=self.repo, capture_output=True, text=True, check=check, input=input, env=env)

    def test_names_become_pseudonyms_in_git_and_come_back(self):
        (self.repo / "notes.md").write_bytes(TEXT.encode("utf-8"))
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "notes")
        stored = self.git("show", "HEAD:notes.md").stdout
        for value in ("stnalpha", "STNALPHA", "stnbravo", "10.9.8.7", "jdoe.made"):
            self.assertNotIn(value, stored)
        self.assertIn("srv-01", stored)
        self.assertRegex(stored, r"198\.18\.0\.\d")
        self.assertIn("acct-01", stored)
        self.assertIn("root and srv stay.", stored)
        (self.repo / "notes.md").unlink()
        self.git("checkout", "--", "notes.md")
        self.assertEqual((self.repo / "notes.md").read_bytes(), TEXT.encode("utf-8"))
        self.assertEqual(self.git("status", "--porcelain").stdout, "")

    def test_a_persons_name_and_an_ipv6_address_become_pseudonyms_and_come_back(self):
        path = self.repo / ".git" / "identifier_hashes.json"
        data = json.loads(path.read_text(encoding="utf-8"))
        data["hashes"][git_guard._digest(KEY, "tan wei ming")] = "username"
        data["hashes"][git_guard._digest(KEY, "fd12:3456:789a::5")] = "source_ip"
        data["firsts"] = [git_guard._digest(KEY, "tan")]
        path.write_text(json.dumps(data), encoding="utf-8")
        text = "Report by Tan Wei Ming\r\nfrom fd12:3456:789a::5 at 10:30:00.\r\n"
        (self.repo / "who.md").write_bytes(text.encode("utf-8"))
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "who")
        stored = self.git("show", "HEAD:who.md").stdout
        self.assertNotIn("Tan Wei Ming", stored)
        self.assertNotIn("fd12:3456:789a::5", stored)
        self.assertIn("acct-01", stored)
        self.assertIn("id-01", stored)
        (self.repo / "who.md").unlink()
        self.git("checkout", "--", "who.md")
        self.assertEqual((self.repo / "who.md").read_bytes(), text.encode("utf-8"))

    def test_commit_refuses_data_and_site_lists(self):
        for rel in (
            "triage-console/var/console.sqlite3",
            "pipeline/phase9_llm_triage/site/assets.csv",
            "pipeline/phase9_llm_triage/site/site_context.md",
            "copy/inputs/vendor.json",
            "download.XLSX",
            "cache.pkl",
        ):
            (self.repo / rel).parent.mkdir(parents=True, exist_ok=True)
            (self.repo / rel).write_text("x\n", encoding="utf-8")
            self.git("add", "-A")
            self.assertNotIn(rel, self.git("diff", "--cached", "--name-only").stdout.splitlines())
            self.git("add", "-f", rel)
            result = self.git("commit", "-q", "-m", "data", check=False)
            self.assertNotEqual(result.returncode, 0, rel)
            self.assertIn("Refused", result.stderr)
            self.assertNotIn("x\n", result.stderr)
            self.git("rm", "-q", "--cached", rel)

    def test_push_refuses_ignored_path_even_if_its_blob_has_already_been_checked(self):
        remote = self.tmp / "remote.git"
        subprocess.run(["git", "init", "-q", "--bare", str(remote)], check=True, capture_output=True)
        self.git("remote", "add", "origin", str(remote))
        for rel in ("a.md", "inputs/export.md"):
            (self.repo / rel).parent.mkdir(parents=True, exist_ok=True)
            (self.repo / rel).write_text("made-up test content\n", encoding="utf-8")
        self.git("add", "-A")
        self.git("add", "-f", "inputs/export.md")
        self.git("commit", "-q", "--no-verify", "-m", "force-added input")
        result = self.git("push", "-q", "origin", "main", check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Refused inputs/export.md", result.stderr)

    def test_push_refuses_a_name_that_slipped_past_the_filter(self):
        remote = self.tmp / "remote.git"
        subprocess.run(["git", "init", "-q", "--bare", str(remote)], check=True, capture_output=True)
        self.git("remote", "add", "origin", str(remote))
        self.git("config", "--unset", "filter.huh-names.process")
        self.git("config", "--unset", "filter.huh-names.required")
        (self.repo / "leak.md").write_text("stnalpha\n", encoding="utf-8")
        self.git("add", "-A")
        self.git("commit", "-q", "--no-verify", "-m", "leak")
        result = self.git("push", "-q", "origin", "main", check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Identifier in leak.md", result.stderr)
        self.assertNotIn("stnalpha", result.stderr)

    def test_push_without_the_identifier_list_is_refused(self):
        remote = self.tmp / "remote.git"
        subprocess.run(["git", "init", "-q", "--bare", str(remote)], check=True, capture_output=True)
        self.git("remote", "add", "origin", str(remote))
        (self.repo / "a.md").write_text("hello\n", encoding="utf-8")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "a")
        (self.repo / ".git" / "identifier_hashes.json").unlink()
        result = self.git("push", "-q", "origin", "main", check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("no identifier list", result.stderr)


class Rules(unittest.TestCase):
    def test_refused_paths(self):
        self.assertTrue(git_guard.refused("data/phase1/x.csv"))
        self.assertTrue(git_guard.refused("copy/data-azure-source/cloud.azure.ad.signin/week.csv"))   # Azure downloads anywhere
        self.assertTrue(git_guard.refused("copy/data-azure/cloud.azure.ad.signin/metadata.json"))
        self.assertTrue(git_guard.refused("triage-console/web/node_modules/a/b.js"))
        self.assertTrue(git_guard.refused("whitepaper/figures/review.jpg"))
        self.assertIsNone(git_guard.refused("pipeline/phase9_llm_triage/site/public_holidays.csv"))
        self.assertIsNone(git_guard.refused("triage-console/auth.example.json"))

    def test_common_words_and_short_values_are_not_identifiers(self):
        self.assertFalse(git_guard._keep("root"))
        self.assertFalse(git_guard._keep("abc"))
        self.assertFalse(git_guard._keep("127.0.0.1"))
        self.assertTrue(git_guard._keep("stnalpha"))
        self.assertTrue(git_guard._keep("10.9.8.7"))

    def test_entity_forms_and_internal_subnets(self):
        self.assertEqual(git_guard._values("stnalpha/10.9.8.7"), {"stnalpha/10.9.8.7", "stnalpha", "10.9.8.7"})
        self.assertEqual(git_guard._values("stnalpha.corp.made"), {"stnalpha.corp.made", "stnalpha", "corp", "made"})
        self.assertEqual(git_guard._subnet("10.9.8.7"), "10.9.8")
        self.assertEqual(git_guard._subnet("172.20.1.5"), "172.20.1")
        self.assertIsNone(git_guard._subnet("198.51.100.7"))       # public: its /24 is somebody else's network
        self.assertIsNone(git_guard._subnet("stnalpha"))


class DataValuesFound(unittest.TestCase):
    """What the guard takes from the Azure tables, the Windows export and the event log (made-up values only)."""

    def setUp(self):
        self.found = git_guard.DataValues(words={"generic", "hub"})

    def kinds(self):
        return dict(self.found.values)

    def test_accounts_addresses_and_their_domain(self):
        self.found.take("email", "Wei.Tan@madeup.sg")
        self.found.take("email", "kai_lim_partner.sg#EXT#@tenant.madeup.sg")       # a guest
        values = self.kinds()
        self.assertEqual(values["wei.tan@madeup.sg"], "username")
        self.assertEqual(values["wei.tan"], "username")
        self.assertEqual(values["madeup.sg"], "domain")
        self.assertIn("kai_lim@partner.sg", values)                                 # the guest's own address

    def test_logins_need_more_than_letters_and_builtins_are_left_alone(self):
        for value in ("jtan", "NT AUTHORITY\\SYSTEM", "Window Manager\\DWM-1", "ANONYMOUS LOGON", "svchost.exe",
                      "0xC000006A", "S-1-5-18"):
            self.found.take("account", value)
        self.assertEqual(self.kinds(), {})
        self.found.take("account", "MADEUP\\jtan02")
        self.found.take("account", "HOST07$")
        self.assertEqual(self.kinds(), {"madeup": "domain", "jtan02": "username", "host07": "server"})

    def test_people_are_phrases(self):
        self.found.take("person", "Tan Wei Ming (Contractor)")
        for value in ("Service Desk", "Shannon", "Local System"):
            self.found.take("person", value)
        self.assertEqual(self.found.phrases, {"tan wei ming": "username"})

    def test_addresses_sids_and_ids(self):
        for value in ("10.9.8.7", "8.8.8.8", "2001:db8::5", "fd12:3456:789a:0::5", "10.200.1.2"):
            self.found.take("address", value)
        self.found.take("sid", "S-1-5-21-111-222-333-1001")
        self.found.take("id", "12345678-1234-1234-1234-123456789abc")
        self.found.take("id", "00000000-0000-0000-0000-000000000000")
        values = self.kinds()
        self.assertEqual({v for v, k in values.items() if k == "source_ip"}, {"10.9.8.7", "fd12:3456:789a::5"})
        self.assertEqual(values["10.9.8"], "subnet")
        self.assertEqual(values["s-1-5-21-111-222-333"], "domain")
        self.assertEqual(values["s-1-5-21-111-222-333-1001"], "username")
        self.assertIn("12345678-1234-1234-1234-123456789abc", values)
        self.assertNotIn("00000000-0000-0000-0000-000000000000", values)
        self.assertEqual(self.found.in_made_up_range, 1)                            # warned about, not hashed

    def test_hosts_resources_and_the_sites_clients_asked_for(self):
        for value in ("Generic USB Hub", "\\Device\\HarddiskVolume3", "ws-0042.madeup.sg"):
            self.found.take("host", value)
        self.found.take("resource", "/subscriptions/12345678-1234-1234-1234-123456789abc/resourceGroups/rg-made-01"
                                    "/providers/Microsoft.Network/applicationGateways/agw-made-01")
        self.found.take("org_host", "portal.madeup.sg:443")
        self.found.take("org_host", "anything.elsewhere.net")
        self.found.finish()
        values = self.kinds()
        for value in ("ws-0042.madeup.sg", "ws-0042", "rg-made-01", "agw-made-01", "portal.madeup.sg", "portal"):
            self.assertIn(value, values)
        self.assertNotIn("elsewhere.net", values)
        self.assertFalse({"generic", "usb", "harddiskvolume3", "device"} & set(values))

    def test_columns_are_routed_by_name_and_rule_columns_are_not(self):
        route = git_guard._route
        self.assertEqual(route("signin", "properties_userPrincipalName"), "email")
        self.assertEqual(route("signin", "properties_ipAddress"), "address")
        self.assertEqual(route("signin", "properties_userDisplayName"), "person")
        self.assertEqual(route("box_all_win", "subject_security_id"), "sid")
        self.assertEqual(route("box_all_win", "targetServerName"), "host")
        self.assertEqual(route("cloud.azure.appgateway.firewall_log", "properties__hostname"), "org_host")
        for column in ("properties_appId", "properties_appDisplayName", "url_domain", "sender_mail_from_address",
                       "properties_autonomousSystemNumber", "identifier_1", "location", "properties_resourceId"):
            self.assertIsNone(route("any", column), column)


class Phrases(unittest.TestCase):
    def setUp(self):
        self.ids = git_guard.Identifiers.__new__(git_guard.Identifiers)
        self.ids.ready, self.ids.key, self.ids._seen, self.ids._first_seen = True, KEY, {}, {}
        values = {"tan wei ming": "username", "first_last@madeup.sg": "username", "fd12:3456:789a::5": "source_ip",
                  "s-1-5-21-111-222-333": "domain"}
        self.ids.hashes = {git_guard._digest(KEY, value): kind for value, kind in values.items()}
        self.ids.firsts = {git_guard._digest(KEY, "tan")}

    def found(self, text):
        return [text[s:e] for s, e, _ in self.ids.spans(text)]

    def test_names_addresses_and_sids(self):
        self.assertEqual(self.found("Met Tan Wei Ming today; also TAN, Wei Ming."), ["Tan Wei Ming", "TAN, Wei Ming"])
        self.assertEqual(self.found("mail first_last@madeup.sg now"), ["first_last@madeup.sg"])
        self.assertEqual(self.found("from [fd12:3456:789a:0:0:0:0:5]:443"), ["fd12:3456:789a:0:0:0:0:5"])
        self.assertEqual(self.found("admin S-1-5-21-111-222-333-500 logged on"), ["S-1-5-21-111-222-333-500"])

    def test_ordinary_text_is_left_alone(self):
        for text in ("Tan Wei is here", "Ming Tan Wei", "at 12:30:45 on 00:1a:2b:3c:4d:5e", "a[::2] and std::vector",
                     "S-1-5-18 and S-1-5-21-9-9-9-500"):
            self.assertEqual(self.found(text), [], text)


class Subnets(unittest.TestCase):
    def setUp(self):
        self.ids = git_guard.Identifiers.__new__(git_guard.Identifiers)
        self.ids.ready, self.ids.key, self.ids._seen, self.ids._first_seen, self.ids.firsts = True, KEY, {}, {}, set()
        self.ids.hashes = {git_guard._digest(KEY, "10.9.8"): "subnet", git_guard._digest(KEY, "192.168.0"): "subnet"}

    def kinds(self, text):
        return [(text[s:e], kind) for s, e, kind in self.ids.spans(text)]

    def test_a_site_subnet_written_as_a_range_is_found(self):
        for text in ("from 10.9.8.x on", "net 10.9.8.0/24 here", "hosts 10.9.8.* only", "10.9.8.X"):
            self.assertEqual(self.kinds(text), [("10.9.8", "subnet")], text)

    def test_wider_blocks_versions_and_other_addresses_are_not(self):
        for text in ("private: 192.168.0.0/16 and 10.0.0.0/8", "version 10.9.8 released", "10.9.8.7", "10.9.80.x"):
            self.assertEqual(self.kinds(text), [], text)


if __name__ == "__main__":
    unittest.main()
