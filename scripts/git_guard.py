"""Keeps logs, derived data, site lists and real identifiers out of git (the hooks in .githooks call it).

    python scripts/git_guard.py setup         once per clone: the hooks, the name filter and the identifier list
    python scripts/git_guard.py identifiers   hashes every server, address and account in Phase 4h's entity lists
                                              (data/phase4_detection/<source>/profiles/profiles.sqlite), every
                                              server, agent and address in Phase 1's tables, each internal /24, the
                                              log archives' file and folder names, and the accounts, people,
                                              addresses, IDs, devices and domains in the Azure tables, the Windows
                                              export, the event log and the site lists into .git/identifier_hashes.json
    python scripts/git_guard.py scan          the identifier check over every file git would hold now
    python scripts/git_guard.py pre-commit    staged files: refused paths, then identifiers (when the list exists)
    python scripts/git_guard.py pre-push      every file in the commits being pushed, then scripts/check.py; refuses
                                              without the identifier list

Real names never reach git: the name filter (.gitattributes, scripts/git_names_filter.py) turns each one into a
stable pseudonym (srv-07, acct-03, an address in 198.18.0.0/15) as a file enters git and back as git writes it out,
from .git/identifier_key.json. Nothing in .git/ is ever pushed. A refusal names the file, the line and the kind of
identifier, never the name or address itself.
"""
from __future__ import annotations

import argparse
import fnmatch
import hashlib
import ipaddress
import json
import re
import secrets
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "pipeline" / "shared"))
import runlog  # noqa: E402  console output: pipeline/STYLE_GUIDE.md

LOGGER = runlog.LOGGER
SOURCES = ("auth", "ossec", "pf", "ipf")
MAX_BYTES = 5_000_000
ZERO = "0" * 40

# Paths that never go into git, whatever .gitignore says (git add -f included): (pattern, reason)
REFUSED = [
    ("data/*", "log data"), ("*data-azure/*", "log data"), ("*data-azure-source/*", "log data"),
    ("runtime/*", "frozen runtime with data"), ("outdated/*", "old data"),
    ("triage-console/var/*", "console store, caches and reports"), ("versions/*", "release archives"),
    ("*.sqlite", "database"), ("*.sqlite3", "database"), ("*.db", "database"), ("*.pkl", "pickle"),
    ("*.npz", "array cache"), ("*.parquet", "table cache"), ("*.joblib", "model"), ("*.pyc", "compiled Python"),
    ("*/node_modules/*", "installed packages"), ("triage-console/web/dist/*", "web build"),
    ("pipeline/phase9_llm_triage/site/*.csv", "site list"), ("HYPOTHESIS_REGISTER.md", "site findings"),
    ("PRESENTATION_PREP.md", "site findings"), ("whitepaper/figures/*", "console screenshot"),
    ("*.env", "secrets"), (".env", "secrets"), ("*/auth.json", "SSO settings"), ("auth.json", "SSO settings"),
    ("*.pem", "key"), ("*.key", "key"), ("*id_rsa*", "key"),
]
ALLOWED = ["pipeline/phase9_llm_triage/site/public_holidays.csv"]

IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
# Not identifiers: system accounts, the names attackers try, and anything this short
COMMON = set("""
    root admin administrator user users guest test tester testing demo oracle postgres mysql mongodb redis ftp ftpuser
    sftp ssh sshd nobody daemon bin sys adm uucp nuucp listen smmsp webservd gdm noaccess nobody4 operator support
    ubuntu centos debian pi git deploy jenkins nagios hadoop tomcat apache www www-data backup service default info
    mail email server host local localhost unknown none null true false system console manager monitor
""".split())
SKIP_IPS = {"0.0.0.0", "255.255.255.255", "127.0.0.1"}


FILTER = "huh-names"
TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._@-]*[A-Za-z0-9]|[A-Za-z0-9]")
SUBNET_TOKEN = re.compile(r"(\d{1,3}\.\d{1,3}\.\d{1,3})(\.(?:x|X|0))?")
GUID = re.compile(r"(?<![0-9A-Fa-f-])[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}(?![0-9A-Fa-f-])")
HEX40 = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{40}(?![0-9A-Fa-f])")          # Defender's device IDs
SID = re.compile(r"(?<![\w-])(S-1-5-21-\d+-\d+-\d+)(-\d+)?(?![\w-])", re.I)    # an AD domain's SID, then the RID
EMAIL = re.compile(r"(?<![\w.'+-])[A-Za-z0-9][\w.'+-]*@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
IPV6 = re.compile(r"(?<![0-9A-Za-z:._-])(?=[0-9A-Fa-f:]*:[0-9A-Fa-f]*:)[0-9A-Fa-f:]{2,39}(?:\.\d{1,3}){0,3}(?![0-9A-Za-z:_-])")
PHRASE_GAP = re.compile(r"[\s,'’.]{1,3}")                              # between the words of a name: "Tan, Wei"
PSEUDONYM = re.compile(r"\b(?:srv|acct|id)-\d{2,}\b|(?<![\d.])198\.1[89]\.\d{1,3}\.\d{1,3}(?![\d.])")


def git_path(name: str) -> Path:
    found = Path(subprocess.run(["git", "rev-parse", "--git-path", name], cwd=ROOT,
                                capture_output=True, text=True, check=True).stdout.strip())
    return found if found.is_absolute() else (ROOT / found).resolve()


def hash_file():
    return git_path("identifier_hashes.json")


def git(*args, binary=False):
    out = subprocess.run(["git", *args], cwd=ROOT, capture_output=True, check=True).stdout
    return out if binary else out.decode("utf-8", "replace")


def refused(path: str):
    """Why this path may not be committed, or None."""
    if path in ALLOWED:
        return None
    name = path.rsplit("/", 1)[-1]
    for pattern, reason in REFUSED:
        if fnmatch.fnmatch(path, pattern) or ("/" not in pattern and fnmatch.fnmatch(name, pattern)):
            return reason
    return None


# --- the identifier list ---------------------------------------------------------------------------------------


def _digest(key: str, value: str) -> str:
    return hashlib.sha256(f"{key}\0{value.lower()}".encode("utf-8")).hexdigest()[:32]


def _keep(value: str) -> bool:
    value = value.strip()
    if IPV4.fullmatch(value):
        return value not in SKIP_IPS and not value.startswith(("127.", "255."))
    return len(value) >= 4 and value.lower() not in COMMON and not value.isdigit()


def vocabulary() -> set[str]:
    """Words the code uses as names (Python and TypeScript, outside strings and comments), in parts: an account
    or server that shares a name with the code's own vocabulary (agent, syscheck, manager) is a word, not a secret."""
    import io
    import tokenize
    words: set[str] = set()

    def add(name):
        words.add(name.lower())
        words.update(p.lower() for p in re.split(r"_|(?<=[a-z])(?=[A-Z])", name) if p)

    others = set(git("ls-files", "--others", "--exclude-standard", "-z").split("\0"))
    for path in sorted(set(git("ls-files", "-z").split("\0")) | others):
        file = ROOT / path
        if path.endswith("attack_enterprise.json") and file.is_file():     # MITRE's public text is vocabulary too
            words.update(w.lower() for w in re.findall(r"[A-Za-z][A-Za-z0-9-]+", file.read_text(encoding="utf-8")))
        elif path.endswith(".py") and file.is_file() and not refused(path):
            try:
                for token in tokenize.generate_tokens(io.StringIO(file.read_text(encoding="utf-8")).readline):
                    if token.type == tokenize.NAME:
                        add(token.string)
            except (tokenize.TokenError, SyntaxError, UnicodeDecodeError):
                continue
        elif path.endswith(".ts") and file.is_file() and not refused(path):
            code = re.sub(r"//[^\n]*|/\*.*?\*/|\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`", " ",
                          file.read_text(encoding="utf-8", errors="replace"), flags=re.S)
            for name in re.findall(r"[A-Za-z_$][\w$]*", code):
                add(name)
    return words


ARCHIVE_DATE = re.compile(r"^\d{4}-\d{2}\s*")
LOG_FOLDERS = {"authlog", "pflog", "ipflog", "ossec", "ossec_logs", "osseclogs", "ossec_log", "osseclog"}


def archive_hosts(data: Path) -> set[str]:
    """Server names from the log archives' file names (pflog_<server>.txt): the names only, no file is read."""
    return archive_names(data)[0]


def archive_names(data: Path) -> tuple[set[str], set[str]]:
    """(servers, site words): servers from the members' file names (pflog_<server>.txt), and the words of the
    archives' and folders' names ('2025-11 <site>.zip', '<site>/pflog/...'), which name the site. No file is read."""
    import zipfile
    from sources import member_host
    hosts, site = set(), set()
    for archive in sorted((data / "phase0_raw" / "archives").glob("*.zip")):
        names = [archive.stem]
        try:
            with zipfile.ZipFile(archive) as handle:
                for member in handle.namelist():
                    found = member_host(member)
                    if found:
                        hosts.add(found[1])
                    names += member.replace("\\", "/").split("/")[:-1]
        except (OSError, zipfile.BadZipFile):
            LOGGER.warning(f"Unreadable archive skipped: {archive.name}")
        for name in names:
            name = ARCHIVE_DATE.sub("", name).strip()
            if name.lower() not in LOG_FOLDERS:
                site.update(re.split(r"[\s_.-]+", name))
    return hosts, {word for word in site if word}


# Phase 1 columns that name a server or an address (OSSEC writes agent names as agent/address)
PHASE1_COLUMNS = {"source_ip": "source_ip", "destination_ip": "destination_ip", "allowlisted_ip": "source_ip",
                  "hostname": "server", "host_id": "server", "destination_hostname": "server", "agent_name": "server",
                  "allowlisted_hostname": "server"}


def phase1_entities(data: Path, source: str) -> list[tuple[str, str]]:
    """(kind, value) for every address and server in a source's Phase 1 files: a source without Phase 4h, and the
    servers and agents Phase 4h does not list."""
    import table_io      # Phase 1's monthly tables may be Parquet (pipeline/shared/table_io.py)
    found: set[tuple[str, str]] = set()
    prefix = {"auth": "authlog", "ossec": "ossec", "pf": "pflog", "ipf": "ipflog"}[source]
    folder = data / "phase1_classify" / source
    paths = table_io.glob(folder, f"classified_{prefix}_events_*.csv") or table_io.glob(folder, f"{prefix}_events_*.csv")
    for path in paths:
        for chunk in table_io.read_csv(path, usecols=lambda c: c in PHASE1_COLUMNS, dtype=str, keep_default_na=False,
                                       chunksize=1_000_000):
            for column in chunk.columns:
                found.update((PHASE1_COLUMNS[column], value) for value in chunk[column].unique() if value)
    return sorted(found)


def _values(entity: str) -> set[str]:
    """The forms an entity is written in: whole, each side of agent/address, and each label of host.domain."""
    entity = str(entity).strip()
    parts = entity.split("/")
    values = {entity, *parts}
    for part in parts:
        if not IPV4.fullmatch(part.strip()):
            values.update(part.split("."))
    return {value.strip() for value in values if value.strip()}


def _subnet(value: str):
    """The /24 of an internal address ('10.1.2' for 10.1.2.3), else None."""
    if IPV4.fullmatch(value):
        parts = [int(p) for p in value.split(".")]
        if parts[0] == 10 or (parts[0] == 172 and 16 <= parts[1] <= 31) or parts[:2] == [192, 168]:
            return value.rsplit(".", 1)[0]
    return None


# --- identifiers in the other data: Azure, the Windows export, the event log and the site lists -------------------
# Only values that name somebody or something at the site are hashed. What the processing rules refer to (app IDs and
# names, URLs and the sites they visit, ASNs, event codes, the event log's equipment codes) is left alone, and so are
# built-in Windows accounts, ordinary words and the repository's made-up ranges.

NOT_DATA_NETS = [ipaddress.ip_network(net) for net in (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32",    # documentation: made-up examples
    "198.18.0.0/15",                                                        # the name filter's pseudonyms
    "10.200.0.0/16",                                                        # made-up internal addresses in the docs
    "169.254.0.0/16")]                                                      # link-local, e.g. the cloud metadata address
PUBLIC_RESOLVERS = {"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112", "208.67.222.222",
                    "208.67.220.220", "4.2.2.2", "2001:4860:4860::8888", "2001:4860:4860::8844", "2606:4700:4700::1111",
                    "2606:4700:4700::1001"}
WELL_KNOWN_GUIDS = {"00000000-0000-0000-0000-000000000000",
                    "f8cdef31-a31e-4b4a-93e4-5f571e91255a",     # Microsoft's own tenants, in every tenant's sign-ins
                    "72f988bf-86f1-41af-91ab-2d7cd011db47", "9188040d-6c67-4c5b-b112-36a304b66dad"}
PUBLIC_DOMAINS = {"gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com", "yahoo.com",
                  "icloud.com", "me.com", "microsoft.com", "onmicrosoft.com", "google.com", "apple.com", "amazon.com"}
SUFFIX_LABELS = {"com", "net", "org", "gov", "edu", "mil", "int", "co", "ac", "sg", "my", "uk", "au", "in", "io",
                 "local", "lan", "internal", "localdomain", "test", "example", "invalid", "localhost"}
WINDOWS_BUILTIN = {
    "system", "localsystem", "local service", "localservice", "network service", "networkservice", "anonymous logon",
    "anonymous", "nt authority", "authority", "builtin", "nt service", "window manager", "font driver host",
    "workgroup", "defaultaccount", "wdagutilityaccount", "krbtgt", "iusr", "everyone", "authenticated users",
    "domain admins", "domain users", "domain computers", "domain controllers", "enterprise admins", "schema admins",
    "administrators", "guests", "remote desktop users", "backup operators", "account operators", "server operators",
    "print operators", "n/a", "security", "microsoft", "windows"}
BUILTIN_NAME = re.compile(r"^(?:dwm|umfd)-\d+$|^s-1-\d|^0x[0-9a-f]+$")   # session accounts (DWM-1), SIDs, status codes
FILE_NAME = re.compile(r"(?i)\.(?:exe|dll|sys|msc|cpl|bat|cmd|ps1|psm1|vbs|jse?|wsf|hta|scr|msi|lnk|tmp|log|txt|ini|inf"
                       r"|cab|drv|ocx|py|sh)$")                     # a program or file that the data names in a field
# The processing rules: their words are how the data is read, not data (the event log's code lists, the reference
# tables, the source rules' settings, the Sigma rules)
RULE_FILES = ("pipeline/source_rules/rule_settings.json", "pipeline/source_rules/*.csv", "pipeline/phase1_classify/*.csv",
              "pipeline/phase1_classify/event_log_parser.py", "pipeline/phase1_classify/event_log_devices.py",
              "triage-console/service/sigma_rules/*.yml")
NOT_PEOPLE = {
    "microsoft", "azure", "office", "windows", "teams", "exchange", "sharepoint", "outlook", "onedrive", "intune",
    "defender", "graph", "service", "services", "account", "accounts", "admin", "administrator", "test", "testing",
    "sync", "room", "meeting", "desk", "team", "support", "system", "mailbox", "shared", "noreply", "scanner",
    "printer", "conference", "helpdesk", "app", "application", "bot", "api", "portal", "group", "user", "guest",
    "temp", "training", "vendor", "kiosk", "generic", "common", "default", "operator", "monitor"}


def common_words() -> set[str]:
    """Ordinary words (the console's word list): a name that is also one of them would rewrite ordinary text."""
    path = ROOT / "triage-console" / "service" / "random_words.txt"
    if not path.is_file():
        return set()
    return {word.lower() for word in re.findall(r"[A-Za-z][A-Za-z'-]*", path.read_text(encoding="utf-8"))}


def rule_words() -> set[str]:
    """Every token of the processing rules (RULE_FILES): left alone, as the rules are."""
    words: set[str] = set()
    for pattern in RULE_FILES:
        for path in ROOT.glob(pattern):
            words.update(token.lower() for token in TOKEN.findall(path.read_text(encoding="utf-8", errors="replace")))
    return words


def _name_ok(value: str, words: set[str]) -> bool:
    """A name that can be found in text (one token) and is not a word, a built-in account, a SID, a status code, a
    file name, a domain suffix or too short."""
    low = value.lower()
    return (bool(TOKEN.fullmatch(value)) and _keep(value) and low not in words and low not in WINDOWS_BUILTIN
            and low not in SUFFIX_LABELS and not BUILTIN_NAME.match(low) and not FILE_NAME.search(low)
            and not IPV4.fullmatch(value) and not GUID.fullmatch(value))


def _login_ok(value: str, words: set[str]) -> bool:
    """An account name worth hashing on its own: a name, and not letters alone. 'shannon' or 'georgia' is a word in
    ordinary text (Shannon entropy, the Georgia font) as often as a login; the full address, a login with a digit or
    a dot (jtan01, john.tan) and the person's full name are still found."""
    return _name_ok(value, words) and not value.isalpha()


def _domain_ok(domain: str) -> bool:
    """A domain that names somebody: not a public mail or cloud provider, not only suffixes, not an example."""
    labels = domain.lower().split(".")
    return (domain.lower() not in PUBLIC_DOMAINS and len(labels) >= 2 and bool(TOKEN.fullmatch(domain))
            and any(label not in SUFFIX_LABELS for label in labels) and "example" not in labels)


def _ipv6(text: str):
    """The compressed form of an IPv6 address, else None."""
    try:
        return ipaddress.IPv6Address(text).compressed
    except ValueError:
        return None


def _snake(name: str) -> str:
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name).lower()


def _route(table: str, column: str):
    """What a column holds, by its name: 'address', 'sid', 'id', 'email', 'person', 'account', 'domain', 'host',
    'org_host' (a site that clients asked for, kept only under the site's own domains), 'group', 'resource', 'dn',
    'logons', or None for a column that holds no identifier or that the rules refer to."""
    n = _snake(column)
    if re.match(r"(sender|url|remote_url|file_origin_url|file_origin_referrer|crl_)", n):
        return None                                          # other people's mail servers and the sites visited
    if re.search(r"(^|_)ip(v4|v6)?(_address(es)?)?($|_dhcp$|_from_resource_provider$)", n):
        return "address"
    if re.search(r"(^|_)(sid|security_id)(_effective)?$", n):
        return "sid"
    if n == "logged_on_users":
        return "logons"
    if n == "member_name":
        return "dn"
    if re.search(r"(user_display_name|account_display_name)$", n):
        return "person"
    if re.search(r"(upn|principal_name|email|email_address|sign_in_name|sign_in_identifier|target_resources)$", n):
        return "email"
    if re.search(r"(tenant_id|user_id|object_id|device_ids?|aad_device_id|mailbox_guid|subscription_id|user_key"
                 r"|account_id)$", n) and not re.search(r"(^|_)(app|client|service|owner)(_|$)", n):
        return "id"
    if re.search(r"(^|_)(username|user_name|sam_account_name|account_name|service_account)(_effective)?$", n) \
            or n == "account":
        return "account"
    if re.search(r"(^|_)domain(_effective)?$", n) or n == "event_organization_name":
        return "domain"
    if n == "group_name":
        return "group"
    if (re.search(r"(^|_)resource_id$", n) and not n.startswith("properties_")) \
            or re.search(r"(resource_name|policy_scope_name)$", n):
        return "resource"
    if re.search(r"(^|_)(machine|workstation|computer_name|device_name|hostname|host|target_server_name"
                 r"|originating_server|machine_group)$", n) or n.endswith("device_detail_display_name"):
        return "org_host" if ("firewall" in table or "appgateway" in table) and n.startswith("properties") else "host"
    return None


class DataValues:
    """Identifiers found in the data, each in the forms it is written in: value (lower case) -> kind, and names of
    people as phrases of two to four words."""

    def __init__(self, words: set[str]):
        self.words = words
        self.values: dict[str, str] = {}
        self.phrases: dict[str, str] = {}
        self.org_hosts: set[str] = set()
        self.in_made_up_range = 0

    def add(self, value: str, kind: str) -> None:
        self.values.setdefault(value.lower(), kind)

    def take(self, route: str, value: str) -> None:
        value = str(value).strip()
        if not value or value.lower() in {"-", "null", "none", "nan", "[]", "{}"}:
            return
        if route == "org_host":
            self.org_hosts.add(value.lower())
            return
        getattr(self, route)(value)

    def address(self, text: str) -> None:
        for value in IPV4.findall(text):
            self._address(value)
        for match in IPV6.finditer(text):
            value = _ipv6(match.group())
            if value:
                self._address(value)

    def _address(self, value: str) -> None:
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            return
        if any(ip in net for net in NOT_DATA_NETS if net.version == ip.version):
            self.in_made_up_range += ip in NOT_DATA_NETS[5]            # a real address among the docs' made-up ones
            return
        if value in PUBLIC_RESOLVERS or ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_reserved \
                or value in SKIP_IPS or value.endswith(".255"):
            return
        self.add(ip.compressed, "source_ip")
        subnet = _subnet(value)
        if subnet:
            self.add(subnet, "subnet")

    def id(self, text: str) -> None:
        for value in GUID.findall(text):
            if value.lower() not in WELL_KNOWN_GUIDS:
                self.add(value, "id")
        for value in HEX40.findall(text):
            self.add(value, "id")
        self.email(text)
        self.sid(text)
        if TOKEN.fullmatch(text) and len(text) >= 8 and any(c.isdigit() for c in text) and _keep(text) \
                and not GUID.fullmatch(text) and not BUILTIN_NAME.match(text.lower()):
            self.add(text, "id")                                       # a user key (PUID) and the like

    def sid(self, text: str) -> None:
        for match in SID.finditer(text):
            self.add(match.group(1), "domain")                         # the domain's SID
            if match.group(2):
                self.add(match.group(1) + match.group(2), "username")

    def email(self, text: str) -> None:
        if "@" not in text:
            return
        if "#ext#" in text.lower():                # a guest: <their address, @ written as _>#EXT#@<this tenant>
            for match in re.finditer(r"(?i)(?<![\w.'+-])([\w.'+-]+)#ext#@", text):
                user, _, home = match.group(1).rpartition("_")
                if user and "." in home:
                    self._email(f"{user}@{home}")
            text = re.sub(r"(?i)#ext#", "", text)
        for match in EMAIL.finditer(text):
            self._email(match.group())

    def _email(self, address: str) -> None:
        address = address.lower().strip(".")
        local, _, domain = address.partition("@")
        self.add(address, "username")
        if _login_ok(local, self.words):
            self.add(local, "username")
        if _domain_ok(domain):
            self.add(domain, "domain")

    def person(self, text: str) -> None:
        if "@" in text:
            self.email(text)
            return
        if text.strip().lower() in WINDOWS_BUILTIN:
            return
        tokens = TOKEN.findall(re.sub(r"[(\[{<].*?[)\]}>]", " ", text))
        if len(tokens) == 1:
            if any(c.isdigit() for c in tokens[0]) and _login_ok(tokens[0], self.words):
                self.add(tokens[0], "username")                        # a login used as a display name: jtan01
            return
        if len(tokens) < 2:
            return
        lows = [token.lower() for token in (tokens if len(tokens) <= 4 else tokens[:3])]
        if any(token in NOT_PEOPLE or token.isdigit() for token in lows):
            return
        if any(len(token) >= 3 and token not in self.words and token not in COMMON for token in lows):
            self.phrases.setdefault(" ".join(lows), "username")

    def account(self, text: str) -> None:
        if "@" in text:
            self.email(text)
            return
        if text.strip().lower() in WINDOWS_BUILTIN:
            return
        if "\\" in text:
            domain, _, text = text.rpartition("\\")
            self.domain(domain)
        if " " in text.strip():
            self.person(text)
        elif text.endswith("$"):
            self.host(text)                                            # a computer's account
        elif _login_ok(text, self.words):
            self.add(text, "username")

    def domain(self, text: str) -> None:
        text = text.strip().strip(".")
        if not text or text.lower() in WINDOWS_BUILTIN:
            return
        if "." in text:
            if _domain_ok(text):
                self.add(text, "domain")
        elif _name_ok(text, self.words):
            self.add(text, "domain")

    def host(self, text: str) -> None:
        """A computer's name, or a list of them (a, b; c). Device descriptions ('Generic USB Hub') and device paths
        (\\Device\\HarddiskVolume3) are not names."""
        for part in re.split(r"[,;]+", text):
            part = part.strip()
            if not part or re.search(r"\s", part) or any(c in part for c in "*?[]^"):
                continue
            if part.count("\\") == 1 and not part.startswith("\\"):
                domain, _, part = part.partition("\\")                 # DOMAIN\HOST
                self.domain(domain)
            elif "\\" in part or "/" in part:
                continue
            if re.fullmatch(r"[^:]+:\d{1,5}", part):
                part = part.rsplit(":", 1)[0]                          # host:port
            part = part.rstrip("$").strip(".")
            if not part:
                continue
            if IPV4.fullmatch(part) or _ipv6(part):
                self.address(part)
                continue
            label, _, rest = part.partition(".")
            if rest and TOKEN.fullmatch(part) and _domain_ok(rest):
                self.add(part, "server")                               # host.domain whole
                self.add(rest, "domain")
            if _name_ok(label, self.words):
                self.add(label, "server")

    def group(self, text: str) -> None:
        if _name_ok(text, self.words):
            self.add(text, "group")

    def resource(self, text: str) -> None:
        for value in GUID.findall(text):
            if value.lower() not in WELL_KNOWN_GUIDS:
                self.add(value, "id")                                  # the subscription
        segments = [s for s in re.split(r"[/:]", text) if s]
        lower = [s.lower() for s in segments]
        names = [segments[i + 1] for i, s in enumerate(lower[:-1]) if s == "resourcegroups"]
        if "providers" in lower:
            names += segments[lower.index("providers") + 3::2]         # the name after each resource type
        elif "/" not in text and ":" not in text:
            names.append(text)
        for name in names:
            if _name_ok(name, self.words):
                self.add(name, "server")

    def dn(self, text: str) -> None:
        common = re.search(r"(?i)\bCN=((?:\\,|[^,])+)", text)
        if common:
            self.person(common.group(1).replace("\\,", ","))
        parts = re.findall(r"(?i)\bDC=([^,]+)", text)
        if len(parts) >= 2:
            self.domain(".".join(parts))

    def logons(self, text: str) -> None:
        for name in re.findall(r'"UserName"\s*:\s*"([^"]+)"', text):
            self.account(name)
        for name in re.findall(r'"DomainName"\s*:\s*"([^"]+)"', text):
            self.domain(name)
        self.sid(text)

    def finish(self) -> None:
        """The sites clients asked the gateway for, kept only under the site's own domains (anyone can send any
        Host header, so the rest is not the site's)."""
        own = {value for value, kind in self.values.items() if kind == "domain" and "." in value}
        for host in self.org_hosts:
            name = re.sub(r":\d{1,5}$", "", host)
            if any(name == domain or name.endswith("." + domain) for domain in own):
                self.host(host)


def _parquet_columns(path: Path, table: str):
    """(column, route, distinct values) for every column of a Parquet table that holds identifiers."""
    import pyarrow as pa
    import pyarrow.compute as pc
    import pyarrow.parquet as pq
    handle = pq.ParquetFile(path)
    routes = {name: _route(table, name) for name in handle.schema_arrow.names}
    names = [name for name, route in routes.items() if route]
    distinct: dict[str, set] = {name: set() for name in names}
    if names:
        for batch in handle.iter_batches(columns=names, batch_size=262_144):
            for name, column in zip(batch.schema.names, batch.columns):
                if pa.types.is_list(column.type) or pa.types.is_large_list(column.type):
                    column = pc.list_flatten(column)
                if pa.types.is_dictionary(column.type):
                    column = column.dictionary_decode()
                if pa.types.is_string(column.type) or pa.types.is_large_string(column.type):
                    distinct[name].update(v for v in pc.unique(column).to_pylist() if v)
    return [(name, routes[name], distinct[name]) for name in names]


def data_tables(data: Path) -> list[tuple[str, Path]]:
    """(table, file) for the data beyond the four log sources: the Azure tables (compiled and as first exported),
    the Windows export (or its Phase 1 tables) and the event log's Phase 1 tables."""
    tables = [(path.parent.name, path) for path in sorted((data / "data-azure").glob("*/events.parquet"))]
    tables += [(path.stem, path) for path in sorted((data / "data-azure-legacy").glob("*.parquet"))]
    windows = sorted((data / "phase0_raw" / "box_all_win").glob("*.parquet"))
    tables += [("box_all_win", path) for path in windows] or \
        [("win", path) for path in sorted((data / "phase1_classify" / "win" / "events").rglob("*.parquet"))]
    tables += [("event_log", path) for path in sorted((data / "phase1_classify" / "event_log").glob("event_log_events_*.parquet"))]
    return tables


def site_list_values(found: DataValues) -> int:
    """Addresses and hosts in the analysts' site lists (pipeline/phase9_llm_triage/site/*.csv but the holidays)."""
    import csv
    count = 0
    for path in sorted((ROOT / "pipeline" / "phase9_llm_triage" / "site").glob("*.csv")):
        if path.name == "public_holidays.csv":
            continue
        with path.open(encoding="utf-8", newline="") as handle:
            for row in csv.DictReader(handle):
                count += 1
                for column, cell in row.items():
                    cell = ",".join(c for c in cell if c) if isinstance(cell, list) else cell   # cells past the header
                    if not cell:
                        continue
                    found.address(cell)
                    if column is None or column.strip().lower() in {"match", "host", "hosts", "server", "name", "source",
                                                                    "destination"}:
                        found.host(cell)
    return count


def data_values(data: Path, words: set[str]) -> DataValues:
    found = DataValues(words)
    for table, path in data_tables(data):
        before = len(found.values) + len(found.phrases)
        columns = _parquet_columns(path, table)
        for _, route, values in columns:
            for value in values:
                found.take(route, value)
        LOGGER.info(f"{table} ({path.name}): {len(columns)} identifier columns, "
                    f"{len(found.values) + len(found.phrases) - before:,} new values")
    rows = site_list_values(found)
    found.finish()
    kinds: dict[str, int] = {}
    for kind in found.values.values():
        kinds[kind] = kinds.get(kind, 0) + 1
    LOGGER.info(f"Site lists: {rows:,} rows. Data values: {len(found.values):,} "
                f"({', '.join(f'{k} {n:,}' for k, n in sorted(kinds.items()))}) and {len(found.phrases):,} names of people")
    if found.in_made_up_range:
        LOGGER.warning(f"{found.in_made_up_range:,} real addresses are in 10.200.0.0/16, the docs' made-up range: "
                       "they are not hashed; choose another made-up range")
    return found


def build_identifiers(data: Path) -> int:
    key = secrets.token_hex(16)
    previous = hash_file()
    if previous.is_file():                       # keep the key, so the name filter's pseudonyms stay the same
        key = json.loads(previous.read_text(encoding="utf-8")).get("key") or key
    hashes: dict[str, str] = {}
    words = vocabulary()
    LOGGER.info(f"Code vocabulary: {len(words):,} words (not identifiers)")
    for source in SOURCES:
        path = data / "phase4_detection" / source / "profiles" / "profiles.sqlite"
        rows = []
        if path.is_file():
            with closing(sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True)) as con:
                rows = con.execute("SELECT entity_type, entity FROM entities").fetchall()
        else:
            LOGGER.info(f"{source}: no Phase 4h entity list; Phase 1's addresses and servers only")
        rows = list(rows) + phase1_entities(data, source)
        kept = 0
        for kind, entity in rows:
            for value in _values(entity):
                if _keep(value) and value.lower() not in words and value.lower() not in SUFFIX_LABELS:
                    hashes.setdefault(_digest(key, value), str(kind))
                    kept += 1
                subnet = _subnet(value)
                if subnet:
                    hashes.setdefault(_digest(key, subnet), "subnet")
        LOGGER.info(f"{source}: {len(rows):,} entities, {kept:,} kept")
    hosts, site = archive_names(data)
    for host in hosts:
        if _keep(host) and host.lower() not in words:
            hashes.setdefault(_digest(key, host), "server")
    for word in site:
        if _keep(word) and word.lower() not in words:
            hashes.setdefault(_digest(key, word), "site")
    LOGGER.info(f"Log archives: {len(hosts):,} servers, {len(site):,} words in the site's name")
    found = data_values(data, words | common_words() | rule_words())
    for value, kind in found.values.items():
        hashes.setdefault(_digest(key, value), kind)
    for phrase, kind in found.phrases.items():
        hashes.setdefault(_digest(key, phrase), kind)
    firsts = sorted({_digest(key, phrase.split(" ")[0]) for phrase in found.phrases})   # where a name can start
    if not hashes:
        LOGGER.error("No identifiers found: run Phase 4h first")
        return 1
    target = hash_file()
    target.write_text(json.dumps({"key": key, "hashes": hashes, "firsts": firsts}), encoding="utf-8")
    LOGGER.info(f"Identifier list written: {len(hashes):,} hashed values in {target.relative_to(ROOT).as_posix()}")
    return 0


class Identifiers:
    def __init__(self):
        path = hash_file()
        self.ready = path.is_file()
        data = json.loads(path.read_text(encoding="utf-8")) if self.ready else {"key": "", "hashes": {}}
        self.key, self.hashes = data["key"], data["hashes"]
        self.firsts = set(data.get("firsts", []))       # digests of the first word of each person's name
        self._seen: dict[str, str | None] = {}
        self._first_seen: dict[str, bool] = {}

    def kind(self, value: str):
        if value not in self._seen:
            self._seen[value] = self.hashes.get(_digest(self.key, value)) if self.ready else None
        return self._seen[value]

    def spans(self, text: str):
        """(start, end, kind) of every identifier in text, in order and without overlaps: a whole token (a name, an
        address, a dotted account), a part of a dotted one (server.domain, user@server), an internal /24 written as a
        range, a domain's SID, an email address, an IPv6 address, or a person's name of two to four words."""
        tokens = list(TOKEN.finditer(text))
        found = list(self._token_spans(text, tokens))
        if self.ready:
            found += self._email_spans(text) + self._ipv6_spans(text) + self._phrase_spans(text, tokens)
        found.sort(key=lambda span: (span[0], span[0] - span[1]))      # the longest first where two start together
        last = -1
        for start, end, kind in found:
            if start >= last:
                yield start, end, kind
                last = end

    def _token_spans(self, text: str, tokens):
        for match in tokens:
            token = match.group()
            kind = self.kind(token)
            if kind and kind != "subnet":                # a bare a.b.c is a version as often as a network
                yield match.start(), match.end(), kind
            elif (subnet := self._subnet(text, match)):
                yield match.start(), match.start() + len(subnet), "subnet"
            elif (sid := SID.fullmatch(token)) and self.kind(sid.group(1)):
                yield match.start(), match.end(), self.kind(sid.group(1))     # any account of a known domain
            elif "." in token or "@" in token:
                for part in re.finditer(r"[^.@]+", token):
                    kind = self.kind(part.group())
                    if kind:
                        yield match.start() + part.start(), match.start() + part.end(), kind

    def _email_spans(self, text: str) -> list:
        """Whole addresses, including those a token cannot hold (first_last@domain)."""
        return [(m.start(), m.end(), kind) for m in EMAIL.finditer(text) if (kind := self.kind(m.group()))]

    def _ipv6_spans(self, text: str) -> list:
        out = []
        for match in IPV6.finditer(text):
            value = _ipv6(match.group())
            if value and (kind := self.kind(value)):
                out.append((match.start(), match.end(), kind))
        return out

    def _phrase_spans(self, text: str, tokens) -> list:
        """People's names: two to four words in a row, apart only by spaces, a comma or a full stop."""
        out = []
        if not self.firsts:
            return out
        for i, match in enumerate(tokens):
            if not self._starts_name(match.group()):
                continue
            for size in (4, 3, 2):
                j = i + size - 1
                if j >= len(tokens) or not all(PHRASE_GAP.fullmatch(text[tokens[k].end():tokens[k + 1].start()])
                                               for k in range(i, j)):
                    continue
                kind = self.kind(" ".join(t.group() for t in tokens[i:j + 1]))
                if kind:
                    out.append((match.start(), tokens[j].end(), kind))
                    break
        return out

    def _starts_name(self, token: str) -> bool:
        if token not in self._first_seen:
            self._first_seen[token] = _digest(self.key, token) in self.firsts
        return self._first_seen[token]

    def _subnet(self, text: str, match):
        """An internal /24 written as a range (10.1.2.x, 10.1.2.0/24, 10.1.2.*): its 'a.b.c', else None.
        A wider block (192.168.0.0/16) names no network of the site."""
        found = SUBNET_TOKEN.fullmatch(match.group())
        if not found:
            return None
        after = text[match.end():match.end() + 3]
        block = re.match(r"/(\d{1,2})", after)
        if block and int(block.group(1)) < 24:
            return None
        if not (found.group(2) or after[:1] == "/" or after[:2] == ".*"):
            return None
        return found.group(1) if self.kind(found.group(1)) == "subnet" else None

    def find(self, text: str):
        """(line number, kind) of every identifier in text."""
        for start, _, kind in self.spans(text):
            yield text.count("\n", 0, start) + 1, kind


class NameKey:
    """The name filter's key (.git/identifier_key.json): one pseudonym per identifier as written (case kept), and the
    real value behind each pseudonym, so that clean() then smudge() gives the file back exactly."""

    def __init__(self, identifiers: Identifiers):
        self.ids = identifiers
        self.path = git_path("identifier_key.json")
        data = json.loads(self.path.read_text(encoding="utf-8")) if self.path.is_file() else {}
        self.pseudonyms: dict[str, str] = data.get("pseudonyms", {})
        self.plain: dict[str, str] = data.get("plain", {})
        self.dirty = False

    def _new(self, kind: str, value: str) -> str:
        if IPV4.fullmatch(value):
            n = sum(1 for p in self.plain if p.startswith("198.1"))
            return f"198.{18 + n // 65024}.{(n // 254) % 256}.{n % 254 + 1}"
        prefix = "acct" if "user" in kind else "srv" if ("server" in kind or "host" in kind) else "id"
        return f"{prefix}-{sum(1 for p in self.plain if p.startswith(prefix + '-')) + 1:02d}"

    def clean(self, text: str) -> str:
        out, last = [], 0
        for start, end, kind in self.ids.spans(text):
            value = text[start:end]
            exact = hashlib.sha256(f"{self.ids.key}\0{value}".encode("utf-8")).hexdigest()[:32]
            pseudonym = self.pseudonyms.get(exact)
            if pseudonym is None:
                pseudonym = self.pseudonyms[exact] = self._new(kind, value)
                self.plain[pseudonym] = value
                self.dirty = True
            out += [text[last:start], pseudonym]
            last = end
        out.append(text[last:])
        return "".join(out)

    def smudge(self, text: str) -> str:
        return PSEUDONYM.sub(lambda m: self.plain.get(m.group(), m.group()), text)

    def save(self) -> None:
        if self.dirty:
            self.path.write_text(json.dumps({"pseudonyms": self.pseudonyms, "plain": self.plain}), encoding="utf-8")
            self.dirty = False


def filtered_paths(paths) -> set[str]:
    """The paths git passes through the name filter (its attribute is set and the filter is configured)."""
    configured = subprocess.run(["git", "config", f"filter.{FILTER}.process"], cwd=ROOT, capture_output=True).returncode == 0
    if not configured or not paths:
        return set()
    out = subprocess.run(["git", "check-attr", "-z", "--stdin", "filter"], cwd=ROOT, input="\0".join(paths).encode("utf-8"),
                         capture_output=True, check=True).stdout.decode("utf-8").split("\0")
    return {out[i] for i in range(0, len(out) - 2, 3) if out[i + 2] == FILTER}


def _text(blob: bytes):
    if len(blob) > MAX_BYTES or b"\0" in blob[:8000]:
        return None
    return blob.decode("utf-8", "replace")


def check_files(files, identifiers: Identifiers) -> int:
    """files: (label, path, read() -> bytes). Logs every problem; returns how many."""
    if not files:
        return 0
    paths = {path for _, path, _ in files}
    ignored = subprocess.run(
        ["git", "check-ignore", "--no-index", "--stdin", "-z"],
        cwd=ROOT,
        input=("\0".join(sorted(paths)) + "\0").encode("utf-8"),
        capture_output=True,
    )
    if ignored.returncode not in (0, 1):
        ignored.check_returncode()
    ignored_paths = set(ignored.stdout.decode("utf-8").split("\0"))
    problems = 0
    for label, path, read in files:
        reason = refused(path)
        if reason is None and path in ignored_paths:
            reason = "ignored data or local artifact"
        if reason:
            LOGGER.error(f"Refused {label}: {reason}")
            problems += 1
            continue
        blob = read()
        if len(blob) > MAX_BYTES:
            LOGGER.error(f"Refused {label}: {len(blob):,} bytes, over {MAX_BYTES:,} (log data?)")
            problems += 1
            continue
        text = _text(blob)
        if text is None or not identifiers.ready:
            continue
        for number, kind in identifiers.find(text):
            LOGGER.error(f"Identifier in {label}:{number}: {kind}")
            problems += 1
    return problems


# --- the commands ----------------------------------------------------------------------------------------------


def pre_commit() -> int:
    identifiers = Identifiers()
    if not identifiers.ready:
        LOGGER.warning("No identifier list: names and addresses are not checked (python scripts/git_guard.py identifiers)")
    paths = [p for p in git("diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z").split("\0") if p]
    files = [(p, p, lambda p=p: git("show", f":{p}", binary=True)) for p in paths]
    problems = check_files(files, identifiers)
    if problems:
        LOGGER.error(f"Commit refused: {problems:,} problems in {len(paths):,} staged files (git restore --staged <file>)")
    return 1 if problems else 0


def pre_push(remote: str) -> int:
    identifiers = Identifiers()
    if not identifiers.ready:
        LOGGER.error("Push refused: no identifier list. Run python scripts/git_guard.py identifiers first")
        return 1
    commits = []
    for line in sys.stdin.read().splitlines():
        parts = line.split()
        if len(parts) != 4 or parts[1] == ZERO:
            continue
        commits += git("rev-list", parts[1], "--not", f"--remotes={remote}").split()
    seen, files = set(), []
    for sha in dict.fromkeys(commits):
        for path in git("diff-tree", "-m", "-r", "--root", "--no-commit-id", "--name-only", "--diff-filter=ACMR", "-z", sha).split("\0"):
            blob = path and git("rev-parse", f"{sha}:{path}").strip()
            if path and (path, blob) not in seen:
                seen.add((path, blob))
                files.append((f"{path} @ {sha[:8]}", path, lambda b=blob: git("cat-file", "blob", b, binary=True)))
    problems = check_files(files, identifiers)
    LOGGER.info(f"Checked {len(files):,} files in {len(set(commits)):,} commits")
    if problems:
        LOGGER.error(f"Push refused: {problems:,} problems")
        return 1
    return subprocess.run([sys.executable, str(ROOT / "scripts" / "check.py"), "-q"], cwd=ROOT).returncode


def scan() -> int:
    identifiers = Identifiers()
    if not identifiers.ready:
        LOGGER.error("No identifier list: python scripts/git_guard.py identifiers")
        return 1
    tracked = set(git("ls-files", "-z").split("\0")) - {""}
    others = set(git("ls-files", "--others", "--exclude-standard", "-z").split("\0")) - {""}
    paths = sorted(p for p in tracked | others if (ROOT / p).is_file())
    through_filter = filtered_paths(paths)
    key = NameKey(identifiers)

    def stored(path):                                   # what git would store: the file after the name filter
        blob = (ROOT / path).read_bytes()
        if path in through_filter and _text(blob) is not None:
            return key.clean(blob.decode("utf-8", "replace")).encode("utf-8")
        return blob
    files = [(p, p, lambda p=p: stored(p)) for p in paths]
    problems = check_files(files, identifiers)
    LOGGER.info(f"Scanned {len(files):,} files ({len(through_filter):,} through the name filter): {problems:,} problems")
    return 1 if problems else 0


def setup(data: Path) -> int:
    """The hooks, the name filter and the identifier list, for this clone."""
    git("config", "core.hooksPath", ".githooks")
    script = (ROOT / "scripts" / "git_names_filter.py").as_posix()
    git("config", f"filter.{FILTER}.process", f'"{Path(sys.executable).as_posix()}" "{script}"')
    git("config", f"filter.{FILTER}.required", "true")
    LOGGER.info("Hooks (.githooks) and the name filter set up for this clone")
    return build_identifiers(data)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=["setup", "identifiers", "scan", "pre-commit", "pre-push"])
    parser.add_argument("remote", nargs="?", default="origin", help="pre-push: the remote's name (git passes it)")
    parser.add_argument("url", nargs="?", help="pre-push: the remote's URL (git passes it; unused)")
    parser.add_argument("--data", type=Path, default=ROOT / "data", help="identifiers: the pipeline's data folder")
    runlog.add_arguments(parser)
    args = parser.parse_args(argv)
    with runlog.run(args, heartbeat=False) as outcome:
        code = {"setup": lambda: setup(args.data), "identifiers": lambda: build_identifiers(args.data), "scan": scan, "pre-commit": pre_commit,
                "pre-push": lambda: pre_push(args.remote)}[args.command]()
        if code:
            outcome["status"] = "stopped"
    return code


if __name__ == "__main__":
    raise SystemExit(main())
