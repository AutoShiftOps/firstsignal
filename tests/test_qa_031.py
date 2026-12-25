"""Regression tests for the 0.3.1 fixes found in the QA pass on 0.3.0 (issues #81 and #82)."""

import json
import zipfile

import pytest

from firstsignal import cli
from firstsignal.analyzer import analyze
from firstsignal.patterns import resolve_packs
from firstsignal.redact import Redactor


# --- #81: environment-style password names (D13) ---------------------------------------------
@pytest.mark.parametrize("line,secret", [
    ("env DB_PASSWORD=Hunter2-env-fake", "Hunter2-env-fake"),
    ("PGPASSWORD=pg-fake-123 psql -h db", "pg-fake-123"),
    ("MYSQL_ROOT_PASSWORD=root-fake-9", "root-fake-9"),
    ("REDIS_PASSWORD: redis-fake", "redis-fake"),
    ("SECRET_KEY_BASE=c2VjcmV0LWZha2U", "c2VjcmV0LWZha2U"),
    ("app.datasource.password=spring-fake", "spring-fake"),
    ('{"db_password": "json-fake"}', "json-fake"),
])
def test_prefixed_password_names_are_masked(line, secret):
    assert secret not in Redactor()(line)


@pytest.mark.parametrize("line", [
    "max_password_length=12 min_password_length=8",
    "token_count=5 session_count=2",
    "password authentication failed for user app",
])
def test_password_words_that_are_not_secrets_survive(line):
    assert Redactor()(line) == line


# --- #81: IPv6 (D11) ----------------------------------------------------------------------------
@pytest.mark.parametrize("addr", ["2001:db8::17", "fe80::1ff:fe23:4567:890a", "2001:0db8:0000:0000:0000:ff00:0042:8329",
                                  "::1"])
def test_ipv6_masked_when_asked(addr):
    out = Redactor(redact_ips=True)(f"connect from {addr} failed; peer [{addr}]:443 reset")
    assert addr not in out and out.count("<IP>") == 2


@pytest.mark.parametrize("line", [
    "2026-11-18 12:02:14 retry in 1:30:00",
    "nic aa:bb:cc:dd:ee:ff link up",
    "std::vector<int> grew, Foo::Bar::baz() called",
])
def test_times_macs_and_scope_operators_are_not_ipv6(line):
    assert Redactor(redact_ips=True)(line) == line


def test_ipv6_kept_by_default():
    assert "2001:db8::17" in Redactor()("from 2001:db8::17")


# --- #81: payment cards (D12) -------------------------------------------------------------------
@pytest.mark.parametrize("card", ["4111 1111 1111 1111", "4111-1111-1111-1111", "4111111111111111",
                                  "5500 0000 0000 0004", "378282246310005", "6011111111111117"])
def test_cards_masked_by_default(card):
    out = Redactor()(f"HTTP 500 for card {card}, retrying")
    assert card not in out and "<CARD>" in out


def test_card_followed_by_more_digits_still_masked():
    assert "4111 1111 1111 1111" not in Redactor()("card 4111 1111 1111 1111 2026")


@pytest.mark.parametrize("line", [
    '{"time":1794994862411,"msg":"query failed"}',        # epoch milliseconds
    "batch 20261118091703 done",                           # compact timestamp
    "order 4111111111111112 shipped",                      # 16 digits, fails Luhn
    "trace 8c1f2b77-4d1a-4c5e-9f00-12ab34cd56ef",          # UUID
    "phone +1 416 555 0199",
])
def test_numbers_that_are_not_cards_survive(line):
    assert Redactor()(line) == line


# --- #81: the ticket note says what was actually masked (D2) ------------------------------------
def test_describe_never_overclaims():
    assert "NOT redacted" in Redactor(enabled=False).describe()
    assert "IP addresses were not" in Redactor().describe()
    assert "IPv4 and IPv6" in Redactor(redact_ips=True).describe()


def _bundle(tmp_path):
    path = tmp_path / "bundle.zip"
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("app/app.log", "2026-11-18T07:45:13Z ERROR [api] HTTP 503 Service Unavailable to 198.51.100.7 "
                                   "from 2001:db8::17 DB_PASSWORD=Hunter2-env-fake\n")
    return str(path)


def test_ticket_note_masks_and_says_so(tmp_path):
    out = tmp_path / "out"
    cli.run(["archive", _bundle(tmp_path), "--out-dir", str(out), "--no-history", "-q"])
    note = (out / "ticket-note.md").read_text(encoding="utf-8")
    for secret in ("198.51.100.7", "2001:db8::17", "Hunter2-env-fake"):
        assert secret not in note
    assert "IPv4 and IPv6" in note


def test_ticket_note_under_no_redact_says_not_redacted(tmp_path):
    out = tmp_path / "out"
    cli.run(["archive", _bundle(tmp_path), "--out-dir", str(out), "--no-history", "-q", "--no-redact"])
    note = (out / "ticket-note.md").read_text(encoding="utf-8")
    assert "were masked" not in note and "NOT redacted" in note


# --- #81 (from #60): error messages never print a secret ----------------------------------------
def test_error_messages_are_masked(capsys):
    assert cli.run(["file", "--path", "postgres://app:Hunter2pw@db/x.log", "--no-write", "--no-history"]) \
        == cli.EXIT_ERROR
    err = capsys.readouterr().err
    assert "Hunter2pw" not in err and "<REDACTED>" in err


# --- #82: INFO lines that quote or describe a failure (D10) -------------------------------------
def _keys(text: str) -> set:
    return set(analyze(text, resolve_packs(["all"])).findings)


@pytest.mark.parametrize("line", [
    '2026-11-18T10:00:16Z INFO  [audit] user ops-bot read runbook "what to do when out of memory"',
    "2026-11-18T10:00:17Z INFO  [boot] oom guard: restart worker when out of memory",
    "2026-11-18T10:00:18Z DEBUG [disk] alert rule loaded: disk full above 95%",
    '{"level":"info","msg":"docs link \\"Fixing: No space left on device\\""}',
])
def test_info_lines_about_failures_do_not_alarm(line):
    assert not _keys(line)


@pytest.mark.parametrize("line,key", [
    ("Nov 18 07:44:52 node1 kernel: Out of memory: Killed process 4242 (java)", "oom_kill"),
    ("2026-11-18T10:00:16Z ERROR [api] worker died: out of memory", "oom_kill"),
    ("2026-11-18 12:10:44.120 UTC [811] PANIC:  could not write: No space left on device", "disk_full"),
    ('INFO:     10.0.0.1:5123 - "GET /api/orders HTTP/1.1" 500 Internal Server Error', "http_5xx"),
    ("2026-11-18T10:00:19Z INFO  [api] upstream returned HTTP 503", "http_5xx"),
])
def test_real_failures_still_found(line, key):
    assert key in _keys(line)


def test_healthy_log_passes_the_gate(tmp_path):
    log = tmp_path / "healthy.log"
    log.write_text('2026-11-18T10:00:16Z INFO  [audit] user read runbook "what to do when out of memory"\n'
                   "2026-11-18T10:00:17Z INFO  [http] GET /api/orders 200 41ms\n", encoding="utf-8")
    assert cli.run(["file", "--path", str(log), "-q", "--no-write", "--no-history", "--fail-on", "low"]) \
        == cli.EXIT_OK


def test_json_report_unchanged_shape(tmp_path, capsys):
    log = tmp_path / "a.log"
    log.write_text("2026-11-18T10:00:16Z ERROR [api] card 4111 1111 1111 1111 declined: HTTP 502\n",
                   encoding="utf-8")
    cli.run(["file", "--path", str(log), "--json", "--no-write", "--no-history"])
    report = json.loads(capsys.readouterr().out)
    assert "4111" not in json.dumps(report) and "http_5xx" in report["findings"]
