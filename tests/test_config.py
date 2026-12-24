"""Import-time configuration, checked in a fresh interpreter because discordata reads its environment once, at import.

Covers the required secrets, ALLOWED_IPS, LOG_LEVEL and the Hash Status settings (SIGNATURE_MESSAGE, ETH_RPC_URL,
CONTRACT_WALLET_POLICY, ACCEPTABLE_RISK_SCORE, POLLING_*). Command-line overrides are tested in test_server.py.
"""

import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
BASE_ENV = {
    "WEBHOOK_SECRET": "s",
    "DISCORD_WEBHOOK_URL": "https://discord.example.test/hook",
}
# Variables a test may set; cleared first so the developer's own environment can't leak in.
CLEARED = {"WEBHOOK_SECRET", "DISCORD_WEBHOOK_URL", "ALLOWED_IPS", "LOG_LEVEL", "SIGNATURE_MESSAGE", "ETH_RPC_URL",
           "CONTRACT_WALLET_POLICY", "ACCEPTABLE_RISK_SCORE", "MEDIUM_RISK_SCORE", "POLLING_MAX_RETRIES",
           "POLLING_DELAY"}


def run_import(code, **env):
    full_env = {k: v for k, v in os.environ.items() if k not in CLEARED}
    full_env.update({k: v for k, v in env.items() if v is not None})
    return subprocess.run(
        [sys.executable, "-c", f"import discordata\n{code}"],
        cwd=REPO_ROOT,
        env=full_env,
        capture_output=True,
        text=True,
        timeout=60,
    )


@pytest.mark.parametrize("missing", ["WEBHOOK_SECRET", "DISCORD_WEBHOOK_URL"])
def test_import_fails_without_required_secret(missing):
    env = dict(BASE_ENV, **{missing: None})
    result = run_import("", **env)
    assert result.returncode != 0
    assert "Missing WEBHOOK_SECRET or DISCORD_WEBHOOK_URL" in result.stderr


def test_import_succeeds_with_required_secrets():
    result = run_import("print('ok')", **BASE_ENV)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "ok"


def test_import_ignores_the_command_line():
    """A WSGI server's own arguments must not reach discordata's settings or make import fail."""
    result = subprocess.run(
        [sys.executable, "-c", "import discordata; print('ok')", "--bind", "0.0.0.0:1", "--workers", "9"],
        cwd=REPO_ROOT, env={**{k: v for k, v in os.environ.items() if k not in CLEARED}, **BASE_ENV},
        capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "ok"


def test_allowed_ips_defaults_to_allow_all():
    result = run_import("print([str(n) for n in discordata.allowed_ips])", **BASE_ENV)
    assert result.stdout.strip() == "['0.0.0.0/0']"


def test_allowed_ips_parses_hosts_networks_spaces_and_blanks():
    result = run_import(
        "print([str(n) for n in discordata.allowed_ips])",
        ALLOWED_IPS=" 192.168.1.1, 10.0.0.0/24,,2001:db8::/32 ",
        **BASE_ENV,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "['192.168.1.1/32', '10.0.0.0/24', '2001:db8::/32']"


def test_invalid_allowed_ips_fails_at_import():
    result = run_import("", ALLOWED_IPS="10.0.0.0/33", **BASE_ENV)
    assert result.returncode != 0
    assert "ValueError" in result.stderr


@pytest.mark.parametrize(("value", "expected"), [(None, "INFO"), ("debug", "DEBUG"), ("WARNING", "WARNING")])
def test_log_level_is_read_from_environment(value, expected):
    result = run_import(
        "import logging; print(discordata.LOG_LEVEL, logging.getLevelName(discordata.logger.level))",
        LOG_LEVEL=value,
        **BASE_ENV,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.split() == [expected, expected]


SETTINGS = ("print(discordata.signature_message, discordata.eth_rpc_url, discordata.contract_wallet_policy, "
            "discordata.acceptable_risk_score, discordata.polling_max_retries, discordata.polling_delay, "
            "discordata.medium_risk_score, sep='|')")


def test_hash_status_settings_defaults():
    result = run_import(SETTINGS, **BASE_ENV)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "None|None|strict|20|10|5|None"


def test_hash_status_settings_come_from_the_environment():
    """One check per setting: a setting missed here would silently fall back to its default in production."""
    result = run_import(
        SETTINGS,
        SIGNATURE_MESSAGE="hello",
        ETH_RPC_URL="http://127.0.0.1:8545",
        CONTRACT_WALLET_POLICY=" Any_Owner ",
        ACCEPTABLE_RISK_SCORE="35",
        POLLING_MAX_RETRIES="3",
        POLLING_DELAY="7",
        MEDIUM_RISK_SCORE="69",
        **BASE_ENV,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "hello|http://127.0.0.1:8545|any_owner|35|3|7|69"
    # Integers, not strings: the risk score is compared with <=.
    result = run_import("print(type(discordata.acceptable_risk_score).__name__)", ACCEPTABLE_RISK_SCORE="35",
                        **BASE_ENV)
    assert result.stdout.strip() == "int"


@pytest.mark.parametrize("value", ["yolo", "owner-review"])
def test_unknown_policy_stops_startup(value):
    result = run_import("", CONTRACT_WALLET_POLICY=value, **BASE_ENV)
    assert result.returncode != 0
    assert "Unknown contract wallet policy" in result.stderr


@pytest.mark.parametrize(("env", "expected"), [
    ({"MEDIUM_RISK_SCORE": ""}, "None"),
    ({"MEDIUM_RISK_SCORE": "  "}, "None"),
    ({"MEDIUM_RISK_SCORE": "69"}, "69"),
    ({"MEDIUM_RISK_SCORE": "20"}, "20"),
    ({"MEDIUM_RISK_SCORE": "30", "ACCEPTABLE_RISK_SCORE": "30"}, "30"),
])
def test_medium_risk_score(env, expected):
    result = run_import("print(discordata.medium_risk_score)", **env, **BASE_ENV)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == expected


@pytest.mark.parametrize(("value", "error"), [
    ("19", "MEDIUM_RISK_SCORE (19) must not be lower than ACCEPTABLE_RISK_SCORE (20)"),
    ("0.69", "must be a whole number or blank, not '0.69'"),
])
def test_bad_medium_risk_score_stops_startup(value, error):
    result = run_import("", MEDIUM_RISK_SCORE=value, **BASE_ENV)
    assert result.returncode != 0
    assert error in result.stderr


def test_wsgi_entry_point_is_a_flask_app():
    result = run_import("from flask import Flask; print(isinstance(discordata.app, Flask))", **BASE_ENV)
    assert result.stdout.strip() == "True"
