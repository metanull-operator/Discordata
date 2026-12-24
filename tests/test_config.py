"""Startup configuration, checked in a fresh interpreter because discordata reads it at import."""

import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
BASE_ENV = {"WEBHOOK_SECRET": "s", "DISCORD_WEBHOOK_URL": "https://discord.invalid/x"}


def _import(env, *argv):
    code = "import sys; sys.argv = ['discordata.py', *sys.argv[1:]]; import discordata as d; " \
           "print(d.contract_wallet_policy, d.eth_rpc_url, d.signature_message, d.medium_risk_score, sep='|')"
    full_env = {k: v for k, v in os.environ.items() if k not in ("CONTRACT_WALLET_POLICY", "ETH_RPC_URL",
                                                                  "SIGNATURE_MESSAGE", "MEDIUM_RISK_SCORE",
                                                                  "ACCEPTABLE_RISK_SCORE")}
    full_env.update(BASE_ENV, **env)
    return subprocess.run([sys.executable, "-c", code, *argv], cwd=REPO, env=full_env,
                          capture_output=True, text=True, timeout=60)


def test_defaults():
    result = _import({})
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "strict|None|None|None"


def test_settings_come_from_the_environment():
    result = _import({"CONTRACT_WALLET_POLICY": " Strict ", "ETH_RPC_URL": "http://127.0.0.1:8545",
                      "SIGNATURE_MESSAGE": "hello"})
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "strict|http://127.0.0.1:8545|hello|None"


def test_command_line_overrides_the_environment():
    result = _import({"CONTRACT_WALLET_POLICY": "strict"}, "--contract-wallet-policy", "any_owner",
                     "--eth-rpc-url", "http://node:8545")
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "any_owner|http://node:8545|None|None"


@pytest.mark.parametrize("value", ["yolo", "owner-review"])
def test_unknown_policy_stops_startup(value):
    result = _import({"CONTRACT_WALLET_POLICY": value})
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
    result = _import(env)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip().split("|")[-1] == expected


@pytest.mark.parametrize(("value", "error"), [
    ("19", "MEDIUM_RISK_SCORE (19) must not be lower than ACCEPTABLE_RISK_SCORE (20)"),
    ("0.69", "must be a whole number or blank, not '0.69'"),
])
def test_bad_medium_risk_score_stops_startup(value, error):
    result = _import({"MEDIUM_RISK_SCORE": value})
    assert result.returncode != 0
    assert error in result.stderr


def test_missing_secrets_stop_startup():
    env = {k: v for k, v in os.environ.items() if k not in ("WEBHOOK_SECRET", "DISCORD_WEBHOOK_URL")}
    result = subprocess.run([sys.executable, "-c", "import sys; sys.argv=['x']; import discordata"], cwd=REPO,
                            env=env, capture_output=True, text=True, timeout=60)
    assert result.returncode != 0
    assert "Missing WEBHOOK_SECRET or DISCORD_WEBHOOK_URL" in result.stderr
