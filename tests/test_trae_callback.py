"""TRAECN callback URL validation and authCodeInfo parsing tests."""

from __future__ import annotations

import importlib
import sys
from pathlib import Path

from kanadroute_sdk import AuthFlowSession, PluginManifest

PLUGIN_DIR = Path(__file__).resolve().parents[1]


def _load_plugin():
    pkg = str((PLUGIN_DIR / "src").resolve())
    if pkg not in sys.path:
        sys.path.insert(0, pkg)
    manifest = PluginManifest.from_toml_file(PLUGIN_DIR / "plugin.toml")
    mod_name, cls_name = manifest.entry_point.split(":", 1)
    cls = getattr(importlib.import_module(mod_name), cls_name)
    return cls(manifest)


async def test_trae_callback_accepts_auth_code_info() -> None:
    plugin = _load_plugin()
    session = AuthFlowSession(session_id="s1", plugin_id="traecn", flow_id="oauth")
    plugin._oauth_sessions["s1"] = {
        "verifier": "v",
        "priv_pem": "priv",
        "pub_pem": "pub",
        "device_id": "123456789012345",
        "machine_id": "m" * 64,
        "alias": "",
        "target_id": None,
    }
    try:
        await plugin.submit_auth_callback(
            session,
            "http://127.0.0.1:18924/authorize?authCodeInfo=%7B%22AuthCode%22%3A%22abc%22%7D",
        )
    except Exception as exc:
        assert "未找到 AuthCode" not in str(exc)
        assert "自检失败" not in str(exc)


def test_traecn_callback_self_check_rejects_wrong_loopback() -> None:
    plugin = _load_plugin()
    mod = importlib.import_module(plugin.__class__.__module__)
    assert mod.diagnose_callback_url("https://example.com/authorize?AuthCode=1")
    assert mod.diagnose_callback_url("http://127.0.0.1:18924/oauth/callback?AuthCode=1")
    assert mod.diagnose_callback_url("http://127.0.0.1:9/authorize?AuthCode=1")
    assert mod.diagnose_callback_url("http://127.0.0.1:18924/authorize?AuthCode=1") is None
