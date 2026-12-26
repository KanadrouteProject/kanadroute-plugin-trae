"""Unit tests for TRAECN credential and desktop storage.json import/export."""

from __future__ import annotations

import base64
import json
import sys
from pathlib import Path

import pytest
from kanadroute_sdk import AccountContext, PluginManifest

PLUGIN_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = str((PLUGIN_ROOT / "src").resolve())
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

from trae_plugin.plugin import TraePlugin  # noqa: E402


def _make_plugin() -> TraePlugin:
    manifest = PluginManifest.from_toml_file(PLUGIN_ROOT / "plugin.toml")
    return TraePlugin(manifest)


def _fake_jwt(payload: dict) -> str:
    head = base64.urlsafe_b64encode(b'{"alg":"none"}').rstrip(b"=").decode("ascii")
    body = base64.urlsafe_b64encode(json.dumps(payload).encode("utf-8")).rstrip(b"=").decode("ascii")
    return f"{head}.{body}.sig"


async def test_trae_export_import_round_trip_and_batch() -> None:
    plugin = _make_plugin()
    acc = AccountContext(
        id="tr-acc-1234",
        plugin_id="traecn",
        external_uid="uid-tr-1",
        region="cn",
        alias="TRAECN 主号",
        kind="oauth",
        device_id="123456789012345",
        secrets={
            "access_token": "jwt_tr_1",
            "refresh_token": "rt_tr_1",
            "machine_id": "mid-tr-1",
        },
    )
    exported = await plugin.export_account(acc)
    doc = json.loads(exported.content.decode("utf-8"))

    bundles = await plugin.import_account("trae_credential", {"data": doc})
    assert len(bundles) == 1
    assert bundles[0].external_uid == "uid-tr-1"
    assert bundles[0].device_id == "123456789012345"
    assert bundles[0].secrets["access_token"] == "jwt_tr_1"

    multi = await plugin.import_account(
        "trae_credential",
        {
            "files": [
                {"filename": "a.json", "data": doc},
                {"filename": "b.json", "content": json.dumps({**doc, "account": {**doc["account"], "uid": "uid-tr-2", "alias": "第二号"}})},
            ]
        },
    )
    assert [b.external_uid for b in multi] == ["uid-tr-1", "uid-tr-2"]

    with pytest.raises(ValueError, match="trae-auth"):
        await plugin.import_account("trae_credential", {"data": {"type": "other"}})

    with pytest.raises(ValueError, match="access_token"):
        await plugin.import_account("trae_credential", {"data": {"type": "trae-auth", "account": {}, "secrets": {}}})


async def test_trae_storage_json_upload_and_paste() -> None:
    plugin = _make_plugin()
    jwt_tok = _fake_jwt({"user_id": "u-storage-1", "exp": 1890000000})
    storage_doc = {
        "iCubeAuthInfo://icube.cloudide": json.dumps({"token": jwt_tok, "refreshToken": "rt-storage"}),
        "iCubeAuthInfo://icube-dc:987654321098765": "1",
        "telemetry.machineId": "machine-storage-1",
    }
    bundles = await plugin.import_account(
        "trae_storage",
        {"raw_text": json.dumps(storage_doc), "params": {"alias": "导入桌面号"}},
    )
    assert len(bundles) == 1
    b = bundles[0]
    assert b.external_uid == "u-storage-1"
    assert b.alias == "导入桌面号"
    assert b.device_id == "987654321098765"
    assert b.secrets["access_token"] == jwt_tok
    assert b.secrets["refresh_token"] == "rt-storage"
    assert b.secrets["machine_id"] == "machine-storage-1"

    with pytest.raises(ValueError, match="storage.json"):
        await plugin.import_account("trae_storage", {"raw_text": "{}"})
