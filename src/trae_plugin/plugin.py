"""TRAECN ProviderPlugin with v3_utils protocol, anti-WAF headers, and Fail-Closed WAL check-in."""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import socket
import time
import uuid
from collections.abc import AsyncIterator
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlencode, urlsplit
from zoneinfo import ZoneInfo

from kanadroute_sdk import (
    AccountActionSpec,
    AccountContext,
    ActionResult,
    AuthFlowPollResult,
    AuthFlowSession,
    AuthFlowSpec,
    BuiltinColumnSpec,
    BuiltinPagePayload,
    BuiltinPageSpec,
    BuiltinStatSpec,
    CanonicalChatRequest,
    CredentialImportFormat,
    DetailSection,
    ExportedCredentialFile,
    FieldHint,
    HttpClientProfile,
    ImportedAccountBundle,
    JournalCorruptError,
    ModelDescriptor,
    PluginManifest,
    PluginUISchema,
    PreparedRequest,
    ProviderPlugin,
    RefreshOutcome,
    RefreshPolicy,
    ScheduledJobSpec,
    SettingsSectionSpec,
    StreamEvent,
    StreamEventKind,
    UpstreamError,
    UpstreamErrorKind,
    UsageData,
    extract_import_json_documents,
)
from pydantic import BaseModel

from .config import TraeConfig
from .crypto_storage import (
    default_storage_paths,
    generate_ec_keypair,
    is_personal_cn_identity,
    jwt_claims,
    make_device_proof,
    parse_desktop_storage,
    parse_desktop_storage_doc,
    pkce_pair,
)

try:
    _BJ_TZ: Any = ZoneInfo("Asia/Shanghai")
except Exception:
    _BJ_TZ = timezone(timedelta(hours=8))

_AUTH_CODES = {1001, 1002, 4014, 20324, 20101, 20315, 20125, 20126, 20401, 20403, 20405, 10101}
_TERMINAL_CHECKIN_STATES = {"disabled", "already_checked", "confirmed", "failed", "ambiguous"}
_CALLBACK_HOSTS = {"127.0.0.1", "localhost"}
_CALLBACK_PORT = 18924
_CALLBACK_PATH = "/authorize"


def _probe_loopback(port: int = _CALLBACK_PORT) -> str:
    sock = socket.socket()
    try:
        sock.bind(("127.0.0.1", port))
        return f"本机回调端口 {port} 可用"
    except OSError as exc:
        return f"本机回调端口 {port} 无法绑定：{exc}。请关闭占用该端口的程序后重试，或确认粘贴的是完整回调 URL。"
    finally:
        sock.close()


def diagnose_callback_url(callback_url: str, *, expected_port: int = _CALLBACK_PORT) -> str | None:
    raw = (callback_url or "").strip()
    if not raw:
        return "回调 URL 为空"
    parsed = urlsplit(raw if "://" in raw else f"http://{raw}")
    if parsed.scheme != "http":
        return f"回调必须是 http 本机地址，当前协议为 {parsed.scheme or '空'}"
    host = (parsed.hostname or "").lower()
    if host not in _CALLBACK_HOSTS:
        return f"回调主机必须是 127.0.0.1 或 localhost，当前为 {parsed.hostname or '空'}"
    path = parsed.path.rstrip("/") or "/"
    if path != _CALLBACK_PATH:
        return f"回调路径必须是 {_CALLBACK_PATH}，当前为 {parsed.path or '/'}"
    if parsed.port != expected_port:
        return f"回调端口应为 {expected_port}，当前为 {parsed.port or '默认 80'}"
    return None


def _extract_trae_auth_code(callback_url: str) -> str:
    raw = callback_url.strip()
    if raw.startswith(("http://", "https://")):
        parsed = urlsplit(raw)
        query = parsed.query or parsed.fragment
    elif "?" in raw:
        query = raw.split("?", 1)[1]
    else:
        query = raw.lstrip("?")
    qs = parse_qs(query)
    for key in ("AuthCode", "authCode", "auth_code", "code"):
        vals = qs.get(key) or []
        if vals and vals[0]:
            return unquote(vals[0])
    info = (qs.get("authCodeInfo") or qs.get("AuthCodeInfo") or [""])[0]
    if info:
        try:
            parsed_info = json.loads(unquote(info))
        except Exception:
            parsed_info = None
        if isinstance(parsed_info, dict):
            code = parsed_info.get("AuthCode") or parsed_info.get("authCode") or parsed_info.get("auth_code")
            if code:
                return str(code)
    return ""


def _extra_config_of(item: dict[str, Any]) -> dict[str, Any]:
    extra = item.get("extra_config") or {}
    if isinstance(extra, str):
        try:
            extra = json.loads(extra)
        except Exception:
            extra = {}
    return extra if isinstance(extra, dict) else {}


def _beijing_today() -> str:
    return datetime.now(_BJ_TZ).strftime("%Y-%m-%d")


def _chat_headers(cfg: TraeConfig, account: AccountContext, token: str, *, accept: str = "text/event-stream") -> dict[str, str]:
    vc = str(cfg.ide_version_code)
    return {
        "Content-Type": "application/json",
        "User-Agent": "node",  # CRITICAL anti-WAF header (httpx UA triggers 429/4011!)
        "Authorization": f"Cloud-IDE-JWT {token}",
        "X-Cloudide-Token": token,
        "X-Ide-Token": token,
        "X-Uid": account.external_uid or str(account.secrets.get("uid") or ""),
        "x-app-id": cfg.app_id,
        "x-app-version": "default",
        "x-app-version-code": vc,
        "x-device-id": account.device_id or str(account.secrets.get("device_id") or ""),
        "x-machine-id": str(account.secrets.get("machine_id") or ""),
        "x-request-id": str(uuid.uuid4()),
        "x-ide-version": cfg.ide_version,
        "x-ide-version-code": vc,
        "x-ide-version-type": "stable",
        "x-device-cpu": "x64",
        "x-device-brand": "PC",
        "x-device-type": "windows",
        "x-os-version": "Windows 10",
        "x-system-type": "Windows_NT",
        "Accept": accept,
    }


def _checkin_headers(cfg: TraeConfig, account: AccountContext, token: str) -> dict[str, str]:
    return {
        "Content-Type": "application/json",
        "Authorization": f"Cloud-IDE-JWT {token}",
        "x-device-id": account.device_id or str(account.secrets.get("device_id") or ""),
        "x-device-brand": "Windows",
        "x-device-type": "windows",
        "x-os-version": "10.0.26100",
        "x-app-version": cfg.ide_version,
        "x-user-region": "CN",
        "User-Agent": f"Trae CN/{cfg.ide_version}",
    }


def _convert_messages(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for msg in messages:
        role = str(msg.get("role", "user"))
        if role == "developer":
            role = "system"
        raw_content = msg.get("content")
        parts: list[dict[str, Any]] = []
        if isinstance(raw_content, str) and raw_content:
            parts.append({"type": "text", "text": raw_content})
        elif isinstance(raw_content, list):
            for p in raw_content:
                if isinstance(p, str) and p:
                    parts.append({"type": "text", "text": p})
                elif isinstance(p, dict):
                    if p.get("type") in ("text", "input_text", "output_text"):
                        parts.append({"type": "text", "text": str(p.get("text", ""))})
                    else:
                        raise UpstreamError(
                            UpstreamErrorKind.CLIENT,
                            f"TRAECN only supports text content parts (got {p.get('type')!r})",
                            http_status=400,
                        )
        entry: dict[str, Any] = {"role": role, "content": parts}
        if role == "assistant" and isinstance(msg.get("tool_calls"), list):
            calls = []
            for tc in msg["tool_calls"]:
                fn = tc.get("function") or {}
                args = fn.get("arguments", "")
                if not isinstance(args, str):
                    args = json.dumps(args, ensure_ascii=False)
                # Upstream protobuf requires `function_call`, NOT `function`!
                calls.append(
                    {
                        "id": str(tc.get("id") or f"call_{uuid.uuid4().hex[:16]}"),
                        "type": "function",
                        "function_call": {"name": str(fn.get("name") or ""), "arguments": args},
                    }
                )
            entry["tool_calls"] = calls
        elif role == "tool":
            entry["tool_call_id"] = str(msg.get("tool_call_id") or "")
            if msg.get("name"):
                entry["name"] = str(msg["name"])
        out.append(entry)
    return out


class TraePlugin(ProviderPlugin):
    """Personal TRAECN provider plugin fixing all 6 standalone edge-case bugs."""

    def __init__(self, manifest: PluginManifest) -> None:
        super().__init__(manifest)
        self._oauth_sessions: dict[str, dict[str, Any]] = {}

    def get_config_model(self) -> type[BaseModel]:
        return TraeConfig

    def get_http_profile(self) -> HttpClientProfile:
        return HttpClientProfile(http2=True, connect_timeout=10.0, read_timeout=180.0, write_timeout=30.0)

    def get_refresh_policy(self) -> RefreshPolicy:
        return RefreshPolicy(single_attempt=False, skew_seconds=300)

    def allow_cross_account_failover(self) -> bool:
        cfg = self.ctx.get_config() if self.ctx else TraeConfig()
        return bool(getattr(cfg, "allow_cross_account_failover", False))

    def get_pool_strategy(self) -> str:
        return "weighted" if self.allow_cross_account_failover() else "single_affinity"

    def requires_unique_device_id(self) -> bool:
        return True

    def get_account_concurrency_default(self) -> int:
        # Dynamic read (fixes standalone static asyncio.Semaphore bug!)
        cfg = self.ctx.get_config() if self.ctx else TraeConfig()
        return int(getattr(cfg, "max_concurrency", 2))

    def get_ui_schema(self) -> PluginUISchema:
        return PluginUISchema(
            auth_flows=[
                AuthFlowSpec(
                    id="oauth",
                    label="个人版 CN OAuth (ECDSA 设备证明)",
                    description="生成 TRAECN 授权链接，完成后粘贴回调 URL 完成绑定",
                    kind="loopback_callback",
                    supports_manual_callback=True,
                    supports_reauth=True,
                    regions=["cn"],
                ),
                AuthFlowSpec(
                    id="snapshot",
                    label="桌面端 storage.json 导入",
                    description="读取本机 TRAECN 桌面客户端 storage.json 并解密 tc 密文",
                    kind="form",
                    regions=["cn"],
                    fields=[
                        FieldHint(name="alias", label="备注名称", placeholder="本机 TRAECN"),
                        FieldHint(name="storage_path", label="storage.json 路径（留空自动探测）", input_type="text"),
                    ],
                ),
                AuthFlowSpec(
                    id="manual",
                    label="手动 JWT 导入",
                    kind="form",
                    regions=["cn"],
                    fields=[
                        FieldHint(name="alias", label="备注名称"),
                        FieldHint(name="access_token", label="Cloud-IDE JWT", input_type="password", required=True),
                        FieldHint(name="device_id", label="Device ID (12-20位数字)", required=True),
                        FieldHint(name="machine_id", label="Machine ID", required=True),
                        FieldHint(name="refresh_token", label="Refresh Token (可选)", input_type="password"),
                    ],
                ),
            ],
            import_formats=[
                CredentialImportFormat(
                    id="trae_credential",
                    label="导入 trae-auth v1 JSON",
                    description="支持上传单个或多个导出的 trae-auth v1 凭据 JSON，或直接粘贴 JSON 内容，支持单账号凭据替换重登。",
                    input_mode="file_or_paste",
                    content_format="json",
                    accept=".json",
                    multiple=True,
                    supports_reauth=True,
                    regions=["cn"],
                    placeholder='{"type": "trae-auth", "version": 1, "account": {...}, "secrets": {...}}',
                    example='{\n  "type": "trae-auth",\n  "version": 1,\n  "account": {\n    "alias": "我的 TRAECN",\n    "uid": "uid-example",\n    "mode": "oauth",\n    "device_id": "123456789012345",\n    "machine_id": "machine-id"\n  },\n  "secrets": {\n    "access_token": "your-jwt-token",\n    "refresh_token": "your-refresh-token"\n  }\n}',
                ),
                CredentialImportFormat(
                    id="trae_storage",
                    label="导入桌面端 storage.json",
                    description="直接上传或粘贴本机 TRAE CN 桌面端 globalStorage/storage.json，自动解密 tc 密文（适用于 Docker 或远程部署）。",
                    input_mode="file_or_paste",
                    content_format="json",
                    accept=".json",
                    multiple=True,
                    supports_reauth=True,
                    regions=["cn"],
                    fields=[
                        FieldHint(name="alias", label="备注名称（可选）", placeholder="本机 TRAECN"),
                    ],
                    placeholder='{"iCubeAuthInfo://icube.cloudide": "tc...", "telemetry.machineId": "..."}',
                ),
            ],
            supports_export=True,
            account_actions=[
                AccountActionSpec(id="checkin_status", label="查询签到状态", supports_single=True, supports_batch=False, icon="info"),
                AccountActionSpec(
                    id="checkin",
                    label="WAL 幂等签到",
                    confirm_message="每日签到为严格一次 (At-Most-Once) 写前日志保护操作，确定立即执行吗？",
                    supports_single=True,
                    supports_batch=True,
                    icon="calendar-check",
                ),
                AccountActionSpec(id="checkin_history", label="60天签到记录", supports_single=True, supports_batch=False, icon="history"),
                AccountActionSpec(id="refresh", label="刷新令牌", supports_single=True, supports_batch=False, icon="refresh-cw"),
            ],
            settings_sections=[
                SettingsSectionSpec(
                    id="general",
                    title="连接与风控",
                    fields=[
                        FieldHint(name="allow_cross_account_failover", label="允许跨账号自动故障转移", input_type="boolean", description="默认关闭以严格避免风控扩散"),
                        FieldHint(name="max_concurrency", label="单账号并发上限 (1-8)", input_type="number", min_value=1, max_value=8),
                        FieldHint(name="checkin_enabled", label="启用自动签到调度", input_type="boolean"),
                        FieldHint(name="checkin_time", label="每日签到基准时间 (UTC+8)", input_type="time"),
                        FieldHint(name="checkin_jitter_seconds", label="确定性抖动秒数", input_type="number", min_value=0, max_value=7200),
                    ],
                )
            ],
            builtin_pages=[
                BuiltinPageSpec(
                    id="accounts",
                    label="TRAECN 账号",
                    title="TRAECN 账号与风控工作台",
                    description="管理唯一 Device ID 绑定、单号亲和防风控策略与 WAL Fail-Closed 幂等每日签到",
                    icon="shield",
                    kind="accounts",
                    show_in_sidebar=True,
                    sidebar_order=40,
                    show_health_card=True,
                    show_region_filter=False,
                    show_jobs_card=True,
                    columns=[
                        BuiltinColumnSpec(key="kind", label="导入方式", format="badge"),
                        BuiltinColumnSpec(key="device_id", label="唯一 Device ID", format="mono"),
                        BuiltinColumnSpec(key="last_checkin", label="WAL 签到状态", format="badge"),
                        BuiltinColumnSpec(key="extras.failover_policy", label="风控策略", format="badge"),
                    ],
                    inline_actions=["checkin_status", "checkin", "refresh"],
                    toolbar_actions=["checkin"],
                    banner="风控保护：TRAECN 默认启用单账号亲和且禁止跨账号故障转移；每日签到由 WAL 写前日志保护，网络异常进入 ambiguous 后不会重复发送。",
                )
            ],
        )

    async def get_builtin_page_data(
        self,
        page_id: str,  # noqa: ARG002
        accounts: list[AccountContext],
    ) -> BuiltinPagePayload:
        cfg = self.ctx.get_config() if self.ctx else TraeConfig()
        dev_cnt = sum(1 for a in accounts if a.device_id)
        ambiguous_cnt = sum(1 for a in accounts if str(a.state.get("last_checkin") or "") == "ambiguous")
        allow_fo = bool(getattr(cfg, "allow_cross_account_failover", False))
        policy_label = "允许故障转移" if allow_fo else "单号亲和"
        alerts: list[dict[str, str]] = []
        if ambiguous_cnt > 0:
            alerts.append(
                {
                    "title": f"发现 {ambiguous_cnt} 个待人工核查的签到账号",
                    "message": "这些账号在每日签到期间发生网络中断并已进入 ambiguous 状态，WAL 已阻止自动重发，请点击「查询签到状态」确认结果。",
                    "variant": "destructive",
                }
            )
        return BuiltinPagePayload(
            stats=[
                BuiltinStatSpec(id="devices", label="已绑定唯一设备", value=str(dev_cnt), description="严格限制 Device ID 唯一"),
                BuiltinStatSpec(id="failover", label="跨号故障转移", value="开启" if allow_fo else "关闭", description="默认关闭以防风控扩散"),
                BuiltinStatSpec(id="concurrency", label="单账号并发上限", value=str(getattr(cfg, "max_concurrency", 2)), description="保护上游风控配额"),
                BuiltinStatSpec(id="ambiguous", label="待核查 (ambiguous)", value=str(ambiguous_cnt), description="WAL Fail-Closed 保护"),
            ],
            alerts=alerts,
            row_extras={a.id: {"failover_policy": policy_label} for a in accounts},
        )

    def resolve_model_alias(self, requested_id: str) -> tuple[str, str | None] | None:
        low = requested_id.lower()
        if low.startswith("traecn/"):
            return requested_id[7:], "cn"
        if low.startswith("trae/"):
            return requested_id[5:], "cn"
        return None

    async def fetch_models(
        self,
        account: AccountContext | None,
        *,
        region: str = "cn",
        force: bool = False,  # noqa: ARG002
    ) -> list[ModelDescriptor]:
        if account is None or self.ctx is None:
            return []
        cfg = self.ctx.get_config()
        url = f"{cfg.agent_base.rstrip('/')}/api/ide/v1/get_detail_param"
        token = str(account.secrets.get("access_token") or "")
        body = {
            "function": "chat_v3",
            "config_names": None,
            "need_prompt": False,
            "current_config_info": None,
            "poly_prompt": True,
            "mode_type": None,
            "agent_type": None,
        }
        resp = await self.ctx.http_client.post(
            url,
            json=body,
            headers=_chat_headers(cfg, account, token, accept="application/json, text/plain, */*"),
        )
        if resp.status_code != 200:
            return []
        raw = resp.json()
        items = raw.get("config_info_list") if isinstance(raw, dict) else []
        out: list[ModelDescriptor] = []
        for item in items if isinstance(items, list) else []:
            if not isinstance(item, dict):
                continue
            if item.get("usage") != "chat_completion" or item.get("is_invisible_to_user") or item.get("config_switch") is False:
                continue
            cname = str(item.get("config_name") or "")
            if not cname:
                continue
            if not hasattr(self, "_catalog_by_name"):
                self._catalog_by_name = {}
            self._catalog_by_name[cname] = item
            dcfg = item.get("display_config") or {}
            rcfg = item.get("reasoning_effort_config") or {}
            ctx_map = item.get("context_window_tokens") or {}
            details = item.get("model_detail_list") or []
            max_out = int(details[0].get("max_tokens") or 0) if details and isinstance(details[0], dict) else None
            max_ctx = int(ctx_map.get("max") or ctx_map.get("dev") or ctx_map.get("default") or 0) or None
            efforts = [str(x) for x in (rcfg.get("options") or [])]
            billing = dcfg.get("billing") or dcfg.get("credit") or item.get("billing") or item.get("credit_cost") or item.get("price_factor")
            desc = str(dcfg.get("description") or dcfg.get("desc") or dcfg.get("intro") or item.get("description") or "")
            if not desc:
                bits = [str(dcfg.get("display_name") or cname)]
                if billing is not None:
                    bits.append(f"计费 {billing}")
                if max_ctx:
                    bits.append(f"最大上下文 {max_ctx}")
                if efforts:
                    bits.append("思考强度 " + "/".join(efforts))
                desc = "，".join(bits)
            try:
                credit_mul = float(billing) if isinstance(billing, (int, float)) else None
            except (TypeError, ValueError):
                credit_mul = None
            out.append(
                ModelDescriptor(
                    id=cname,
                    display_name=str(dcfg.get("display_name") or cname),
                    region=region,
                    context_window=max_ctx,
                    max_output_tokens=max_out or None,
                    supports_tools=bool(_extra_config_of(item).get("native_function_call", True)),
                    supports_reasoning=bool(rcfg.get("support_thinking")),
                    reasoning_efforts=efforts,
                    default_reasoning_effort=rcfg.get("default_level"),
                    supports_vision=bool(dcfg.get("multimodal")),
                    is_default=bool(item.get("is_default")),
                    credit_multiplier=credit_mul,
                    description=desc,
                    aliases=[f"{cname}__dev"],
                    raw=item,
                )
            )
        return out

    async def prepare_request(self, account: AccountContext, req: CanonicalChatRequest) -> PreparedRequest:
        cfg = self.ctx.get_config() if self.ctx else TraeConfig()
        low = req.model.lower()
        bare = req.model[7:] if low.startswith("traecn/") else (req.model[5:] if low.startswith("trae/") else req.model)
        if bare.endswith("__dev"):
            config_name = bare[: -len("__dev")]
            model_name = bare
        else:
            config_name = bare
            model_name = f"{bare}__dev"
        messages = _convert_messages(req.messages)
        body: dict[str, Any] = {
            "function": "chat_v3",
            "model": model_name,
            "model_name": model_name,
            "config_name": config_name,
            "config_source": 1,
            "is_custom_model": False,
            "provider": "",
            "messages": messages,
            "stream": True,
        }
        rec = getattr(self, "_catalog_by_name", {}).get(config_name) or {}
        ctx_map = rec.get("context_window_tokens") if isinstance(rec, dict) else {}
        max_ctx = int((ctx_map or {}).get("max") or (ctx_map or {}).get("dev") or 0)
        if max_ctx:
            body["context_window"] = max_ctx
            body["max_mode"] = True
        if req.tools:
            converted_tools = []
            for t in req.tools:
                if t.get("type") == "function" and isinstance(t.get("function"), dict):
                    fn = dict(t["function"])
                    params = fn.get("parameters")
                    # Upstream rejects dict parameters with HTTP 400 — MUST serialize to JSON string!
                    if not isinstance(params, str):
                        fn["parameters"] = json.dumps(params or {"type": "object", "properties": {}}, ensure_ascii=False)
                    converted_tools.append({"type": "function", "function": fn})
            if converted_tools:
                body["tools"] = converted_tools
                if req.tool_choice is not None:
                    body["tool_choice"] = req.tool_choice
        if req.temperature is not None:
            body["temperature"] = req.temperature
        if req.top_p is not None:
            body["top_p"] = req.top_p
        if req.max_tokens or req.max_completion_tokens:
            body["max_tokens"] = int(req.max_tokens or req.max_completion_tokens)
        if req.reasoning_effort:
            effort = str(req.reasoning_effort).lower()
            rec = getattr(self, "_catalog_by_name", {}).get(config_name) or {}
            options = [str(x) for x in ((rec.get("reasoning_effort_config") or {}).get("options") or [])]
            if options and effort not in options:
                effort = options[-1]
            body["reasoning_effort"] = effort

        token = str(account.secrets.get("access_token") or "")
        url = f"{cfg.agent_base.rstrip('/')}/api/agent/v3/llm_utils_chat"
        headers = _chat_headers(cfg, account, token)
        return PreparedRequest(
            url=url,
            method="POST",
            headers=headers,
            body=json.dumps(body, ensure_ascii=False).encode("utf-8"),
            model_id=bare,
        )

    def classify_error(
        self,
        *,
        http_status: int,
        body: bytes | str | dict[str, Any],
        headers: dict[str, str] | None = None,  # noqa: ARG002
        model_id: str | None = None,
    ) -> UpstreamError:
        text = body.decode("utf-8", errors="replace") if isinstance(body, bytes) else (
            json.dumps(body, ensure_ascii=False) if isinstance(body, dict) else str(body)
        )
        code: int | None = None
        try:
            obj = json.loads(text)
            if isinstance(obj, dict) and obj.get("code") is not None:
                code = int(obj["code"])
        except Exception:
            pass
        if http_status in (401, 403) or (code is not None and code in _AUTH_CODES):
            return UpstreamError(UpstreamErrorKind.AUTH, text[:300], http_status=401, upstream_code=str(code or http_status), model_id=model_id)
        if code == 4008:
            return UpstreamError(UpstreamErrorKind.HARD_CREDIT, text[:300], http_status=429, upstream_code="4008", model_id=model_id)
        if code == 4011 or http_status == 429:
            return UpstreamError(UpstreamErrorKind.SOFT_RATE, text[:300], http_status=429, upstream_code=str(code or 429), model_id=model_id)
        if code in (4015, 4019):
            return UpstreamError(UpstreamErrorKind.CLIENT, f"TRAECN risk control ({code}): {text[:200]}", http_status=403, upstream_code=str(code), model_id=model_id)
        if code in (4023, 3004):
            return UpstreamError(UpstreamErrorKind.BAD_PARAMS, text[:300], http_status=400, upstream_code=str(code), model_id=model_id)
        if http_status >= 500:
            return UpstreamError(UpstreamErrorKind.SERVER, text[:300], http_status=http_status, upstream_code=str(code or http_status), model_id=model_id)
        return UpstreamError(UpstreamErrorKind.CLIENT, text[:300], http_status=http_status or 400, upstream_code=str(code or ""), model_id=model_id)

    async def stream_chat(self, account: AccountContext, prepared: PreparedRequest) -> AsyncIterator[StreamEvent]:  # noqa: ARG002
        assert self.ctx is not None
        last_usage: UsageData | None = None
        seen_tool = False
        async with self.ctx.http_client.stream(
            prepared.method, prepared.url, headers=prepared.headers, content=prepared.body
        ) as resp:
            if resp.status_code != 200:
                raw = await resp.aread()
                raise self.classify_error(http_status=resp.status_code, body=raw, model_id=prepared.model_id)

            event_name = ""
            async for raw_line in resp.aiter_lines():
                line = raw_line.strip()
                if not line:
                    event_name = ""
                    continue
                if line.startswith("event:"):
                    event_name = line[6:].strip()
                    continue
                if not line.startswith("data:"):
                    continue
                data_str = line[5:].strip()
                if event_name in ("metadata", "timing_cost", "extra_info"):
                    continue
                try:
                    data = json.loads(data_str)
                except ValueError:
                    continue
                if event_name == "error":
                    raise self.classify_error(http_status=200, body=data, model_id=prepared.model_id)
                if event_name in ("token_usage", "usage", "notify_usage"):
                    last_usage = UsageData(
                        prompt_tokens=int(data.get("prompt_tokens", 0) or 0),
                        completion_tokens=int(data.get("completion_tokens", 0) or 0),
                        total_tokens=int(data.get("total_tokens", 0) or 0),
                        cached_tokens=int(data.get("cache_read_input_tokens", 0) or 0),
                        cache_creation_tokens=int(data.get("cache_creation_input_tokens", 0) or 0),
                        reasoning_tokens=int(data.get("reasoning_tokens", 0) or 0),
                    )
                    continue
                if event_name == "done":
                    fr = str(data.get("finish_reason") or "stop")
                    if seen_tool and fr != "length":
                        fr = "tool_calls"
                    yield StreamEvent(kind=StreamEventKind.FINISH, finish_reason=fr, usage=last_usage)
                    yield StreamEvent(kind=StreamEventKind.DONE)
                    return

                tcs = None
                if isinstance(data.get("tool_calls"), list) and data["tool_calls"]:
                    seen_tool = True
                    tcs = []
                    for tc in data["tool_calls"]:
                        fn_obj = tc.get("function_call") or tc.get("function") or {}
                        tcs.append(
                            {
                                "index": int(tc.get("index", 0)),
                                "id": tc.get("id", ""),
                                "type": "function",
                                "function": {
                                    "name": fn_obj.get("name", ""),
                                    "arguments": fn_obj.get("arguments") or tc.get("partial_arguments") or "",
                                },
                            }
                        )
                yield StreamEvent(
                    kind=StreamEventKind.DELTA,
                    content=data.get("response") or data.get("content"),
                    reasoning_content=data.get("reasoning_content"),
                    tool_calls=tcs,
                )

            yield StreamEvent(kind=StreamEventKind.FINISH, finish_reason="tool_calls" if seen_tool else "stop", usage=last_usage)
            yield StreamEvent(kind=StreamEventKind.DONE)

    def account_needs_refresh(self, account: AccountContext, skew_seconds: int) -> bool:
        if account.kind != "oauth":
            return False
        exp = int(account.secrets.get("expires_at") or 0)
        return exp > 0 and (exp - int(time.time() * 1000) <= skew_seconds * 1000)

    async def refresh_account(self, account: AccountContext, *, force: bool = False) -> RefreshOutcome:  # noqa: ARG002
        assert self.ctx is not None
        if account.kind == "snapshot":
            sp = str(account.secrets.get("storage_path") or "")
            if sp and Path(sp).is_file():
                parsed = parse_desktop_storage(Path(sp))
                if parsed["access_token"] != account.secrets.get("access_token"):
                    return RefreshOutcome(updated=True, secrets={**account.secrets, **parsed})
            return RefreshOutcome(updated=False, mark_reauth=True, error="Desktop storage token expired; relogin in TRAECN IDE")
        if account.kind != "oauth":
            return RefreshOutcome(updated=False, mark_reauth=True, error="Manual token expired")

        cfg = self.ctx.get_config()
        sec = dict(account.secrets)
        rt = str(sec.get("refresh_token") or "")
        priv_pem = str(sec.get("private_key_pem") or "")
        if not rt or not priv_pem:
            return RefreshOutcome(updated=False, mark_reauth=True, error="Missing refresh_token or EC private key")
        proof = make_device_proof(cfg.client_id, rt, priv_pem)
        url = f"{cfg.api_base.rstrip('/')}/trae/api/v3/oauth/ExchangeToken"
        body = {
            "ClientID": cfg.client_id,
            "ClientSecret": "",
            "RefreshToken": rt,
            "DeviceInfo": sec.get("device_info") or {},
            "DeviceProof": proof,
        }
        resp = await self.ctx.http_client.post(url, json=body)
        if resp.status_code != 200:
            return RefreshOutcome(updated=False, mark_reauth=True, error=f"ExchangeToken HTTP {resp.status_code}")
        data = resp.json()
        res = data.get("Result") or data.get("Data") or data
        new_at = str(res.get("Token") or res.get("token") or res.get("access_token") or "")
        if not new_at:
            return RefreshOutcome(updated=False, mark_reauth=True, error="No token in ExchangeToken response")
        sec["access_token"] = new_at
        if res.get("RefreshToken") or res.get("refresh_token"):
            sec["refresh_token"] = str(res.get("RefreshToken") or res.get("refresh_token"))
        claims = jwt_claims(new_at)
        if isinstance(claims.get("exp"), (int, float)):
            sec["expires_at"] = int(claims["exp"] * 1000)
        return RefreshOutcome(updated=True, secrets=sec)

    async def start_auth_flow(
        self,
        flow_id: str,
        params: dict[str, Any],
        *,
        region: str = "cn",
        target_account: AccountContext | None = None,
    ) -> AuthFlowSession:
        assert self.ctx is not None
        cfg = self.ctx.get_config()
        sid = str(uuid.uuid4())
        now = time.time()

        if flow_id == "snapshot":
            sp_raw = str(params.get("storage_path") or "").strip()
            target_path = Path(sp_raw) if sp_raw else next((p for p in default_storage_paths() if p.is_file()), None)
            if not target_path or not target_path.is_file():
                raise ValueError("未找到本机 TRAECN storage.json，请手动指定路径")
            parsed = parse_desktop_storage(target_path)
            bundle = ImportedAccountBundle(
                external_uid=parsed["uid"] or None,
                region="cn",
                alias=str(params.get("alias") or "TRAECN Desktop"),
                kind="snapshot",
                device_id=parsed["device_id"],
                secrets={**parsed, "storage_path": str(target_path)},
            )
            return AuthFlowSession(
                session_id=sid, plugin_id=self.manifest.id, flow_id=flow_id, region=region,
                status="pending", message="正在导入桌面端凭证...", created_at=now, expires_at=now + 60,
                metadata={"bundle": bundle.model_dump(mode="json")},
            )

        if flow_id == "manual":
            tok = str(params.get("access_token") or "").strip()
            did = str(params.get("device_id") or "").strip()
            mid = str(params.get("machine_id") or "").strip()
            if not tok or not re.fullmatch(r"\d{12,20}", did):
                raise ValueError("需要有效的 JWT 与 12-20 位数字 device_id")
            claims = jwt_claims(tok)
            data = claims.get("data") if isinstance(claims.get("data"), dict) else {}
            uid = str(claims.get("user_id") or claims.get("uid") or data.get("user_id") or data.get("id") or "")
            bundle = ImportedAccountBundle(
                external_uid=uid or None,
                region="cn",
                alias=str(params.get("alias") or uid[:8] or "TRAECN Manual"),
                kind="manual",
                device_id=did,
                secrets={
                    "access_token": tok,
                    "refresh_token": str(params.get("refresh_token") or ""),
                    "device_id": did,
                    "machine_id": mid or secrets.token_hex(32),
                    "uid": uid,
                    "expires_at": int(claims["exp"] * 1000) if isinstance(claims.get("exp"), (int, float)) else 0,
                },
            )
            return AuthFlowSession(
                session_id=sid, plugin_id=self.manifest.id, flow_id=flow_id, region=region,
                status="pending", message="正在保存手动导入凭证...", created_at=now, expires_at=now + 60,
                metadata={"bundle": bundle.model_dump(mode="json")},
            )

        verifier, challenge = pkce_pair()
        priv_pem, pub_pem = generate_ec_keypair()
        device_id = str(secrets.randbelow(9 * 10**14) + 10**14)
        machine_id = secrets.token_hex(32)
        cb_url = "http://127.0.0.1:18924/authorize"
        loopback_note = _probe_loopback()
        auth_url = "https://www.trae.cn/authorization?" + urlencode(
            {
                "login_version": "1",
                "auth_from": "trae",
                "login_channel": "native_ide",
                "plugin_version": "2.3.118016",
                "auth_type": "local",
                "client_id": cfg.client_id,
                "redirect": "0",
                "login_trace_id": sid,
                "auth_callback_url": cb_url,
                "machine_id": machine_id,
                "device_id": device_id,
                "x_machine_id": machine_id,
                "x_device_id": device_id,
                "x_app_version": cfg.ide_version,
                "x_app_type": "stable",
                "x_device_brand": "PC",
                "x_device_type": "windows",
                "x_os_version": "Windows 10",
                "doubao_passport": "1",
                "loginScope": "toc",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            }
        )
        self._oauth_sessions[sid] = {
            "verifier": verifier, "priv_pem": priv_pem, "pub_pem": pub_pem,
            "device_id": device_id, "machine_id": machine_id, "alias": str(params.get("alias") or ""),
            "target_id": target_account.id if target_account else None,
        }
        return AuthFlowSession(
            session_id=sid, plugin_id=self.manifest.id, flow_id=flow_id, region=region,
            target_account_id=target_account.id if target_account else None,
            status="pending", auth_url=auth_url, callback_url=cb_url,
            message=f"在浏览器登录个人版 TRAECN 后，将跳转的回调 URL 粘贴至此提交。{loopback_note}",
            created_at=now, expires_at=now + 600,
        )

    async def poll_auth_flow(self, session: AuthFlowSession) -> AuthFlowPollResult:
        if session.flow_id in ("snapshot", "manual"):
            b = session.metadata.get("bundle")
            if isinstance(b, dict):
                return AuthFlowPollResult(status="completed", message="账号已添加", account_bundle=ImportedAccountBundle.model_validate(b))
        return AuthFlowPollResult(status="pending", message="等待粘贴并提交回调 URL...")

    async def submit_auth_callback(self, session: AuthFlowSession, callback_url: str) -> AuthFlowPollResult:
        assert self.ctx is not None
        st = self._oauth_sessions.get(session.session_id)
        if not st:
            return AuthFlowPollResult(status="expired", message="OAuth session expired")
        cfg = self.ctx.get_config()
        diagnosis = diagnose_callback_url(callback_url)
        if diagnosis:
            raise ValueError(f"回调 URL 自检失败：{diagnosis}")
        parsed = urlsplit(callback_url.strip())
        qs = parse_qs(parsed.query)
        if parsed.fragment:
            frag = parse_qs(parsed.fragment)
            for k, v in frag.items():
                qs.setdefault(k, v)
        code = (qs.get("AuthCode") or qs.get("authCode") or qs.get("auth_code") or [""])[0]
        if not code:
            code = _extract_trae_auth_code(callback_url)
        if not code:
            raw_info = (qs.get("authCodeInfo") or qs.get("auth_code_info") or [""])[0]
            if raw_info:
                try:
                    info_obj = json.loads(raw_info)
                    if isinstance(info_obj, dict):
                        code = str(info_obj.get("AuthCode") or info_obj.get("authCode") or info_obj.get("auth_code") or "")
                except Exception:
                    code = ""
        user_jwt_raw = (qs.get("userJwt") or qs.get("user_jwt") or [""])[0]
        direct_token = ""
        direct_refresh = ""
        if not code and user_jwt_raw:
            try:
                jwt_obj = json.loads(user_jwt_raw)
            except Exception:
                jwt_obj = {"Token": user_jwt_raw} if user_jwt_raw.count(".") == 2 else {}
            if isinstance(jwt_obj, dict):
                direct_token = str(jwt_obj.get("Token") or jwt_obj.get("token") or jwt_obj.get("access_token") or jwt_obj.get("userJwt") or "")
                direct_refresh = str(jwt_obj.get("RefreshToken") or jwt_obj.get("refresh_token") or jwt_obj.get("refreshToken") or "")
        if not code and not direct_token:
            raise ValueError("回调 URL 中未找到 AuthCode / authCodeInfo / userJwt")
        device_info = {
            "DeviceID": st["device_id"], "PlatformCode": "IDE_PC", "DeviceType": "PC",
            "DeviceName": "Windows", "DeviceBrand": "Windows", "DeviceCPU": "x86_64",
            "OSInfo": "Windows", "OSVersion": "10.0.26100", "ClientVersion": cfg.ide_version,
            "MachineID": st["machine_id"], "DevicePublicKey": st["pub_pem"],
        }
        if direct_token:
            at = direct_token
            rt = direct_refresh
        else:
            resp = await self.ctx.http_client.post(
                f"{cfg.api_base.rstrip('/')}/trae/api/v3/oauth/ExchangeToken",
                json={"ClientID": cfg.client_id, "AuthCode": code, "CodeVerifier": st["verifier"], "DeviceInfo": device_info, "IDEVersion": cfg.ide_version},
            )
            if resp.status_code != 200:
                raise ValueError(f"ExchangeToken HTTP {resp.status_code}")
            data = resp.json()
            res = data.get("Result") or data.get("Data") or data
            at = str(res.get("Token") or res.get("token") or res.get("access_token") or "")
            rt = str(res.get("RefreshToken") or res.get("refresh_token") or "")
            if not at:
                raise ValueError("No access token in response")
        # Enforce personal CN (toC) identity
        info_r = await self.ctx.http_client.post(
            f"{cfg.api_base.rstrip('/')}/cloudide/api/v3/trae/GetUserInfo",
            headers={"x-cloudide-token": at},
            json={"ReqSource": "IDE"},
        )
        info = info_r.json() if info_r.status_code == 200 else {}
        if isinstance(info, dict) and not is_personal_cn_identity(info.get("Result") or info):
            raise ValueError("Only personal TRAECN (toC) accounts are supported")
        claims = jwt_claims(at)
        d = claims.get("data") if isinstance(claims.get("data"), dict) else {}
        uid = str(claims.get("user_id") or claims.get("uid") or d.get("user_id") or d.get("id") or "")
        self._oauth_sessions.pop(session.session_id, None)
        return AuthFlowPollResult(
            status="completed",
            message="TRAECN 授权成功",
            reauth_account_id=st["target_id"],
            account_bundle=ImportedAccountBundle(
                external_uid=uid or None,
                region="cn",
                alias=st["alias"] or uid[:8] or "TRAECN OAuth",
                kind="oauth" if rt else "manual",
                device_id=st["device_id"],
                secrets={
                    "access_token": at, "refresh_token": rt, "uid": uid,
                    "device_id": st["device_id"], "machine_id": st["machine_id"],
                    "private_key_pem": st["priv_pem"], "public_key_pem": st["pub_pem"],
                    "device_info": device_info,
                    "expires_at": int(claims["exp"] * 1000) if isinstance(claims.get("exp"), (int, float)) else 0,
                },
            ),
        )

    async def cancel_auth_flow(self, session: AuthFlowSession) -> None:
        self._oauth_sessions.pop(session.session_id, None)

    async def import_account(self, format_id: str, payload: dict[str, Any]) -> list[ImportedAccountBundle]:
        if format_id not in ("trae_credential", "trae_storage"):
            raise NotImplementedError(f"不支持的 TRAECN 导入格式：{format_id}")

        raw_docs = extract_import_json_documents(payload)
        params = payload.get("params") if isinstance(payload.get("params"), dict) else {}

        if format_id == "trae_storage":
            alias_override = str(params.get("alias") or payload.get("alias") or "").strip()
            bundles: list[ImportedAccountBundle] = []
            for doc in raw_docs:
                if not isinstance(doc, dict):
                    raise ValueError("storage.json 内容必须是 JSON 对象")
                try:
                    parsed = parse_desktop_storage_doc(doc)
                except ValueError as exc:
                    raise ValueError(f"解析桌面端 storage.json 失败：{exc}") from None
                uid = str(parsed.get("uid") or "").strip()
                bundles.append(
                    ImportedAccountBundle(
                        external_uid=uid or None,
                        region="cn",
                        alias=alias_override or uid or "TRAECN",
                        kind="manual",
                        device_id=str(parsed.get("device_id") or "") or None,
                        checkin_enabled=False,
                        secrets={
                            "access_token": parsed["access_token"],
                            "refresh_token": parsed.get("refresh_token", ""),
                            "device_id": parsed["device_id"],
                            "machine_id": parsed["machine_id"],
                            "expires_at": int(parsed.get("expires_at") or 0),
                        },
                    )
                )
            return bundles

        items: list[dict[str, Any]] = []
        for doc in raw_docs:
            if isinstance(doc, list):
                items.extend(x for x in doc if isinstance(x, dict))
            elif isinstance(doc, dict) and isinstance(doc.get("accounts"), list):
                items.extend(x for x in doc["accounts"] if isinstance(x, dict))
            elif isinstance(doc, dict):
                items.append(doc)
        if not items:
            raise ValueError("未在导入内容中找到有效的 TRAECN 凭据对象")

        bundles = []
        for doc in items:
            if doc.get("type") != "trae-auth":
                raise ValueError("TRAECN 凭据 JSON 的 type 字段必须为 'trae-auth'")
            acc = doc.get("account") if isinstance(doc.get("account"), dict) else {}
            sec = doc.get("secrets") if isinstance(doc.get("secrets"), dict) else {}
            at = str(sec.get("access_token") or "").strip()
            rt = str(sec.get("refresh_token") or "").strip()
            if not (at or rt):
                raise ValueError("TRAECN 凭据 secrets 中缺少 access_token 或 refresh_token")
            mode = "manual" if acc.get("mode") == "snapshot" else str(acc.get("mode") or "manual")
            dev_id = str(acc.get("device_id") or sec.get("device_id") or "").strip()
            machine_id = str(acc.get("machine_id") or sec.get("machine_id") or "").strip()
            bundles.append(
                ImportedAccountBundle(
                    external_uid=str(acc.get("uid") or "").strip() or None,
                    region="cn",
                    alias=str(acc.get("alias") or "TRAECN"),
                    kind=mode,
                    device_id=dev_id or None,
                    checkin_enabled=False,
                    secrets={**sec, "access_token": at, "refresh_token": rt, "device_id": dev_id, "machine_id": machine_id},
                )
            )
        return bundles

    async def export_account(self, account: AccountContext) -> ExportedCredentialFile:
        doc = {
            "type": "trae-auth",
            "version": 1,
            "account": {
                "id": account.id, "alias": account.alias, "uid": account.external_uid,
                "mode": account.kind, "device_id": account.device_id,
                "machine_id": account.secrets.get("machine_id", ""),
            },
            "secrets": {
                k: v for k, v in account.secrets.items()
                if k not in ("storage_path", "storage_fingerprint")
            },
        }
        return ExportedCredentialFile(
            filename=f"trae-auth-{account.id[:8]}.json",
            content=json.dumps(doc, ensure_ascii=False, indent=2).encode("utf-8"),
        )

    async def execute_action(
        self, action_id: str, account: AccountContext | None, params: dict[str, Any]  # noqa: ARG002
    ) -> ActionResult:
        if account is None or self.ctx is None:
            return ActionResult(ok=False, message="Account required")
        if action_id == "checkin_status":
            cfg = self.ctx.get_config()
            r = await self.ctx.http_client.post(
                f"{cfg.api_base.rstrip('/')}/trae/api/v2/ug/checkin_credits/status",
                json={"req_source": 1},
                headers=_checkin_headers(cfg, account, str(account.secrets.get("access_token") or "")),
            )
            data = r.json() if r.text else {}
            return ActionResult(ok=r.status_code == 200, message=f"checked_in={data.get('checked_in')}, credits={data.get('credits')}", data=data)
        if action_id == "checkin_history":
            # Fixed standalone bug: ALWAYS return normalized list under `days`
            rows = await self.ctx.wal_journal.list_recent(account.id, limit=60)
            return ActionResult(ok=True, message=f"共 {len(rows)} 条记录", data={"days": rows})
        if action_id == "checkin":
            return await self._wal_checkin(account)
        if action_id == "refresh":
            out = await self.refresh_account(account, force=True)
            if out.updated and out.secrets:
                await self.ctx.save_account_secrets(account.id, out.secrets, increment_generation=True)
                return ActionResult(ok=True, message="刷新成功")
            return ActionResult(ok=False, message=out.error or "刷新失败")
        return ActionResult(ok=False, message=f"Unknown action: {action_id}")

    async def _wal_checkin(self, account: AccountContext) -> ActionResult:
        """At-most-once write-ahead journal state machine (fail-closed!)."""
        assert self.ctx is not None
        cfg = self.ctx.get_config()
        biz_date = _beijing_today()
        try:
            existing = await self.ctx.wal_journal.get(account.id, biz_date)
        except JournalCorruptError as exc:
            return ActionResult(ok=False, status="corrupt", message=f"WAL 日志损坏，拒绝重复签到: {exc}")

        if existing:
            st = existing["state"]
            if st in ("claim_attempting", "claim_sent"):
                # Reconcile via status ONLY — NEVER resend claim!
                return await self._reconcile_checkin(account, biz_date, existing)
            if st in _TERMINAL_CHECKIN_STATES:
                return ActionResult(ok=st in ("confirmed", "already_checked"), status=st, message=f"今日状态: {st}", data=existing)

        token = str(account.secrets.get("access_token") or "")
        hdrs = _checkin_headers(cfg, account, token)
        base = cfg.api_base.rstrip("/")
        # 1. Pre-check status
        sr = await self.ctx.http_client.post(f"{base}/trae/api/v2/ug/checkin_credits/status", json={"req_source": 1}, headers=hdrs)
        sdata = sr.json() if sr.status_code == 200 else {}
        if sdata.get("enable") is False:
            await self.ctx.wal_journal.put(account.id, biz_date, "disabled", sdata)
            return ActionResult(ok=True, status="disabled", message="签到活动未启用", state_patch={"last_checkin": "disabled", "last_checkin_at": biz_date})
        if sdata.get("checked_in") is True:
            await self.ctx.wal_journal.put(account.id, biz_date, "already_checked", sdata)
            return ActionResult(ok=True, status="already_checked", message="今日已签到", state_patch={"last_checkin": "already_checked", "last_checkin_at": biz_date})

        # 2. WRITE-AHEAD flush BEFORE network claim!
        attempt_id = uuid.uuid4().hex
        await self.ctx.wal_journal.put(account.id, biz_date, "claim_attempting", {"started_at": time.time()}, attempt_id=attempt_id)

        # 3. Single claim attempt (no retry!)
        try:
            cr = await self.ctx.http_client.post(f"{base}/trae/api/v2/ug/checkin_credits/claim", json={"req_source": 1}, headers=hdrs)
        except Exception as exc:
            await self.ctx.wal_journal.put(account.id, biz_date, "ambiguous", {"error": str(exc)}, attempt_id=attempt_id)
            return ActionResult(ok=False, status="ambiguous", message=f"请求结果不确定（已锁定防重发）: {exc}", state_patch={"last_checkin": "ambiguous", "last_checkin_at": biz_date})

        cdata = cr.json() if cr.text else {}
        if cr.status_code != 200 or cdata.get("code") not in (None, 0, "0"):
            await self.ctx.wal_journal.put(account.id, biz_date, "failed", {"http": cr.status_code, "data": cdata}, attempt_id=attempt_id)
            return ActionResult(ok=False, status="failed", message=str(cdata.get("message") or f"HTTP {cr.status_code}"), state_patch={"last_checkin": "failed", "last_checkin_at": biz_date})

        await self.ctx.wal_journal.put(account.id, biz_date, "claim_sent", cdata, attempt_id=attempt_id)
        return await self._reconcile_checkin(account, biz_date, {"attempt_id": attempt_id})

    async def _reconcile_checkin(self, account: AccountContext, biz_date: str, existing: dict[str, Any]) -> ActionResult:
        assert self.ctx is not None
        cfg = self.ctx.get_config()
        sr = await self.ctx.http_client.post(
            f"{cfg.api_base.rstrip('/')}/trae/api/v2/ug/checkin_credits/status",
            json={"req_source": 1},
            headers=_checkin_headers(cfg, account, str(account.secrets.get("access_token") or "")),
        )
        sdata = sr.json() if sr.status_code == 200 else {}
        if sdata.get("checked_in") is True:
            await self.ctx.wal_journal.put(account.id, biz_date, "confirmed", sdata, attempt_id=existing.get("attempt_id"))
            return ActionResult(
                ok=True, status="confirmed", message=f"签到已确认 (credits={sdata.get('credits')})",
                state_patch={"last_checkin": "confirmed", "last_checkin_at": biz_date, "last_checkin_credits": sdata.get("credits")},
            )
        await self.ctx.wal_journal.put(account.id, biz_date, "ambiguous", sdata, attempt_id=existing.get("attempt_id"))
        return ActionResult(
            ok=False, status="ambiguous", message="签到待确认（已记录 WAL 防重复提交）",
            state_patch={"last_checkin": "ambiguous", "last_checkin_at": biz_date},
        )

    async def get_account_detail_sections(self, account: AccountContext) -> list[DetailSection]:
        return [
            DetailSection(
                id="meta",
                title="TRAECN 账号与风控信息",
                kind="kv_grid",
                data={
                    "认证模式": account.kind,
                    "Device ID": account.device_id or "-",
                    "最近签到": account.state.get("last_checkin") or "未签到",
                    "路由策略": "跨号故障转移" if self.allow_cross_account_failover() else "严格单账号亲和",
                },
            )
        ]

    def get_scheduled_jobs(self) -> list[ScheduledJobSpec]:
        cfg = self.ctx.get_config() if self.ctx else TraeConfig()
        ct = str(getattr(cfg, "checkin_time", "09:05"))
        try:
            hh, mm = [int(x) for x in ct.split(":", 1)]
        except Exception:
            hh, mm = 9, 5
        return [
            ScheduledJobSpec(
                id="daily_checkin",
                label="TRAECN WAL 幂等每日签到",
                trigger="cron",
                cron=f"{mm} {hh} * * *",
                timezone=str(getattr(cfg, "timezone", "Asia/Shanghai")),
                enabled=bool(getattr(cfg, "checkin_enabled", True)),
                handler_name="run_scheduled_job",
            )
        ]

    async def run_scheduled_job(self, job_id: str) -> dict[str, Any]:
        if job_id != "daily_checkin" or self.ctx is None:
            return {"skipped": True}
        accounts = await self.ctx.get_accounts(enabled_only=True)
        done = 0
        for acc in accounts:
            if acc.reauth_required or not acc.checkin_enabled:
                continue
            res = await self._wal_checkin(acc)
            if res.state_patch:
                await self.ctx.update_account_state(acc.id, res.state_patch)
            done += 1
        return {"processed": done}
