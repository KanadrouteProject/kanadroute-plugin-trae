"""TRAE CN plugin configuration."""

from __future__ import annotations

from pydantic import BaseModel, Field


class TraeConfig(BaseModel):
    api_base: str = "https://api.trae.cn"
    agent_base: str = "https://trae-api-cn.mchost.guru"
    client_id: str = "ono9krqynydwx5"
    app_id: str = "6eefa01c-1036-4c7e-9ca5-d891f63bfcd8"
    ide_version: str = "3.4.36"
    ide_version_code: int = 20260901
    allow_cross_account_failover: bool = Field(
        default=False,
        description="默认严格单账号亲和（风控 4015/4019 时绝不自动切号）",
    )
    max_concurrency: int = Field(default=2, ge=1, le=8)
    checkin_enabled: bool = True
    checkin_time: str = "09:05"
    checkin_jitter_seconds: int = Field(default=600, ge=0, le=7200)
    timezone: str = "Asia/Shanghai"
