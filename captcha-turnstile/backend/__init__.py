"""Cloudflare Turnstile 验证码插件后端。

向验证码公共服务注册 Cloudflare Turnstile 适配器，并通过 verify Hook
调用 Turnstile siteverify 接口完成前端提交的 token 校验。
"""

from __future__ import annotations

from collections.abc import Mapping

from src.plugin_sdk import Plugin
from src.plugin_sdk.events import PluginEvent
from src.plugin_sdk.logger import Log
from src.plugin_sdk.security import mask_credential, safe_error
from src.plugin_sdk.services.captcha import register_adapter, unregister_adapter


plugin = Plugin("captcha-turnstile")
_VERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"


@plugin.lifecycle("load")
def on_load(ctx):
    """插件加载时注册 Cloudflare Turnstile 验证码适配器。"""
    register_adapter(_provider_definition(ctx))
    ctx.log.info("Cloudflare Turnstile 验证码适配器已加载")


@plugin.lifecycle("enable")
def on_enable(ctx):
    """插件启用时重新注册 Cloudflare Turnstile 验证码适配器。"""
    register_adapter(_provider_definition(ctx))
    ctx.log.info("Cloudflare Turnstile 验证码适配器已启用")


@plugin.lifecycle("disable")
def on_disable(_ctx):
    """插件禁用时注销 Cloudflare Turnstile 适配器。"""
    _unregister_provider()


@plugin.lifecycle("unload")
def on_unload(_ctx):
    """插件卸载时注销 Cloudflare Turnstile 适配器。"""
    _unregister_provider()


@plugin.event("system.setting_changed")
def on_setting_changed(ctx, event: PluginEvent):
    """监听系统设置变更事件，仅当 Turnstile 自身配置变化时重新注册适配器。"""
    changed = event.data.get("changed") if isinstance(event.data, Mapping) else ()
    if any(str(key).startswith("plugin.captcha-turnstile.") for key in (changed or ())):
        register_adapter(_provider_definition(ctx))


@plugin.plugin_hook("verify", description="验证 Cloudflare Turnstile token。")
def verify(ctx, token_payload=None, context=None, **_kwargs):
    """调用 Turnstile siteverify 接口验证前端提交的 token。

    Args:
        ctx: 插件上下文，提供 settings 配置与受控网络出口。
        token_payload: 前端提交的载荷，需包含 token 字段。
        context: 请求上下文，可携带客户端 ip。

    Returns:
        验证结果字典：success 表示是否通过，msg 为错误码汇总，
        raw 为原始响应。
    """
    payload = token_payload if isinstance(token_payload, Mapping) else {}
    request_context = context if isinstance(context, Mapping) else {}
    token = str(payload.get("token") or "").strip()
    if not token:
        return {"success": False, "msg": "missing token"}
    secret_key = str(ctx.settings.get("secret_key", "") or "")
    if not secret_key:
        return {"success": False, "msg": "missing secret_key"}
    try:
        response = ctx.network.post(
            "turnstile_verify",
            url=_VERIFY_URL,
            data={"secret": secret_key, "response": token, "remoteip": str(request_context.get("ip") or "")},
            timeout=10,
        )
    except Exception as exc:
        Log.warning(
            f"Cloudflare Turnstile 验证请求失败 (secret_key={mask_credential(secret_key)}): {safe_error(exc)}"
        )
        return {"success": False, "code": "CAPTCHA_PROVIDER_ERROR", "msg": safe_error(exc)}
    try:
        data = response.json()
    except Exception:
        data = {"success": False, "error-codes": [str(response.text)[:200]]}
    if not isinstance(data, Mapping):
        data = {"success": False, "error-codes": ["invalid provider response"]}
    return {
        "success": bool(data.get("success")),
        "msg": ",".join(str(item) for item in (data.get("error-codes") or ())),
        "raw": dict(data),
    }


def _unregister_provider() -> None:
    """注销 Cloudflare Turnstile 适配器，失败时仅记录警告。"""
    try:
        unregister_adapter("turnstile")
    except Exception as exc:
        Log.warning(f"注销 Cloudflare Turnstile 服务商失败: {safe_error(exc)}")


def _provider_definition(ctx) -> dict[str, object]:
    """构建 Cloudflare Turnstile 适配器定义，包含前端渲染配置与缺失配置项。"""
    missing = _missing_config(ctx)
    return {
        "id": "turnstile",
        "name": "Cloudflare Turnstile",
        "type": "turnstile",
        "plugin_id": "captcha-turnstile",
        "icon": "mdi-cloud-check-outline",
        "order": 20,
        "enabled": bool(ctx.settings.get("enabled", False)),
        "site_key": str(ctx.settings.get("site_key", "") or ""),
        "configured": not missing,
        "missing_config": missing,
        "verify_hook": "verify",
        "client_config": {
            "script_url": "https://challenges.cloudflare.com/turnstile/v0/api.js",
            "theme": str(ctx.settings.get("theme", "auto") or "auto"),
            "size": str(ctx.settings.get("size", "normal") or "normal"),
        },
        "i18n": {
            "zh-hans": {"name": "Cloudflare Turnstile", "description": "使用 Cloudflare Turnstile 完成登录验证码验证。"},
            "en": {"name": "Cloudflare Turnstile", "description": "Use Cloudflare Turnstile for login captcha verification。"},
        },
    }


def _missing_config(ctx) -> list[str]:
    """返回缺失的必填配置键列表（site_key、secret_key）。"""
    return [key for key in ("site_key", "secret_key") if not str(ctx.settings.get(key, "") or "")]
