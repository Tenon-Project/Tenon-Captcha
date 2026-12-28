"""腾讯云验证码插件后端。

向验证码公共服务注册腾讯云验证码适配器，并通过 verify Hook 以
TC3-HMAC-SHA256 签名调用 DescribeCaptchaResult 接口校验前端提交的
ticket 与 randstr。
"""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from collections.abc import Mapping

from src.plugin_sdk import Plugin
from src.plugin_sdk.events import PluginEvent
from src.plugin_sdk.logger import Log
from src.plugin_sdk.security import mask_credential, safe_error
from src.plugin_sdk.services.captcha import register_adapter, unregister_adapter


plugin = Plugin("captcha-tencent")
_HOST = "captcha.tencentcloudapi.com"


@plugin.lifecycle("load")
def on_load(ctx):
    """插件加载时注册腾讯云验证码适配器。"""
    register_adapter(_provider_definition(ctx))
    ctx.log.info("腾讯云验证码适配器已加载")


@plugin.lifecycle("enable")
def on_enable(ctx):
    """插件启用时重新注册腾讯云验证码适配器。"""
    register_adapter(_provider_definition(ctx))
    ctx.log.info("腾讯云验证码适配器已启用")


@plugin.lifecycle("disable")
def on_disable(_ctx):
    """插件禁用时注销腾讯云验证码适配器。"""
    _unregister_provider()


@plugin.lifecycle("unload")
def on_unload(_ctx):
    """插件卸载时注销腾讯云验证码适配器。"""
    _unregister_provider()


@plugin.event("system.setting_changed")
def on_setting_changed(ctx, event: PluginEvent):
    """监听系统设置变更事件，仅当腾讯云验证码自身配置变化时重新注册适配器。"""
    changed = event.data.get("changed") if isinstance(event.data, Mapping) else ()
    if any(str(key).startswith("plugin.captcha-tencent.") for key in (changed or ())):
        register_adapter(_provider_definition(ctx))


@plugin.plugin_hook("verify", description="验证腾讯云验证码 ticket 和 randstr。")
def verify(ctx, token_payload=None, context=None, **_kwargs):
    """调用腾讯云 DescribeCaptchaResult 接口验证前端提交的 ticket。

    Args:
        ctx: 插件上下文，提供 settings 配置与受控网络出口。
        token_payload: 前端提交的载荷，需包含 ticket 与 randstr 字段。
        context: 请求上下文，可携带客户端 ip。

    Returns:
        验证结果字典：success 表示是否通过，msg 为错误信息，
        raw 为原始响应。
    """
    payload = token_payload if isinstance(token_payload, Mapping) else {}
    request_context = context if isinstance(context, Mapping) else {}
    ticket = str(payload.get("ticket") or payload.get("token") or "").strip()
    randstr = str(payload.get("randstr") or "").strip()
    if not ticket or not randstr:
        return {"success": False, "msg": "missing ticket or randstr"}
    secret_id = str(ctx.settings.get("secret_id", "") or "")
    secret_key = str(ctx.settings.get("secret_key", "") or "")
    captcha_app_id = int(ctx.settings.get("captcha_app_id", 0) or 0)
    app_secret_key = str(ctx.settings.get("app_secret_key", "") or "")
    if not secret_id or not secret_key or not captcha_app_id or not app_secret_key:
        return {"success": False, "msg": "missing tencent captcha settings"}
    request_payload = {
        "CaptchaType": int(ctx.settings.get("captcha_type", 9) or 9),
        "Ticket": ticket,
        "UserIp": str(request_context.get("ip") or ""),
        "Randstr": randstr,
        "CaptchaAppId": captcha_app_id,
        "AppSecretKey": app_secret_key,
    }
    try:
        data = _tencent_json_request(
            ctx, secret_id, secret_key, _HOST, "DescribeCaptchaResult", "2019-07-22", request_payload,
        )
    except Exception as exc:
        Log.warning(f"腾讯云验证码验证请求失败 (secret_id={mask_credential(secret_id)}): {safe_error(exc)}")
        return {"success": False, "code": "CAPTCHA_PROVIDER_ERROR", "msg": safe_error(exc)}
    response = data.get("Response") if isinstance(data, Mapping) else {}
    error = response.get("Error") if isinstance(response, Mapping) else None
    if isinstance(error, Mapping):
        return {
            "success": False,
            "msg": str(error.get("Message") or error.get("Code") or "tencent error"),
            "raw": dict(data),
        }
    captcha_code = response.get("CaptchaCode") if isinstance(response, Mapping) else None
    return {
        "success": int(captcha_code or 0) == 1,
        "msg": str(response.get("CaptchaMsg") or "") if isinstance(response, Mapping) else "",
        "raw": dict(data) if isinstance(data, Mapping) else {},
    }


def _unregister_provider() -> None:
    """注销腾讯云验证码适配器，失败时仅记录警告。"""
    try:
        unregister_adapter("tencent")
    except Exception as exc:
        Log.warning(f"注销腾讯云验证码服务商失败: {safe_error(exc)}")


def _provider_definition(ctx) -> dict[str, object]:
    """构建腾讯云验证码适配器定义，包含前端脚本配置与缺失配置项。"""
    missing = _missing_config(ctx)
    return {
        "id": "tencent",
        "name": "腾讯云验证码",
        "type": "tencent",
        "plugin_id": "captcha-tencent",
        "icon": "mdi-qqchat",
        "order": 50,
        "enabled": bool(ctx.settings.get("enabled", False)),
        "site_key": str(ctx.settings.get("captcha_app_id", "") or ""),
        "configured": not missing,
        "missing_config": missing,
        "verify_hook": "verify",
        "client_config": {"script_url": "https://ssl.captcha.qq.com/TCaptcha.js"},
        "i18n": {
            "zh-hans": {"name": "腾讯云验证码", "description": "使用腾讯云验证码完成登录验证。"},
            "en": {"name": "Tencent Cloud Captcha", "description": "Use Tencent Cloud Captcha for login verification。"},
        },
    }


def _missing_config(ctx) -> list[str]:
    """返回缺失的必填配置键列表（应用 ID 与各项密钥）。"""
    missing = []
    if not int(ctx.settings.get("captcha_app_id", 0) or 0):
        missing.append("captcha_app_id")
    for key in ("app_secret_key", "secret_id", "secret_key"):
        if not str(ctx.settings.get(key, "") or ""):
            missing.append(key)
    return missing


def _tencent_json_request(ctx, secret_id, secret_key, host, action, version, payload):
    """按腾讯云 TC3-HMAC-SHA256 规范签名并发起 JSON 请求。"""
    timestamp = int(time.time())
    date = time.strftime("%Y-%m-%d", time.gmtime(timestamp))
    body = json.dumps(payload, separators=(",", ":"))
    service = host.split(".")[0]
    algorithm = "TC3-HMAC-SHA256"
    canonical_request = "\n".join((
        "POST", "/", "",
        f"content-type:application/json; charset=utf-8\nhost:{host}\nx-tc-action:{action.lower()}\n",
        "content-type;host;x-tc-action",
        hashlib.sha256(body.encode()).hexdigest(),
    ))
    credential_scope = f"{date}/{service}/tc3_request"
    string_to_sign = "\n".join((algorithm, str(timestamp), credential_scope, hashlib.sha256(canonical_request.encode()).hexdigest()))
    signature = hmac.new(_signing_key(secret_key, date, service), string_to_sign.encode(), hashlib.sha256).hexdigest()
    authorization = (
        f"{algorithm} Credential={secret_id}/{credential_scope}, "
        f"SignedHeaders=content-type;host;x-tc-action, Signature={signature}"
    )
    response = ctx.network.post(
        "tencent_captcha_verify",
        url=f"https://{host}",
        data=body,
        headers={
            "Authorization": authorization,
            "Content-Type": "application/json; charset=utf-8",
            "Host": host,
            "X-TC-Action": action,
            "X-TC-Timestamp": str(timestamp),
            "X-TC-Version": version,
        },
        timeout=10,
    )
    return response.json()


def _signing_key(secret_key, date, service):
    """派生 TC3 签名密钥：密钥 -> 日期 -> 服务 -> 请求串逐级 HMAC。"""
    secret_date = hmac.new(("TC3" + secret_key).encode(), date.encode(), hashlib.sha256).digest()
    secret_service = hmac.new(secret_date, service.encode(), hashlib.sha256).digest()
    return hmac.new(secret_service, b"tc3_request", hashlib.sha256).digest()
