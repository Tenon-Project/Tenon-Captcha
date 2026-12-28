"""Google reCAPTCHA 适配器单元测试。

验证清单配置组件、适配器定义不泄漏 secret_key，以及异常响应中的
凭据脱敏行为。
"""

from __future__ import annotations
from src.tests.plugin_modules import plugin_paths_for

import importlib.util
from pathlib import Path
from types import SimpleNamespace

import yaml


ROOT = plugin_paths_for(__file__).root


def load_backend():
    """按文件路径加载 backend 模块，返回已执行的模块对象。"""
    spec = importlib.util.spec_from_file_location("captcha_recaptcha_backend_for_tests", ROOT / "backend" / "__init__.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def test_manifest_uses_password_component_for_secret_key():
    """验证清单中 secret_key 配置使用 password 组件。"""
    manifest = yaml.safe_load((ROOT / "plugin.yaml").read_text(encoding="utf-8"))
    settings = {item["key"]: item for item in manifest["settings"]}

    assert settings["secret_key"]["ui"]["component"] == "password"


def test_provider_definition_does_not_expose_secret_key():
    """验证适配器定义不向外暴露 secret_key。"""
    module = load_backend()
    settings = SimpleNamespace(get=lambda key, default=None: {
        "enabled": True,
        "site_key": "site-public",
        "secret_key": "secret-private",
        "version": "v3",
        "action": "login",
        "minimum_score": 0.7,
    }.get(key, default))

    provider = module._provider_definition(SimpleNamespace(settings=settings))

    assert provider["configured"] is True
    assert provider["site_key"] == "site-public"
    assert "secret_key" not in provider


def test_verify_exception_response_redacts_secret_marker():
    """验证上游异常信息中的密钥被脱敏，不泄漏到返回消息。"""
    module = load_backend()
    settings = SimpleNamespace(get=lambda key, default=None: {
        "secret_key": "recaptcha-secret",
    }.get(key, default))
    network = SimpleNamespace(post=lambda *args, **kwargs: (_ for _ in ()).throw(
        RuntimeError("upstream rejected secret_key=recaptcha-secret")
    ))

    result = module.verify(
        SimpleNamespace(settings=settings, network=network),
        {"token": "captcha-token"},
        {"ip": "198.51.100.10"},
    )

    assert result["success"] is False
    assert result["code"] == "CAPTCHA_PROVIDER_ERROR"
    assert "recaptcha-secret" not in result["msg"]
    assert "[redacted]" in result["msg"]
