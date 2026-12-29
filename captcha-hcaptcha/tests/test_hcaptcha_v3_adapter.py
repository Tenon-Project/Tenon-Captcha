"""hCaptcha 适配器 v3 边界测试。

验证插件清单声明的 API/SDK 版本、声明式网络出口，以及 verify Hook
经声明出口完成 hCaptcha 校验的行为。
"""

import importlib.util
from pathlib import Path
from types import SimpleNamespace

import yaml


PLUGIN_DIR = Path(__file__).resolve().parents[1]


def _backend_module():
    """按文件路径加载 backend 模块，返回已执行的模块对象。"""
    spec = importlib.util.spec_from_file_location("captcha_hcaptcha_v3_backend", PLUGIN_DIR / "backend" / "__init__.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


class _Settings:
    """测试用最小 settings 替身，提供预置配置值。"""

    def __init__(self):
        """预置 provider secret、site key 与启用标记。"""
        self._values = {"secret_key": "provider-secret", "site_key": "site-key", "enabled": True}

    def get(self, key, default=None):
        """按键读取配置值，缺失时返回默认值。"""
        return self._values.get(key, default)


class _Network:
    """测试用网络替身，记录调用参数并返回成功响应。"""

    def __init__(self):
        """初始化空的出站调用记录列表。"""
        self.calls = []

    def post(self, egress, **kwargs):
        """记录出站调用并返回固定的成功响应。"""
        self.calls.append((egress, kwargs))
        return SimpleNamespace(json=lambda: {"success": True, "error-codes": []}, text="")


class _TimeoutNetwork:
    """测试用网络替身，模拟请求超时。"""

    def post(self, _egress, **_kwargs):
        """抛出 TimeoutError 以模拟超时。"""
        raise TimeoutError("timeout")


def test_hcaptcha_uses_v3_declared_network_and_verify_hook():
    """验证清单声明 v3 出口，且 verify 经声明出口完成校验。"""
    manifest = yaml.safe_load((PLUGIN_DIR / "plugin.yaml").read_text(encoding="utf-8"))
    source = (PLUGIN_DIR / "backend" / "__init__.py").read_text(encoding="utf-8")
    assert manifest["api_version"] == 2
    assert manifest["sdk_version"] == "^3.0"
    assert "src.apps.plugin.base" not in source
    assert manifest["network"]["egress"][0]["name"] == "hcaptcha_verify"

    module = _backend_module()
    network = _Network()
    context = SimpleNamespace(settings=_Settings(), network=network)
    result = module.verify(context, {"token": "token-value"}, {"ip": "192.0.2.8"})

    assert result["success"] is True
    assert network.calls == [("hcaptcha_verify", {
        "url": "https://hcaptcha.com/siteverify",
        "data": {
            "secret": "provider-secret", "response": "token-value", "remoteip": "192.0.2.8", "sitekey": "site-key",
        },
        "timeout": 10,
    })]


def test_hcaptcha_timeout_returns_specific_error():
    """验证超时场景返回 CAPTCHA_PROVIDER_TIMEOUT 错误码。"""
    module = _backend_module()
    context = SimpleNamespace(settings=_Settings(), network=_TimeoutNetwork())

    result = module.verify(
        context,
        {"token": "token-value"},
        {"ip": "192.0.2.8"},
    )

    assert result["success"] is False
    assert result["code"] == "CAPTCHA_PROVIDER_TIMEOUT"
