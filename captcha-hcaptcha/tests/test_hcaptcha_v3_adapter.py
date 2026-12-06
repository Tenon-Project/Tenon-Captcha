import importlib.util
from pathlib import Path
from types import SimpleNamespace

import yaml


PLUGIN_DIR = Path(__file__).resolve().parents[1]


def _backend_module():
    spec = importlib.util.spec_from_file_location("captcha_hcaptcha_v3_backend", PLUGIN_DIR / "backend" / "__init__.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


class _Settings:
    def __init__(self):
        self._values = {"secret_key": "provider-secret", "site_key": "site-key", "enabled": True}

    def get(self, key, default=None):
        return self._values.get(key, default)


class _Network:
    def __init__(self):
        self.calls = []

    def post(self, egress, **kwargs):
        self.calls.append((egress, kwargs))
        return SimpleNamespace(json=lambda: {"success": True, "error-codes": []}, text="")


class _TimeoutNetwork:
    def post(self, _egress, **_kwargs):
        raise TimeoutError("timeout")


def test_hcaptcha_uses_v3_declared_network_and_verify_hook():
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
    module = _backend_module()
    context = SimpleNamespace(settings=_Settings(), network=_TimeoutNetwork())

    result = module.verify(
        context,
        {"token": "token-value"},
        {"ip": "192.0.2.8"},
    )

    assert result["success"] is False
    assert result["code"] == "CAPTCHA_PROVIDER_TIMEOUT"
