import importlib.util
from pathlib import Path
from types import SimpleNamespace

import yaml


PLUGIN_DIR = Path(__file__).resolve().parents[1]


def _backend_module():
    spec = importlib.util.spec_from_file_location("captcha_recaptcha_v3_backend", PLUGIN_DIR / "backend" / "__init__.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


class _Settings:
    def get(self, key, default=None):
        return {"secret_key": "provider-secret", "site_key": "site-key", "minimum_score": 0.7}.get(key, default)


class _Network:
    def __init__(self):
        self.calls = []

    def post(self, egress, **kwargs):
        self.calls.append((egress, kwargs))
        return SimpleNamespace(json=lambda: {"success": True, "score": 0.8, "error-codes": []}, text="")


def test_recaptcha_uses_v3_declared_network_and_enforces_score():
    manifest = yaml.safe_load((PLUGIN_DIR / "plugin.yaml").read_text(encoding="utf-8"))
    source = (PLUGIN_DIR / "backend" / "__init__.py").read_text(encoding="utf-8")
    assert manifest["api_version"] == 2
    assert manifest["sdk_version"] == "^3.0"
    assert "src.apps.plugin.base" not in source
    assert manifest["network"]["egress"][0]["name"] == "recaptcha_verify"

    module = _backend_module()
    network = _Network()
    context = SimpleNamespace(settings=_Settings(), network=network)
    result = module.verify(context, {"token": "token-value"}, {"ip": "192.0.2.9"})

    assert result["success"] is True
    assert network.calls[0][0] == "recaptcha_verify"
    assert network.calls[0][1]["data"] == {
        "secret": "provider-secret", "response": "token-value", "remoteip": "192.0.2.9",
    }
