import importlib.util
from pathlib import Path
from types import SimpleNamespace

import yaml


PLUGIN_DIR = Path(__file__).resolve().parents[1]


def _backend_module():
    spec = importlib.util.spec_from_file_location("captcha_tencent_v3_backend", PLUGIN_DIR / "backend" / "__init__.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def test_tencent_adapter_uses_declared_v3_network_egress():
    manifest = yaml.safe_load((PLUGIN_DIR / "plugin.yaml").read_text(encoding="utf-8"))
    source = (PLUGIN_DIR / "backend" / "__init__.py").read_text(encoding="utf-8")
    assert manifest["api_version"] == 2
    assert manifest["sdk_version"] == "^3.0"
    assert "src.apps.plugin.base" not in source
    assert manifest["network"]["egress"][0]["name"] == "tencent_captcha_verify"

    values = {
        "secret_id": "AKID123", "secret_key": "secret-key", "captcha_app_id": 10001,
        "app_secret_key": "app-secret", "captcha_type": 9,
    }
    settings = SimpleNamespace(get=lambda key, default=None: values.get(key, default))
    calls = []
    network = SimpleNamespace(post=lambda egress, **kwargs: calls.append((egress, kwargs)) or SimpleNamespace(
        json=lambda: {"Response": {"CaptchaCode": 1, "CaptchaMsg": "ok"}}, text="",
    ))
    result = _backend_module().verify(
        SimpleNamespace(settings=settings, network=network),
        {"ticket": "ticket", "randstr": "rand"},
        {"ip": "192.0.2.11"},
    )

    assert result["success"] is True
    assert calls[0][0] == "tencent_captcha_verify"
