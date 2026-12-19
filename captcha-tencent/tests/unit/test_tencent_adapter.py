from __future__ import annotations
from src.tests.plugin_modules import plugin_paths_for

import importlib.util
from pathlib import Path
from types import SimpleNamespace

import yaml


ROOT = plugin_paths_for(__file__).root


def load_backend():
    spec = importlib.util.spec_from_file_location("captcha_tencent_backend_for_tests", ROOT / "backend" / "__init__.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def test_manifest_uses_password_components_for_sensitive_credentials():
    manifest = yaml.safe_load((ROOT / "plugin.yaml").read_text(encoding="utf-8"))
    settings = {item["key"]: item for item in manifest["settings"]}

    assert settings["app_secret_key"]["ui"]["component"] == "password"
    assert settings["secret_id"]["ui"]["component"] == "password"
    assert settings["secret_key"]["ui"]["component"] == "password"


def test_provider_definition_exposes_only_public_site_key():
    module = load_backend()
    settings = SimpleNamespace(get=lambda key, default=None: {
        "enabled": True,
        "captcha_app_id": 123456,
        "app_secret_key": "app-secret",
        "secret_id": "secret-id",
        "secret_key": "secret-key",
    }.get(key, default))

    provider = module._provider_definition(SimpleNamespace(settings=settings))

    assert provider["configured"] is True
    assert provider["site_key"] == "123456"
    assert "app_secret_key" not in provider
    assert "secret_id" not in provider
    assert "secret_key" not in provider


def test_verify_exception_response_redacts_secret_marker():
    module = load_backend()
    settings = SimpleNamespace(get=lambda key, default=None: {
        "secret_id": "AKID123456",
        "secret_key": "tencent-secret",
        "captcha_app_id": 123456,
        "app_secret_key": "app-secret",
        "captcha_type": 9,
    }.get(key, default))
    network = SimpleNamespace(post=lambda *args, **kwargs: (_ for _ in ()).throw(
        RuntimeError("upstream rejected secret_key=tencent-secret")
    ))

    result = module.verify(
        SimpleNamespace(settings=settings, network=network),
        {"ticket": "ticket", "randstr": "rand"},
        {"ip": "198.51.100.10"},
    )

    assert result["success"] is False
    assert result["code"] == "CAPTCHA_PROVIDER_ERROR"
    assert "tencent-secret" not in result["msg"]
    assert "[redacted]" in result["msg"]
