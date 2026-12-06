import importlib.util
import threading
from pathlib import Path
from types import SimpleNamespace

import yaml

from src.plugin_sdk.testing import FakeHost


PLUGIN_DIR = Path(__file__).resolve().parents[1]


def _backend_module():
    spec = importlib.util.spec_from_file_location("captcha_traditional_v3_backend", PLUGIN_DIR / "backend" / "__init__.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def test_captcha_uses_v3_sensitive_namespace_and_sdk_hooks(monkeypatch):
    manifest = yaml.safe_load((PLUGIN_DIR / "plugin.yaml").read_text(encoding="utf-8"))
    source = (PLUGIN_DIR / "backend" / "__init__.py").read_text(encoding="utf-8")
    assert manifest["api_version"] == 2
    assert manifest["sdk_version"] == "^3.0"
    assert "cache_keys" not in manifest
    assert "src.apps.plugin.base" not in source
    assert "cache_set(" not in source

    module = _backend_module()
    monkeypatch.setattr(module, "_random_code", lambda _length: "ABCDE")
    host = FakeHost(plugin_id="captcha-traditional").declare_cache_namespace(
        "challenge", operations=("get", "set", "delete"), key_fields=(("challenge_id", "str"),),
        default_ttl_seconds=300, max_ttl_seconds=900, max_value_bytes=2048, recovery="refresh_challenge",
    )
    context = host.context()
    challenge = module.challenge(context)
    assert challenge["image"].startswith("data:image/png;base64,")
    raw_png = module.base64.b64decode(challenge["image"].split(",", 1)[1])
    assert raw_png.startswith(b"\x89PNG\r\n\x1a\n")
    assert b"<svg" not in raw_png
    assert b"ABCDE" not in raw_png

    assert module.verify(context, {"challenge_id": challenge["challenge_id"], "answer": "ABCDE"}) == {"success": True}
    assert module.verify(context, {"challenge_id": challenge["challenge_id"], "answer": "ABCDE"})["success"] is False


def test_first_challenge_secret_initialization_converges_under_contention(monkeypatch):
    """并发首挑战必须哈希到同一个由宿主原子选择的密钥。"""
    module = _backend_module()

    class AtomicSettings:
        def __init__(self):
            self.value = ""
            self._lock = threading.Lock()

        def initialize_if_empty(self, key, candidate):
            assert key == "secret"
            with self._lock:
                if not self.value:
                    self.value = candidate
                return self.value

    settings = AtomicSettings()
    context = SimpleNamespace(settings=settings)
    candidates = iter(("first-bootstrap-secret", "second-bootstrap-secret"))
    monkeypatch.setattr(module.secrets, "token_urlsafe", lambda _size: next(candidates))

    barrier = threading.Barrier(2)
    hashes: list[str] = []

    def build_hash():
        barrier.wait()
        hashes.append(module._hash_answer(context, "ABCDE"))

    first = threading.Thread(target=build_hash)
    second = threading.Thread(target=build_hash)
    first.start()
    second.start()
    first.join()
    second.join()

    assert settings.value in {"first-bootstrap-secret", "second-bootstrap-secret"}
    assert len(hashes) == 2
    assert hashes[0] == hashes[1]
