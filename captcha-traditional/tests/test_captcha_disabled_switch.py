"""验证码跳过开关的边界。

自动化与本地联调需要绕过图形验证码。开关是插件设置 ``skip_verification``：
插件运行在沙箱内，读取环境变量会被宿主拒绝，所以开关不能读进程环境。
"""
from __future__ import annotations

import ast
import inspect
import sys
from pathlib import Path
from typing import Any, Mapping

import pytest

PLUGIN_ROOT = Path(__file__).resolve().parents[1]
if str(PLUGIN_ROOT) not in sys.path:
    sys.path.insert(0, str(PLUGIN_ROOT))

from src.tests.plugin_modules import load_plugin_module  # noqa: E402


class _FakeSettings:
    """最小设置对象，只实现被测代码读取的 ``get``。"""

    def __init__(self, values: Mapping[str, Any]) -> None:
        """以给定键值对初始化设置。"""
        self._values = dict(values)

    def get(self, key: str, default: Any = None) -> Any:
        """按键读取配置值，缺失时返回默认值。"""
        return self._values.get(key, default)


class _FakeCtx:
    """最小插件上下文，只带 ``settings``。"""

    def __init__(self, values: Mapping[str, Any]) -> None:
        """以给定键值对构建设置替身。"""
        self.settings = _FakeSettings(values)


def _backend():
    """加载 captcha-traditional 后端模块。"""
    return load_plugin_module("captcha-traditional", "__init__")


def test_switch_reads_plugin_setting_not_environment() -> None:
    """开关必须只看插件设置，不得读取环境变量。"""
    backend = _backend()
    assert backend._captcha_disabled_for_testing(_FakeCtx({})) is False
    assert backend._captcha_disabled_for_testing(_FakeCtx({"skip_verification": True})) is True


@pytest.mark.parametrize("value", ["", "0", "false", "no", "off", None])
def test_switch_keeps_verification_for_falsy_values(value: Any) -> None:
    """假值保持验证码开启，避免误配关闭生产校验。"""
    backend = _backend()
    assert backend._captcha_disabled_for_testing(_FakeCtx({"skip_verification": value})) is False


def test_backend_never_reads_process_environment() -> None:
    """插件模块不得读取进程环境：沙箱会拒绝该调用。

    历史上开关用环境变量实现，导致验证码 provider 在真实进程里直接抛
    「无权调用危险函数: os.getenv」，登录页验证码整体不可用。这里按 AST 检查
    真实调用，不看注释与文档字符串里的文字。
    """
    backend = _backend()
    tree = ast.parse(inspect.getsource(backend))
    offenders: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Attribute):
            continue
        if node.attr == "environ":
            offenders.append("os.environ")
            continue
        if node.attr != "getenv":
            continue
        value = node.value
        if isinstance(value, ast.Name) and value.id == "os":
            offenders.append("os.getenv")
    assert offenders == []
