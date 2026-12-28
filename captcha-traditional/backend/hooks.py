"""传统图形验证码插件的宿主侧 Hook 转发层。

将宿主注册的 challenge/verify Hook 调用转发到插件运行时实例，
由后端实现完成实际逻辑。
"""

from src.plugin_sdk.hooks import plugin_hook
from src.plugin_sdk.runtime import get_plugin


def _plugin():
    """获取 captcha-traditional 插件运行时实例。"""
    return get_plugin("captcha-traditional")


@plugin_hook("challenge", description="生成传统图形验证码 Challenge。")
def challenge(*args, **kwargs):
    """转发 Challenge 生成调用到插件实例。"""
    return _plugin().plugin_challenge(*args, **kwargs)


@plugin_hook("verify", description="验证传统图形验证码答案。")
def verify(*args, **kwargs):
    """转发答案校验调用到插件实例。"""
    return _plugin().plugin_verify(*args, **kwargs)
