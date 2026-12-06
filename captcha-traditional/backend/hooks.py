from src.plugin_sdk.hooks import plugin_hook
from src.plugin_sdk.runtime import get_plugin


def _plugin():
    return get_plugin("captcha-traditional")


@plugin_hook("challenge", description="生成传统图形验证码 Challenge。")
def challenge(*args, **kwargs):
    return _plugin().plugin_challenge(*args, **kwargs)


@plugin_hook("verify", description="验证传统图形验证码答案。")
def verify(*args, **kwargs):
    return _plugin().plugin_verify(*args, **kwargs)
