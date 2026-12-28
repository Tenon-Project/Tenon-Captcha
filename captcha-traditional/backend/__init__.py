"""传统图形验证码插件后端。

在服务端生成一次性图形验证码 Challenge 并校验用户答案：答案以
HMAC-SHA256 哈希存入缓存，图片以 PNG data URL 形式返回，全程不下发
验证码明文。
"""

import base64
import hashlib
import hmac
import math
import random
import secrets
import string
import struct
import time
import zlib

from src.plugin_sdk import CacheKey, Plugin
from src.plugin_sdk.events import PluginEvent
from src.plugin_sdk.logger import Log
from src.plugin_sdk.services.captcha import register_adapter, unregister_adapter


plugin = Plugin("captcha-traditional")


@plugin.lifecycle("load")
def on_load(ctx):
    """插件加载时注册传统图形验证码适配器。"""
    register_adapter(_provider_definition(ctx))
    Log.info("传统图形验证码适配器已加载")


@plugin.lifecycle("enable")
def on_enable(ctx):
    """插件启用时重新注册传统图形验证码适配器。"""
    register_adapter(_provider_definition(ctx))


@plugin.lifecycle("disable")
def on_disable(_ctx):
    """插件禁用时注销传统图形验证码适配器。"""
    _unregister_provider()


@plugin.lifecycle("unload")
def on_unload(_ctx):
    """插件卸载时注销传统图形验证码适配器。"""
    _unregister_provider()


@plugin.event("system.setting_changed")
def on_setting_changed(ctx, event: PluginEvent):
    """监听系统设置变更事件，仅当传统验证码自身配置变化时重新注册适配器。"""
    changed = event.data.get("changed") or []
    if any(str(key).startswith("plugin.captcha-traditional.") for key in changed):
        register_adapter(_provider_definition(ctx))


def _captcha_disabled_for_testing(ctx) -> bool:
    """测试/本地联调是否跳过验证码校验。

    插件运行在沙箱内，读取环境变量会被拒绝，因此开关只能走插件设置
    ``skip_verification``。默认关闭，生产不需要改动即保持校验。

    Args:
        ctx: 插件调用上下文。

    Returns:
        跳过校验时为真。
    """
    try:
        value = ctx.settings.get("skip_verification", False)
    except (AttributeError, TypeError, ValueError):
        return False
    if isinstance(value, bool):
        return value
    return str(value or "").strip().lower() in {"1", "true", "yes"}


@plugin.plugin_hook("challenge", description="生成传统图形验证码 Challenge。")
def challenge(ctx, provider=None, context=None, **_kwargs):
    """生成传统图形验证码 Challenge。

    Args:
        ctx: 插件上下文，提供缓存与设置配置。
        provider: 调用方传入的适配器定义，用于取名称与客户端配置。
        context: 请求上下文，可携带需要展示的错误信息。

    Returns:
        含 challenge_id、PNG 图片 data URL 与过期时间的字典；
        校验被禁用时返回 required 为 False 的占位 Challenge。
    """
    if _captcha_disabled_for_testing(ctx):
        return {
            "id": "traditional",
            "type": "traditional",
            "name": (provider or {}).get("name") or "图形验证码",
            "site_key": "",
            "client_config": (provider or {}).get("client_config") or {},
            "challenge_id": "",
            "image": "",
            "expires_in": 0,
            "required": False,
            "error": "",
        }
    challenge_id = secrets.token_urlsafe(24)
    text = _random_code(_code_length(ctx))
    ttl = _challenge_ttl(ctx)
    ctx.cache.namespace("challenge").set(
        key=CacheKey({"challenge_id": challenge_id}),
        value={"answer_hash": _hash_answer(ctx, text), "created_at": int(time.time())},
        ttl_seconds=ttl,
    )
    return {
        "id": "traditional",
        "type": "traditional",
        "name": (provider or {}).get("name") or "图形验证码",
        "site_key": "",
        "client_config": (provider or {}).get("client_config") or {},
        "challenge_id": challenge_id,
        "image": _build_png_data_url(text),
        "expires_in": ttl,
        "required": True,
        "error": (context or {}).get("error") or "",
    }


@plugin.plugin_hook("verify", description="验证传统图形验证码答案。")
def verify(ctx, token_payload=None, context=None, **_kwargs):
    """校验传统图形验证码答案。

    Args:
        ctx: 插件上下文，提供缓存与设置配置。
        token_payload: 前端提交的载荷，需包含 challenge_id 与 answer 字段。
        context: 请求上下文，当前未使用。

    Returns:
        验证结果字典：success 表示是否通过，msg 为错误信息。
    """
    if _captcha_disabled_for_testing(ctx):
        return {"success": True, "msg": ""}
    payload = token_payload or {}
    challenge_id = str(payload.get("challenge_id") or "").strip()
    answer = str(payload.get("answer") or payload.get("token") or "").strip()
    if not challenge_id or not answer:
        return {"success": False, "msg": "missing answer"}
    namespace = ctx.cache.namespace("challenge")
    key = CacheKey({"challenge_id": challenge_id})
    saved = namespace.get(key=key)
    namespace.delete(key=key)
    if not isinstance(saved, dict):
        return {"success": False, "msg": "challenge expired"}
    if hmac.compare_digest(str(saved.get("answer_hash") or ""), _hash_answer(ctx, answer)):
        return {"success": True}
    return {"success": False, "msg": "answer mismatch"}


def _unregister_provider():
    """注销传统图形验证码适配器，失败时仅记录警告。"""
    try:
        unregister_adapter("traditional")
    except Exception as exc:
        Log.warning(f"注销传统图形验证码服务商失败: {exc}")


def _provider_definition(ctx):
    """构建传统图形验证码适配器定义。"""
    enabled = bool(ctx.settings.get("enabled", True))
    return {
        "id": "traditional", "name": "传统图形验证码", "type": "traditional",
        "icon": "mdi-image-text", "order": 10, "enabled": enabled,
        "configured": enabled, "plugin_id": "captcha-traditional",
        "challenge_hook": "challenge", "verify_hook": "verify", "client_config": {},
        "i18n": {
            "zh-hans": {"name": "传统图形验证码", "description": "由服务端生成一次性图形验证码。"},
            "en": {"name": "Traditional Image Captcha", "description": "Server-generated one-time image captcha."},
        },
    }


def _challenge_ttl(ctx):
    """读取 Challenge 有效期秒数，限制在 30-900 秒，非法配置回退 300 秒。"""
    try:
        return max(30, min(900, int(ctx.settings.get("challenge_ttl_seconds", 300))))
    except (TypeError, ValueError):
        return 300


def _code_length(ctx):
    """读取验证码字符长度，限制在 4-8 位，非法配置回退 5 位。"""
    try:
        return max(4, min(8, int(ctx.settings.get("code_length", 5))))
    except (TypeError, ValueError):
        return 5


def _hash_answer(ctx, answer):
    """使用设置中的签名密钥计算答案的 HMAC-SHA256 哈希。

    Args:
        ctx: 插件上下文，提供设置配置。
        answer: 用户提交的验证码答案。

    Returns:
        答案归一化（去空白、转小写）后的 HMAC-SHA256 十六进制摘要。
    """
    # 不能用 get 后 set 初始化：并发首个 challenge 会生成两个不同密钥，
    # 使先写 challenge 的答案哈希永久无法匹配。宿主原子返回竞争赢家。
    secret = str(
        ctx.settings.initialize_if_empty("secret", secrets.token_urlsafe(32))
        or ""
    )
    if not secret:
        raise RuntimeError("传统图形验证码签名密钥初始化失败")
    return hmac.new(secret.encode(), str(answer or "").strip().lower().encode(), hashlib.sha256).hexdigest()


def _random_code(length):
    """生成排除易混淆字符（0/O/1/I/L）的随机验证码字符串。"""
    alphabet = string.ascii_uppercase + string.digits
    candidates = tuple(char for char in alphabet if char not in set("0O1IL"))
    return "".join(secrets.choice(candidates) for _ in range(length))


# 归一化矢量笔画字形表：每个字符为若干条折线，坐标范围 x∈[0,1], y∈[0,1]
# 覆盖 _random_code 使用的全部大写字母与数字（排除易混淆的 0/O/1/I/L）
_STROKE_GLYPHS: dict[str, tuple[tuple[tuple[float, float], ...], ...]] = {
    "2": (((0.1, 0.22), (0.3, 0.05), (0.72, 0.05), (0.9, 0.24), (0.86, 0.44), (0.12, 0.95), (0.92, 0.95)),),
    "3": (
        ((0.12, 0.14), (0.34, 0.05), (0.76, 0.05), (0.88, 0.24), (0.76, 0.44), (0.38, 0.48)),
        ((0.38, 0.48), (0.78, 0.52), (0.9, 0.72), (0.76, 0.95), (0.3, 0.95), (0.1, 0.84)),
    ),
    "4": (((0.72, 0.95), (0.72, 0.05), (0.1, 0.68), (0.94, 0.68)),),
    "5": (((0.86, 0.05), (0.18, 0.05), (0.14, 0.46), (0.72, 0.42), (0.9, 0.64), (0.76, 0.95), (0.28, 0.95), (0.1, 0.82)),),
    "6": (((0.82, 0.12), (0.56, 0.05), (0.22, 0.22), (0.12, 0.6), (0.26, 0.95), (0.74, 0.95), (0.88, 0.7), (0.72, 0.46), (0.16, 0.52)),),
    "7": (((0.1, 0.05), (0.92, 0.05), (0.4, 0.95)),),
    "8": (
        ((0.5, 0.48), (0.2, 0.4), (0.16, 0.18), (0.5, 0.05), (0.84, 0.18), (0.8, 0.4), (0.5, 0.48)),
        ((0.5, 0.48), (0.14, 0.62), (0.14, 0.84), (0.5, 0.95), (0.86, 0.84), (0.86, 0.62), (0.5, 0.48)),
    ),
    "9": (((0.84, 0.44), (0.28, 0.5), (0.12, 0.28), (0.28, 0.05), (0.74, 0.05), (0.88, 0.34), (0.78, 0.78), (0.44, 0.95), (0.18, 0.88)),),
    "A": (((0.08, 0.95), (0.5, 0.05), (0.92, 0.95)), ((0.24, 0.64), (0.76, 0.64))),
    "B": (
        ((0.14, 0.05), (0.14, 0.95)),
        ((0.14, 0.05), (0.72, 0.05), (0.86, 0.22), (0.72, 0.46), (0.14, 0.46)),
        ((0.14, 0.46), (0.76, 0.46), (0.9, 0.72), (0.74, 0.95), (0.14, 0.95)),
    ),
    "C": (((0.88, 0.2), (0.64, 0.05), (0.28, 0.08), (0.12, 0.34), (0.12, 0.68), (0.28, 0.92), (0.66, 0.95), (0.88, 0.8)),),
    "D": (((0.14, 0.05), (0.14, 0.95), (0.62, 0.95), (0.88, 0.72), (0.88, 0.28), (0.62, 0.05), (0.14, 0.05)),),
    "E": (((0.86, 0.05), (0.16, 0.05), (0.16, 0.95), (0.88, 0.95)), ((0.16, 0.48), (0.74, 0.48))),
    "F": (((0.86, 0.05), (0.16, 0.05), (0.16, 0.95)), ((0.16, 0.48), (0.74, 0.48))),
    "G": (((0.86, 0.2), (0.6, 0.05), (0.24, 0.1), (0.12, 0.46), (0.22, 0.9), (0.68, 0.95), (0.88, 0.76), (0.88, 0.52), (0.54, 0.52)),),
    "H": (((0.14, 0.05), (0.14, 0.95)), ((0.86, 0.05), (0.86, 0.95)), ((0.14, 0.48), (0.86, 0.48))),
    "J": (((0.26, 0.05), (0.84, 0.05)), ((0.64, 0.05), (0.64, 0.74), (0.46, 0.95), (0.2, 0.92), (0.12, 0.74))),
    "K": (((0.16, 0.05), (0.16, 0.95)), ((0.86, 0.05), (0.18, 0.52), (0.88, 0.95))),
    "M": (((0.08, 0.95), (0.14, 0.05), (0.5, 0.62), (0.86, 0.05), (0.92, 0.95)),),
    "N": (((0.14, 0.95), (0.14, 0.05), (0.86, 0.95), (0.86, 0.05)),),
    "P": (((0.16, 0.95), (0.16, 0.05), (0.72, 0.05), (0.88, 0.24), (0.72, 0.5), (0.16, 0.5)),),
    "Q": (
        ((0.5, 0.05), (0.18, 0.22), (0.12, 0.52), (0.24, 0.86), (0.56, 0.94), (0.84, 0.76), (0.88, 0.42), (0.74, 0.12), (0.5, 0.05)),
        ((0.58, 0.66), (0.92, 0.96)),
    ),
    "R": (((0.16, 0.95), (0.16, 0.05), (0.72, 0.05), (0.86, 0.24), (0.72, 0.48), (0.16, 0.48)), ((0.52, 0.48), (0.88, 0.95))),
    "S": (((0.84, 0.16), (0.58, 0.05), (0.22, 0.1), (0.14, 0.3), (0.34, 0.46), (0.74, 0.54), (0.88, 0.74), (0.72, 0.94), (0.3, 0.95), (0.12, 0.82)),),
    "T": (((0.08, 0.05), (0.92, 0.05)), ((0.5, 0.05), (0.5, 0.95))),
    "U": (((0.14, 0.05), (0.14, 0.72), (0.32, 0.94), (0.68, 0.94), (0.86, 0.72), (0.86, 0.05)),),
    "V": (((0.1, 0.05), (0.5, 0.95), (0.9, 0.05)),),
    "W": (((0.06, 0.05), (0.26, 0.95), (0.5, 0.36), (0.74, 0.95), (0.94, 0.05)),),
    "X": (((0.12, 0.05), (0.88, 0.95)), ((0.88, 0.05), (0.12, 0.95))),
    "Y": (((0.1, 0.05), (0.5, 0.5), (0.9, 0.05)), ((0.5, 0.5), (0.5, 0.95))),
    "Z": (((0.12, 0.05), (0.88, 0.05), (0.12, 0.95), (0.88, 0.95)),),
}


def _draw_segment(
    pixels: bytearray,
    width: int,
    height: int,
    x0: float,
    y0: float,
    x1: float,
    y1: float,
    radius: float,
    color: tuple[int, int, int],
    alpha: float = 1.0,
) -> None:
    """绘制连续抗锯齿线段，形成平滑字形笔画。"""
    dist = math.hypot(x1 - x0, y1 - y0)
    steps = max(1, int(math.ceil(dist * 1.5)))
    for i in range(steps + 1):
        t = i / steps
        _draw_disc(pixels, width, height, x0 + (x1 - x0) * t, y0 + (y1 - y0) * t, radius, color, alpha)


def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    """构造标准 PNG 数据块。"""
    crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


def _encode_rgb_png(width: int, height: int, pixels: bytearray) -> bytes:
    """将 RGB 像素缓冲区编码为 PNG 字节流。"""
    stride = width * 3
    raw = bytearray()
    for y in range(height):
        raw.append(0)
        start = y * stride
        raw.extend(pixels[start:start + stride])
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    idat = zlib.compress(bytes(raw), level=6)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", idat)
        + _png_chunk(b"IEND", b"")
    )


def _blend_pixel(
    pixels: bytearray,
    width: int,
    height: int,
    x: int,
    y: int,
    color: tuple[int, int, int],
    alpha: float = 1.0,
) -> None:
    """按透明度混合写入单个像素。"""
    if x < 0 or x >= width or y < 0 or y >= height:
        return
    idx = (y * width + x) * 3
    if alpha >= 0.999:
        pixels[idx] = color[0]
        pixels[idx + 1] = color[1]
        pixels[idx + 2] = color[2]
        return
    inv = 1.0 - alpha
    pixels[idx] = int(pixels[idx] * inv + color[0] * alpha)
    pixels[idx + 1] = int(pixels[idx + 1] * inv + color[1] * alpha)
    pixels[idx + 2] = int(pixels[idx + 2] * inv + color[2] * alpha)


def _draw_disc(
    pixels: bytearray,
    width: int,
    height: int,
    cx: float,
    cy: float,
    radius: float,
    color: tuple[int, int, int],
    alpha: float = 1.0,
) -> None:
    """绘制抗锯齿实心圆点，用于笔画与噪点。"""
    r_ceil = int(math.ceil(radius + 0.5))
    x0 = max(0, int(cx) - r_ceil)
    x1 = min(width - 1, int(cx) + r_ceil)
    y0 = max(0, int(cy) - r_ceil)
    y1 = min(height - 1, int(cy) + r_ceil)
    r2 = radius * radius
    for py in range(y0, y1 + 1):
        dy = py - cy
        for px in range(x0, x1 + 1):
            dx = px - cx
            dist2 = dx * dx + dy * dy
            if dist2 <= r2:
                _blend_pixel(pixels, width, height, px, py, color, alpha)


def _draw_cubic_curve(
    pixels: bytearray,
    width: int,
    height: int,
    p0: tuple[float, float],
    p1: tuple[float, float],
    p2: tuple[float, float],
    p3: tuple[float, float],
    color: tuple[int, int, int],
    radius: float,
    alpha: float,
) -> None:
    """绘制三次贝塞尔干扰曲线。"""
    steps = 90
    for i in range(steps + 1):
        t = i / steps
        mt = 1.0 - t
        x = mt * mt * mt * p0[0] + 3 * mt * mt * t * p1[0] + 3 * mt * t * t * p2[0] + t * t * t * p3[0]
        y = mt * mt * mt * p0[1] + 3 * mt * mt * t * p1[1] + 3 * mt * t * t * p2[1] + t * t * t * p3[1]
        _draw_disc(pixels, width, height, x, y, radius, color, alpha)


def _build_png_data_url(text: str) -> str:
    """在服务端将验证码光栅化为带形变与干扰的 PNG 位图，彻底避免明文泄露。"""
    width = 160
    height = 52
    pixels = bytearray(width * height * 3)

    # 低饱和冷灰浅蓝渐变背景，兼顾浅色与暗色主题可读性
    for y in range(height):
        ty = y / max(1, height - 1)
        for x in range(width):
            tx = x / max(1, width - 1)
            r = int(234 + 10 * tx - 6 * ty)
            g = int(240 + 8 * (1.0 - tx) - 4 * ty)
            b = int(247 - 5 * tx + 4 * ty)
            idx = (y * width + x) * 3
            pixels[idx] = max(0, min(255, r))
            pixels[idx + 1] = max(0, min(255, g))
            pixels[idx + 2] = max(0, min(255, b))

    palette: tuple[tuple[int, int, int], ...] = (
        (15, 23, 42),
        (30, 58, 138),
        (15, 118, 110),
        (124, 45, 18),
        (67, 56, 202),
    )

    # 背景干扰曲线
    for _ in range(5):
        _draw_cubic_curve(
            pixels,
            width,
            height,
            (-4.0, random.uniform(4, height - 4)),
            (random.uniform(30, 70), random.uniform(-6, height + 6)),
            (random.uniform(90, 130), random.uniform(-6, height + 6)),
            (width + 4.0, random.uniform(4, height - 4)),
            random.choice(palette),
            radius=random.uniform(0.6, 1.0),
            alpha=random.uniform(0.18, 0.28),
        )

    # 背景噪点
    for _ in range(110):
        _blend_pixel(
            pixels,
            width,
            height,
            random.randint(0, width - 1),
            random.randint(0, height - 1),
            random.choice(palette),
            alpha=random.uniform(0.18, 0.42),
        )

    # 逐字符绘制连续矢量笔画（带随机缩放、倾斜、旋转）
    count = max(1, len(text))
    margin_x = 14.0
    slot_w = (width - margin_x * 2) / count
    for index, raw_char in enumerate(text):
        strokes = _STROKE_GLYPHS.get(raw_char.upper())
        if not strokes:
            continue
        color = random.choice(palette)
        angle = math.radians(random.uniform(-20.0, 20.0))
        cos_a = math.cos(angle)
        sin_a = math.sin(angle)
        shear = random.uniform(-0.16, 0.16)
        glyph_w = random.uniform(16.0, 19.0)
        glyph_h = random.uniform(24.0, 28.0)
        center_x = margin_x + (index + 0.5) * slot_w + random.uniform(-2.0, 2.0)
        center_y = height * 0.5 + random.uniform(-3.0, 3.0)
        stroke_r = random.uniform(1.45, 1.8)

        def _transform(pt: tuple[float, float]) -> tuple[float, float]:
            """将归一化字形坐标变换为带随机缩放、倾斜与旋转的画布坐标。"""
            lx = (pt[0] - 0.5) * glyph_w
            ly = (pt[1] - 0.5) * glyph_h
            sx = lx + shear * ly
            return (center_x + sx * cos_a - ly * sin_a, center_y + sx * sin_a + ly * cos_a)

        for polyline in strokes:
            pts = [_transform(pt) for pt in polyline]
            for i in range(len(pts) - 1):
                _draw_segment(
                    pixels, width, height,
                    pts[i][0], pts[i][1], pts[i + 1][0], pts[i + 1][1],
                    stroke_r, color, 0.96,
                )

    # 整图正弦波纹像素扭曲，提高 OCR 门槛
    warped = bytearray(len(pixels))
    amp_x = random.uniform(1.2, 2.2)
    amp_y = random.uniform(1.0, 1.8)
    freq_x = random.uniform(0.08, 0.13)
    freq_y = random.uniform(0.05, 0.09)
    phase_x = random.uniform(0.0, math.tau)
    phase_y = random.uniform(0.0, math.tau)
    for y in range(height):
        dx = amp_x * math.sin(y * freq_x + phase_x)
        for x in range(width):
            dy = amp_y * math.sin(x * freq_y + phase_y)
            src_x = max(0, min(width - 1, int(round(x + dx))))
            src_y = max(0, min(height - 1, int(round(y + dy))))
            dst_idx = (y * width + x) * 3
            src_idx = (src_y * width + src_x) * 3
            warped[dst_idx] = pixels[src_idx]
            warped[dst_idx + 1] = pixels[src_idx + 1]
            warped[dst_idx + 2] = pixels[src_idx + 2]

    # 前景干扰线与少量散点
    for _ in range(3):
        _draw_cubic_curve(
            warped,
            width,
            height,
            (random.uniform(-4, 24), random.uniform(6, height - 6)),
            (random.uniform(36, 76), random.uniform(0, height)),
            (random.uniform(86, 128), random.uniform(0, height)),
            (random.uniform(width - 24, width + 4), random.uniform(6, height - 6)),
            random.choice(palette),
            radius=random.uniform(0.75, 1.1),
            alpha=random.uniform(0.32, 0.48),
        )

    png_bytes = _encode_rgb_png(width, height, warped)
    return f"data:image/png;base64,{base64.b64encode(png_bytes).decode('ascii')}"
