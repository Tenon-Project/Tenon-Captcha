# Tenon-Captcha

[Tenon](https://github.com/skyfsj/Tenon) 的内置人机验证（Captcha）适配器插件组，挂载于主仓 `src/plugins/captcha/`。

## 包含插件

| 插件 ID | 说明 |
|---|---|
| `captcha-traditional` | 本地图片验证码（无外部网络依赖，开箱即用） |
| `captcha-turnstile` | Cloudflare Turnstile 校验适配器 |
| `captcha-hcaptcha` | hCaptcha 校验适配器 |
| `captcha-recaptcha` | Google reCAPTCHA 校验适配器 |
| `captcha-tencent` | 腾讯云验证码（防水墙）校验适配器 |

## 开发与测试

插件通过主仓 `src/plugin_sdk` 与宿主交互，测试需在 Tenon 主仓根目录下运行：

```bash
DJANGO_SETTINGS_MODULE=Tenon.settings DEBUG=True SKIP_READY_DB_ACCESS=1 \
  python3 -m pytest src/plugins/captcha/<plugin-id>/tests
```

## 许可证

源自原开源项目 ServerManager，本插件组全部源码统一采用 **GNU General Public License v3.0 (GPL-3.0)** 协议，详见 [LICENSE](./LICENSE)。
