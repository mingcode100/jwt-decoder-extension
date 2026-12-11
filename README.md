# JWT 解析器（Chrome 扩展）

Manifest V3 扩展，本地解析 JWT 的 header / payload / 签名，标注时间声明，校验 HS256/384/512 签名。
全部运算在浏览器内完成，没有任何网络请求，令牌不会离开本机。

## 安装

1. 打开 `chrome://extensions/`
2. 右上角开启「开发者模式」
3. 「加载已解压的扩展程序」→ 选择本目录

## 用法

| 入口 | 操作 |
| --- | --- |
| 工具栏图标（或 `Alt+Shift+J`） | 打开弹窗，粘贴内容 |
| 弹窗「粘贴」 | 读剪贴板并解析 |
| 弹窗「从页面抓取」 | 扫描当前标签页的正文、`localStorage`、`sessionStorage` |
| 网页选中文字 → 右键「解析选中的 JWT」 | 把选区交给弹窗，图标出现 `JWT` 角标 |

粘贴框接受的不只是单个令牌：整段接口响应、curl 命令、日志都会被自动抽取，里面的多个 JWT 会变成顶部胶囊按钮，点击切换。
Payload 默认是表格视图（`JSON` 按钮切换原始 JSON），时间声明（`exp`/`iat`/`nbf` 等）下方显示相对时间和本地绝对时间。
签名面板可填 HMAC 密钥做本地校验；RS/ES/PS/EdDSA 需要公钥，本扩展不支持，会如实说明。

## 目录

```
manifest.json      扩展清单
jwt.js             解析库（纯函数，无 DOM 依赖，弹窗与测试共用）
popup.html/css/js  弹窗界面
background.js      右键菜单与角标
icons/             图标
test/jwt.test.mjs  解析库单元测试
tools/             图标生成脚本、Chromium 真机验证脚本
```

## 验证

```bash
node test/jwt.test.mjs      # 解析库单元测试
node tools/verify-popup.mjs # 用 Chromium 加载扩展并驱动弹窗，输出 screenshot.png
```

`verify-popup.mjs` 需要 Chromium（Playwright 自带的即可）。正式版 Chrome 会忽略 `--load-extension`，脚本优先选用 Chromium。

## 重新生成图标

```bash
python tools/make_icons.py
```

## 打包

```bash
npm run pack
```

生成 `dist/jwt-decoder-<版本>.zip`（版本号取自 `manifest.json`）。压缩包根目录就是扩展文件，可直接上传 Chrome Web Store；测试、工具脚本、截图和文档不会进包。

## 自动发布 Release

推送 `v<版本>` 标签即自动发布（如 `v1.0.0`）：

```bash
git tag v1.0.0
git push origin v1.0.0
```

流程见 [.github/workflows/release.yml](.github/workflows/release.yml)：先校验标签版本与 `manifest.json` 一致，再跑单测、打包 zip，最后用 `gh release create` 生成带 zip 附件的 Release。需要先在 GitHub 上创建仓库并配置 remote。
