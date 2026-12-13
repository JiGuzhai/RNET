# pytex 自带武器库

本目录保存可选的 Windows x64 命令行工具，安装后由 Bash 工具自动加入 `PATH`。

## 工具

第一批只自动安装：

- `httpx`（web-recon）
- `ffuf`（fuzz）

`nmap` / `naabu` / `hydra` / `masscan` 是主机层工具，只在 `manifest.json` 中登记
`host_layer: true, installed: false`，不会自动下载；禁止对目标 IP 直扫/爆破。

## 使用

```powershell
python weap/install.py list
python weap/install.py install --only httpx,ffuf
python weap/install.py verify
```

也可以从主 CLI：

```powershell
python pytex.py weap list
python pytex.py weap install --only httpx,ffuf
python pytex.py weap verify
```

安装器只访问 GitHub Releases（允许 `github.com` / `objects.githubusercontent.com`
及其子域）与 PyPI 域名，下载后校验 ZIP 与 PE `MZ` 头，再运行 `--version` 校验并
写回 `manifest.json`。日志在 `install.log`，失败只输出一行原因。

`bin/` 会自动前置到 Bash 的 `PATH`；`WORDLIST_DIR` 指向 `wordlists/`。