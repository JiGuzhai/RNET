# Publishing to GitHub (manual)

The local repository is prepared; nothing is pushed automatically.
Suggested repository name: **rnet**.

## 1) Install GitHub CLI (optional)

```powershell
winget install --id GitHub.cli
gh auth login
```

## 2) Create the remote and push

With a personal access token (PAT, scope ``repo``):

```powershell
git remote add origin https://<TOKEN>@github.com/<user>/rnet.git
git push -u origin main
git push origin v0.1.0
```

Without `gh`, create the repository in the GitHub web UI first, then:

```powershell
git remote add origin https://github.com/<user>/rnet.git
git push -u origin main
git push origin v0.1.0
```

## 3) Verify what is public

```powershell
git ls-files | Measure-Object -Line
git ls-files | Select-String -Pattern 'config\.json$|\.env$|\.pem$|\.key$|data/|\.venv/|weap/bin/'
```

The last command must return no matches. If it does, remove the file from the
index (``git rm --cached <path>``), add it to ``.gitignore`` and commit.

## Notes

- ``config.json`` stays local; ship ``config.example.json`` only.
- Never commit ``data/`` (traffic evidence / reports contain real target data).
- Never commit ``weap/bin/`` binaries.
## 4) 发布前检查清单（打 tag 前逐条勾）

- [ ] 工作区干净：`git status --porcelain` 无输出
- [ ] 版本 tag 正确：`git tag -l` 能看到目标版本，`git describe --tags` 指向当前 commit
- [ ] 没有运行期文件入库：
  `git ls-files | Select-String -Pattern '^(config\.json|data/|\.venv/|weap/bin/)'` 无输出
- [ ] `README.md` / `docs/rnet-architecture.md` 与当前功能一致（角色、命令、复合编号、迁移数）
- [ ] 在**干净机器 + 干净 venv** 按 README 从 0 走一遍：
  clone → `python -m venv .venv` → `pip install -r requirements.txt` → `copy config.example.json config.json`
  → `first_setup.py` → `weap/install.py install --only httpx,ffuf,nmap` → `pytex.py doctor`（56/56）
- [ ] `python pytex.py --help`、`python weap/install.py --help` 正常
- [ ] `pip install --dry-run -r requirements.txt` 能解析（无版本冲突）
- [ ] 敏感信息扫描无命中：
  `git grep -nE 'sk-[A-Za-z0-9]{16,}|BEGIN (RSA|OPENSSH|EC) PRIVATE KEY'`
- [ ] CI 语法有效（`python -c "import yaml; yaml.safe_load(open('.github/workflows/ci.yml'))"`）
- [ ] push 后 GitHub Actions 变绿（`build` job；`doctor` job 默认关闭，启用方法见 ci.yml 注释）
- [ ] 打 tag 并推送：`git tag vX.Y.Z && git push origin vX.Y.Z`

> 清单里的命令都在仓库根目录执行；Windows 用 `.venv\Scripts\python.exe`，
> Linux/macOS 用 `.venv/bin/python`。