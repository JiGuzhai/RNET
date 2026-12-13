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