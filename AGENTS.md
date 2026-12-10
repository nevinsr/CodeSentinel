# Agent Workflow Rules — CodeSentinel

## GitHub Synchronization Policy
At the end of every completed step, module implementation, benchmark run, or bug fix:
1. Run `git status` to verify no large binaries, datasets, model weights, or `.venv` artifacts matched by `.gitignore` are staged.
2. Run `git add` on the updated tracked source, config, documentation, test, and metric JSON files.
3. Run `git commit -m "<concise descriptive message>"`.
4. Run `git push origin main` to keep the remote repository synchronized.
5. Do not overwrite or restructure `README.md` during routine commits unless explicitly requested.
