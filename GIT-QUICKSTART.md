# Git Quickstart — Network Recon Tool

A practical cheat sheet for this project. Claude Code does most commits for you; this
covers the one-time setup, how to review its work, and how to undo anything.

---

## 0. One-time setup (do this once per machine)

Check git is installed:

```
git --version
```

If it's missing, install it from https://git-scm.com/download/win (accept defaults).

Tell git who you are (only needed once ever, globally):

```
git config --global user.name  "Matt Donker"
git config --global user.email "mattdonker76@gmail.com"
```

---

## 1. Initialize the repo (once, in the project folder)

```
cd "C:\_CybersecurityApps\Network Recon"
git init
git add .
git commit -m "Initial commit: project brief, schema design, gitignore, nmap fixture"
```

That takes a snapshot of everything currently in the folder. From here on, every change
is tracked and recoverable.

---

## 2. The daily loop (what actually happens)

The mental model: **edit → stage → commit.**

- **edit** — you or Claude Code change files.
- **stage** (`git add`) — pick which changes go into the next snapshot.
- **commit** (`git commit`) — save that snapshot with a message.

Claude Code runs this loop itself as it builds — CLAUDE.md tells it to commit in small,
working increments. So most of the time you don't type these; you just watch the commits
appear. Your job is mainly to **review** and occasionally **undo**.

Manual version, if you ever want it:

```
git add .
git commit -m "Add nmap XML parser and passing unit tests"
```

---

## 3. Review what happened

```
git status         # what's changed but not yet committed
git diff           # exact line-by-line changes, not yet staged
git log --oneline  # history of commits, newest first
git show HEAD      # full detail of the most recent commit
```

`git log --oneline` is the one you'll use most — it's the running record of everything
Claude Code built, one line per step.

---

## 4. Undo things (the safety net)

Because everything is committed, nothing is ever truly lost. Common rescues:

```
git restore <file>              # throw away uncommitted changes to one file
git restore .                   # throw away ALL uncommitted changes
git checkout <commit> -- <file> # pull one file back from an earlier commit
git revert HEAD                 # make a NEW commit that undoes the last one (safe)
git reset --hard HEAD~1         # delete the last commit entirely (destructive — be sure)
```

If Claude Code makes a change you don't like, `git restore .` (before it commits) or
`git revert HEAD` (after) gets you back to safe ground. This is exactly why CLAUDE.md
keeps commits small — each one is an easy point to roll back to.

> The `.claude/settings.json` in this repo **denies `git push`**, so Claude Code can edit
> and commit locally but cannot push to a remote. You stay in control of what leaves your
> machine.

---

## 5. Optional: back it up to a remote (GitHub/GitLab)

Only if you want an off-machine copy. **Make the repo PRIVATE** — this project's schema and
any test data touch DoD-relevant recon concepts, so it should never be public.

1. Create a new **private** empty repo on GitHub (no README/gitignore — you already have them).
2. Connect and push:

```
git remote add origin https://github.com/<you>/network-recon.git
git branch -M main
git push -u origin main
```

After that, your own manual `git push` sends the latest commits up. (Claude Code still
won't push — that's yours to run.)

---

## 6. Rhythm that works well with Claude Code

- Let Claude Code build a milestone chunk and commit it.
- `git log --oneline` to see what it did; `git show HEAD` or `git diff HEAD~1` to read the
  actual changes.
- If good, keep going. If not, `git revert HEAD` and tell Claude Code what to change.
- Push to your private remote at the end of a session if you want the backup.
