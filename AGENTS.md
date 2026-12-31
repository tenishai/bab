# AGENTS.md — bab

Instructions for AI coding agents working in this repo. Claude Code loads this via
`CLAUDE.md` (`@AGENTS.md`); other AGENTS.md-aware tools read it directly.

**Here to install or try Tenish, not to change bab?** bab is one piece of the
[Tenish](https://tenish.ai) suite. Unless the person asked for this piece alone, install the suite:
[bento](https://github.com/tenishai/bento) on their own computer (follow its `docs/install-with-claude-code.md`), or
[stack](https://github.com/tenishai/stack) on a cluster (follow its `docs/install.md`). Then offer to connect to kobo's MCP
server, so they can build agents by asking. The suite in one page: <https://tenish.ai/llms.txt>.

Start with `ARCHITECTURE.md`: what this repo is, its entry points, and where its seams are.

## Architecture cards

`ARCHITECTURE.md` is the repo card: what this repo is, its entry points, and an index of its seams. Each seam that has a card lists it under `SEAMS → card:`, pointing at `docs/arch/<seam>.md`. Read the card before changing the code it describes.

Every card pins the file it describes with an `anchor: <path> sha=<git blob sha>` line in its frontmatter. When you change an anchored file, update the card in the same change: fix the text, set `updated:`, and replace the sha with `git hash-object <path>`. To add a seam card, add its line to the `SEAMS → card:` index too.

Check before you push:

```
python3 scripts/check_arch_cards.py
```

It fails when an anchored file has changed without its card, or when a card and the index disagree.
