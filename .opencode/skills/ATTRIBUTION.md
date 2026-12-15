# Skill Attribution

All skills installed in this repository are MIT-licensed and were reviewed for
safety before installation (no credential access, no network exfiltration, no
destructive or obfuscated commands, no prompt-injection patterns).

| Skill ID | Location | Original author / repository | License | Retrieved |
| --- | --- | --- | --- | --- |
| `fastapi` (official) | `.agents/skills/fastapi/` | FastAPI team — [fastapi/fastapi](https://github.com/fastapi/fastapi), bundled at `fastapi/.agents/skills/fastapi/` | MIT | 2026-12-09 |
| `fastapi-reviewer` | `.opencode/skills/fastapi-reviewer/` | Affaan ([@affaan-m](https://github.com/affaan-m)) — [affaan-m/ECC](https://github.com/affaan-m/ECC) (originally `affaan-m/everything-claude-code`), `agents/fastapi-reviewer.md` | MIT | 2026-12-09 |
| `fastapi-templates` | `.opencode/skills/fastapi-templates/` | Wshobson ([@wshobson](https://github.com/wshobson)) — [wshobson/agents](https://github.com/wshobson/agents), `plugins/api-scaffolding/skills/fastapi-templates/` | MIT | 2026-12-09 |
| `fastapi-expert` | `.opencode/skills/fastapi-expert/` | Jeff Smolinski ([@Jeffallan](https://github.com/Jeffallan)) — [Jeffallan/claude-skills](https://github.com/Jeffallan/claude-skills), `plugin/skills/fastapi-expert/` | MIT | 2026-12-09 |
| `fastapi-clean-architecture` | `.opencode/skills/fastapi-clean-architecture/` | Rafael Kamimura ([@rafaelkamimura](https://github.com/rafaelkamimura)) — [rafaelkamimura/claude-tools](https://github.com/rafaelkamimura/claude-tools), `skills/fastapi-clean-architecture/` | MIT | 2026-12-09 |

## Catalog pages (not original sources)

The following URLs from the original task are catalog/directory pages, not the
skill sources. Original repositories were located and used instead:

- `https://claudecowork.im/resources/fastapi-reviewer` → points to `affaan-m/everything-claude-code` (now `affaan-m/ECC`)
- `https://awesomeskill.ai/skill/agents-fastapi-templates` → points to `wshobson/agents`

## Official FastAPI skill — installation note

The official install command is:

```bash
uvx library-skills install --skill fastapi --yes
```

`uv`/`uvx` was not available on this machine at installation time, so the skill
was installed manually from the official repository (`fastapi/fastapi` @
`master`, path `fastapi/.agents/skills/fastapi/`) with content preserved
verbatim. This is the same content `library-skills` extracts from the installed
`fastapi` package.

Once Python tooling is set up (Phase 4+), refresh it with the official command
from the project root so the skill matches the pinned FastAPI version:

```bash
uvx library-skills install --skill fastapi --yes
```

## Adaptations

- `fastapi-reviewer`: upstream is a Claude Code *subagent* definition
  (`tools:` / `model:` frontmatter keys). Installed as an OpenCode skill with
  those Claude-specific keys removed and license/source metadata added; review
  guidance content is verbatim.
- `fastapi-templates`, `fastapi-clean-architecture`: license/source metadata
  added to frontmatter; content verbatim.
- `fastapi-expert`: content and frontmatter verbatim (upstream already declares
  MIT license and author metadata).
