# Use a local System One server instead of TypeSafe

The guard asks Jev its questions over the System One protocol: one
`POST /v1/systemone` with a `state`, a `model` and a `questions` object. Any
server that speaks that protocol can answer. Ollama 0.35.1 and later and
llama.cpp b11379 and later both serve it, so the guard can run against a
local model such as `clef:cloud` with no TypeSafe account.

## Point the guard at it

Two environment variables, both optional:

| Variable | Default | Meaning |
|---|---|---|
| `JEVKIT_API_URL` | `https://api.typesafe.ai/v1/systemone` | Where the request goes. |
| `JEVKIT_MODEL` | `jev-latest` | The `model` field sent with every request. |

The hook inherits them from Claude Code, so the simplest place is the `env`
block of `~/.claude/settings.json`:

```json
{
  "env": {
    "JEVKIT_API_URL": "http://127.0.0.1:11434/v1/systemone",
    "JEVKIT_MODEL": "clef:cloud"
  }
}
```

Use the model name exactly as the server lists it. Ollama answers `404
model 'clef' not found` for `clef` when only `clef:cloud` is pulled.

## The key file still has to exist

The guard skips judging when it finds no key, so write a placeholder. A local
server ignores it. The path is `~/.config/jev-kit/env` on Linux and macOS and
`%APPDATA%\jev-kit\env` on Windows:

```text
TYPESAFE_API_KEY=local-placeholder
```

## Install and check

Install as usual: [install.md](install.md), or
[INSTALL-WINDOWS.md](INSTALL-WINDOWS.md) on native Windows. Then confirm the
server answers a real guard question. This sends the tier-guard question set
and prints the choice the model made:

```bash
python3 - <<'EOF'
import json, os, urllib.request
from airlock import questions
body = {
    "state": "subagent_type: scout\ndescription: find API_URL\nprompt: grep for API_URL",
    "model": os.environ["JEVKIT_MODEL"],
    "questions": questions.tier_questions(),
}
req = urllib.request.Request(
    os.environ["JEVKIT_API_URL"],
    data=json.dumps(body).encode(),
    headers={"Content-Type": "application/json"},
)
answers = json.load(urllib.request.urlopen(req, timeout=60))["answers"]
print(answers["task_kind"]["choice"])
EOF
```

Run it from the repository root. A working server prints `lookup`.

## Limits

- **The warm daemon is HTTPS only.** With an `http://` URL on Linux or macOS
  the daemon's connection fails and every call falls back to the direct
  request, which works. Use an `https://` endpoint if you want the warm
  connection.
- **The browser agent follows them too.** `vendor/jev-ultrafast` sends Jev's
  decisions to `JEVKIT_API_URL` and takes the model from `TYPESAFE_MODEL`,
  then `JEVKIT_MODEL`. It skips the warm daemon while a custom URL is set.
  Its text-writing step is a separate model and is unchanged.
- **Judgement quality is the model's.** The rules table and the confidence
  thresholds were tuned against Jev. Stay in shadow mode and read the log
  before you arm `enforce`; see
  [Shadow first, then enforce](../README.md#shadow-first-then-enforce).
- **A slow local model fails open.** The enforce budget is 1500 ms on POSIX
  and 2000 ms on Windows. A call that misses it is allowed through, not
  denied.
