# Portero

[![Tests](https://github.com/M4k0y/portero/actions/workflows/tests.yml/badge.svg)](https://github.com/M4k0y/portero/actions/workflows/tests.yml)

A small guard between an AI agent and your computer. Before Claude Code uses a tool, Portero answers **allow**, **ask** or **deny**, and writes the decision to a log.

"Portero" is Spanish for doorman.

## Why

An agent can be tricked by a web page, an email or a file with hidden instructions. Telling the AI to be careful is not enough. The limit has to be outside the AI.

## Install

You need Python 3.9 or later. There is nothing else to install.

```bash
git clone https://github.com/M4k0y/portero.git
python3 portero/portero.py install /path/to/your/project
```

Keep the `portero` folder where it is. Turn Portero off before you move or delete it, or Claude Code will be blocked in that project.

Start a new Claude Code session in that project. To see what happened, or to turn Portero off:

```bash
python3 portero/portero.py log /path/to/your/project
python3 portero/portero.py remove /path/to/your/project
```

## What it does

| The agent wants to | Portero answers |
|---|---|
| Read a file in the project | allow |
| Change a file in the project | ask |
| Read a file outside the project | ask |
| Change a file outside the project | deny |
| Open `.env`, SSH keys or other secrets | deny |
| Change Portero's rules, `.claude` or `.git` | deny |
| Run `git status` or another safe command | allow |
| Run any other command | ask |
| Run `sudo`, `rm -rf` or a download piped to a shell | deny |

If Portero fails, the answer is deny.

To change a list, create `portero.json` in the project. Each list you write replaces the default one:

```json
{"safe_commands": ["git status", "npm test"]}
```

For daily work, `"unsure": "defer"` leaves every "ask" to Claude Code's own permission mode, and Portero only denies. `"folders"` adds other places where the agent may work. You can also keep the rules in `.claude/portero.json`.

## The attacks are in the tests

`tests/test_portero.py` tries to escape with `..`, links, similar folder names, hidden commands and broken requests.

```bash
python3 -m unittest discover -s tests
```

## What it does not do

- It is not a sandbox. If you approve a command, that command can do anything your user can do.
- The list of blocked commands stops common mistakes. A determined attacker can write the same thing in another way, so every unknown command asks.
- The agent runs as your user, so an approved command could also change the log.
- It protects Claude Code only, on the project where you install it. I have tested it on macOS.

For stronger isolation, use a container or a virtual machine as well.

## Status

Version 0.2, an early version. I built it with help from Claude. More of my work: [m4k0y.github.io](https://m4k0y.github.io)

## License

MIT
