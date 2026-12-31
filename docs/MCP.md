# eNGF for AI apps (MCP)

`engfctl mcp` lets an AI app read what eNGF knows and propose changes, over the Model Context Protocol. The AI app starts it and
talks to it over standard input and output. There is no port, no account and no connection of its own.

## Setup

1. In eNGF, Settings, Privacy & Data, turn on **Allow engfctl to read and block**, then **AI apps may read and ask for changes (MCP)**.
2. Tell the AI app how to start the server.

Claude Code:

```bash
claude mcp add engf -- /Applications/eNGF.app/Contents/Resources/engfctl mcp
```

Claude Desktop: Settings, Developer, Edit Config, then add this to `claude_desktop_config.json` and open Claude again:

```json
{
  "mcpServers": {
    "engf": {
      "command": "/Applications/eNGF.app/Contents/Resources/engfctl",
      "args": ["mcp"]
    }
  }
}
```

Any other app that starts MCP servers over standard input and output takes the same command. eNGF reports the new entry as **MCP server
added**, as for every server.

## Tools

| Tool | Does |
|---|---|
| `get_status`, `list_rules`, `show_rule`, `list_rule_groups`, `list_blocklists` | Reads the state and the configuration. |
| `query_log`, `explain_connection`, `traffic_summary` | Reads the connection history, and why a connection was allowed or blocked. |
| `list_findings`, `list_incidents` | Reads what eNGF found. |
| `block_host` | Asks to block a server for 5 minutes to 30 days. A host name this Mac has not connected to lately blocks its whole base domain; the question shows which. |
| `add_rules` | Asks to add 1 to 20 rules in the short form of Paste Rules. |
| `set_rule_enabled`, `delete_rule` | Asks to switch or delete one rule. |

Not offered on purpose: answering a connection that waits, pausing, the mode, Lockdown, settings, captures, backup and restore.

## Every change waits for you

- eNGF asks before each change, also before one that only blocks, and also when **Ask before engfctl loosens protection** is off. The question
  shows what will be applied and which programs asked. No answer within a minute is a no.
- Allow counts only when a mouse click from hardware goes down and up on the button, or the space bar presses it after the Tab key moved the
  keyboard focus there, two seconds or more after the question came to the front. A press through the accessibility interface, with a posted event
  or after a program moved the focus is a no. A click elsewhere in the window does not help it. When the window moves, the two seconds start again.
- What is left of this risk: a program that may control your Mac (Accessibility) can move the pointer or put the window under it just before you
  click for another reason, and the click then is a real one. The two seconds make that hard, not impossible. Software that poses as hardware, such
  as a virtual keyboard driver, is not told apart. Give that right to no AI app you do not trust.
- So Screen Sharing, Voice Control, Switch Control and VO-Space of VoiceOver cannot allow such a change. With VoiceOver, move the keyboard
  focus to Allow with Tab (System Settings, Keyboard, Keyboard navigation) once it can be pressed, and press Space alone, or make the change in eNGF's window.
- While the settings are locked every change is refused. After a no, or when the AI app gives up its
  question, the next one has to wait, longer each time.
- The audit log holds each question and change as `AI app`.

## What you should know

- **What the AI app reads leaves eNGF's hands.** Host names, addresses, program names and paths go to the app, and usually to its AI provider.
  Values that look like keys are masked, but that is a guess, not a guarantee.
- **Texts in the log come from strangers.** A server or program can choose a name that reads like an instruction. The tools return such texts as
  data in named fields, cut to 600 characters, and tell the model not to follow them. A model may still be misled, so read the question. Names and
  notes in it may be the AI app's own words.
- **An AI app that can run commands can also call plain `engfctl`.** eNGF cannot tell the two apart by who calls. Plain `engfctl` then does what its own
  switches allow: read the configuration and `block`, and with **engfctl may change protection and read history** on also everything else, where
  only a change that may loosen protection asks first. Leave that switch off if you want AI apps to have only this way.
  The answers name no `engfctl` commands, but a model may know them.
- An answer holds at most 200 entries and 64 KB in all, so often fewer entries. `truncated` says that something was cut, `total` how many there
  are, and for `query_log` `fetched` how many were found within the limit, with `more_possible` when the limit was reached. Of a list inside an
  entry 50 are kept, with the number beside it (`…_total`).
