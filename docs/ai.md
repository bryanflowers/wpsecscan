# AI / LLM features

WPSecScan supports OpenAI, Anthropic, and Ollama. With OpenAI it always uses
`gpt-4o-mini`, which OpenAI shuts down on 14 January 2027. **You bring your own
key** — the project ships no inference cost.

## Privacy + safety guards

- Some AI features replace e-mail addresses, IPs, card numbers, SSNs and keys
  with labels such as `[EMAIL]` before sending.
- Others do not. `ai-triage exec-brief` sends the site address and the finding
  counts. `ai-triage impact` sends the titles of the top three findings and
  the revenue and transaction figures you set. `ai-agent` sends the site
  address and the titles of high and critical findings.
- Some AI features strip known instruction-override phrases from finding
  evidence before sending. Not all do.
- `WPSECSCAN_NO_AI=1` switches off `--ai-explain-for`, `--ai-fix-pr-diff` and
  `--auto-pr-patches`. It does not stop `ai-triage` or `ai-agent`.

## Configure a backend

Pick one. If several are set, Anthropic is used first, then OpenAI, then Ollama.
The lines with `export` are for Linux, macOS and Git Bash. In PowerShell write
`$env:WPSECSCAN_ANTHROPIC_API_KEY="sk-ant-..."`, and the others the same way.

**Anthropic** (recommended for accuracy):
```
export WPSECSCAN_ANTHROPIC_API_KEY=sk-ant-...
```

**OpenAI**:
```
export WPSECSCAN_OPENAI_API_KEY=sk-...
```

**Ollama** (runs on the server you point it at; leave out the first line where the
Ollama app or service already runs):
```
ollama serve &
ollama pull llama3
export WPSECSCAN_OLLAMA_URL=http://localhost:11434
```

`ANTHROPIC_API_KEY` and `OPENAI_API_KEY` are read too.

## What uses the model

| Command | What you get |
|---------|--------------|
| `--ai-explain-for client` (or `dev`, `exec`) | AI text for high and critical findings, at most 25, in the Markdown, CSV and auditor PDF reports |
| `--ai-fix-pr-diff CHECK_ID` | A draft patch and a pull-request description for the worst finding of that check, in local files |
| `--auto-pr-patches` | The same for findings at or above `--push-min-sev` (default high) whose fix text names `wp-config.php`, `.htaccess`, `header.php` or `functions.php` |
| `ai-triage exec-brief REPORT.json` | A short executive brief |
| `ai-triage impact REPORT.json` | A business-impact estimate for the top three findings |
| `ai-triage tickets REPORT.json` | Ticket drafts for up to 20 high and critical findings |
| `ai-triage timeline EVENTS.json` | A narration of a list of events |
| `ai-triage kev REPORT.json` | For findings with a CVE ID: whether it is in CISA KEV, and a short note from the model |
| `ai-agent URL` | Suggested follow-up commands, based on the last saved scan of that URL |

`REPORT.json` is the JSON report of a scan. Each `ai-triage` command has its own
toggle and returns an empty result while the toggle is off:

```
wpsecscan ai-options set exec_brief_generator true
wpsecscan ai-options set business_impact_estimator true
wpsecscan ai-options set ticket_autogen true
wpsecscan ai-options set timeline_narrator true
wpsecscan ai-options set realtime_kev_correlation true
```

In v2.9.3 AI calls are not recorded, so `wpsecscan ai-cost` shows no costs.

## `wpsecscan ai`

`wpsecscan ai SUB` has 7 names. These work and use no language model:

```
wpsecscan ai injection-check RESPONSE.txt      # known prompt-injection phrases in a file
wpsecscan ai control-map REPORT.json --framework pci   # or iso27001; hipaa lists NIST 800-53 control numbers
wpsecscan ai visual-diff OLD.json NEW.json     # findings added and removed
```

In v2.9.3 `ai remediation`, `ai plan`, `ai drift` and `ai waf-rule` always
answer `skipped`.

## Running without AI

To run without AI, unset the API keys and the Ollama URL before you start the
scan.

Known limits: https://wpsecscan.com/docs/#known-limits
