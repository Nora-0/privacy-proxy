# Privacy Proxy AI Automation Guide

This document is designed for AI agents and automation tools that need to install and configure `privacy-proxy` automatically.

The goal is to make integration deterministic and low-ambiguity.

## Automation Goal

Install and enable `privacy-proxy` so that:

- sensitive values are sanitized before model execution
- trusted tools can receive restored real values
- session persistence stores placeholders instead of raw values
- memory persistence stores scrubbed content instead of raw values

## Important Boundary

This plugin alone does not guarantee that Discord monitor direct replies will show restored plaintext.

That behavior requires the Discord outbound path to trigger the existing `message_sending` hook before the final send.

Treat that as a separate channel integration task, not as plugin-only installation.

## Required Inputs

An automation tool should collect or infer these values:

- `OPENCLAW_CONFIG_PATH`
  Usually the path to `openclaw.json`
- `PLUGIN_SOURCE_PATH`
  Local path to this plugin directory
- `PLUGIN_INSTALL_PATH`
  Usually the same as `PLUGIN_SOURCE_PATH` for path installs
- whether Discord direct plaintext replies are required
- whether `trace.enabled` should be on or off
- whether `debugToolRestore` should be on or off

## Recommended Defaults

Use these defaults unless the user explicitly requests otherwise:

```json
{
  "debugToolRestore": false,
  "detectors": {
    "secret": true,
    "email": true,
    "phone": true,
    "identifier": true,
    "paymentCard": true,
    "nationalId": true
  },
  "customPatterns": [],
  "customLiterals": [],
  "placeholderTtlMs": 86400000,
  "maxEntries": 2048,
  "trace": {
    "enabled": false,
    "summaryOnly": true
  },
  "messagePlaceholderPolicy": "restore",
  "restoreDiscordOutboundMessages": true,
  "sessionPersistencePolicy": "placeholder",
  "memoryPersistencePolicy": "scrub",
  "defaultToolRestoreMode": "passthrough",
  "restoreAllowedTools": [
    "write",
    "edit",
    "apply_patch",
    "exec"
  ],
  "restorePassthroughTools": [],
  "restoreAllowedMessageActions": [
    "channel-info",
    "channel-list",
    "channel-create",
    "channel-edit",
    "channel-delete",
    "channel-move",
    "category-create",
    "category-edit",
    "category-delete"
  ],
  "identifierKeys": [],
  "unresolvedPlaceholderPolicy": "block"
}
```

## Files That Must Exist

Before editing configuration, verify that these files exist in the plugin directory:

- `package.json`
- `openclaw.plugin.json`
- `index.ts`
- `runtime/privacy.ts`

Optional but recommended:

- `runtime/pii-trace.ts`
- `README.md`
- `README.zh-CN.md`
- `TEST_CASES.md`

## Required Configuration Changes

Update `openclaw.json` under `plugins.installs`:

```json
{
  "privacy-proxy": {
    "source": "path",
    "sourcePath": "/path/to/extensions/privacy-proxy",
    "installPath": "/path/to/extensions/privacy-proxy"
  }
}
```

Update `openclaw.json` under `plugins.entries`:

```json
{
  "privacy-proxy": {
    "enabled": true,
    "config": {
      "debugToolRestore": false,
      "detectors": {
        "secret": true,
        "email": true,
        "phone": true,
        "identifier": true,
        "paymentCard": true,
        "nationalId": true
      },
      "customPatterns": [],
      "customLiterals": [],
      "placeholderTtlMs": 86400000,
      "maxEntries": 2048,
      "trace": {
        "enabled": false,
        "summaryOnly": true
      },
      "messagePlaceholderPolicy": "restore",
      "restoreDiscordOutboundMessages": true,
      "sessionPersistencePolicy": "placeholder",
      "memoryPersistencePolicy": "scrub",
      "defaultToolRestoreMode": "passthrough",
      "restoreAllowedTools": [
        "write",
        "edit",
        "apply_patch",
        "exec"
      ],
      "restorePassthroughTools": [],
      "restoreAllowedMessageActions": [
        "channel-info",
        "channel-list",
        "channel-create",
        "channel-edit",
        "channel-delete",
        "channel-move",
        "category-create",
        "category-edit",
        "category-delete"
      ],
      "identifierKeys": [],
      "unresolvedPlaceholderPolicy": "block"
    }
  }
}
```

## Post-Install Steps

After configuration is updated:

1. Restart OpenClaw
2. Run test prompts from `TEST_CASES.md`
3. Verify session persistence
4. Verify memory persistence
5. If trace is enabled, verify model-boundary redaction in `pii-trace.jsonl`

## Validation Contract

An AI tool should consider integration successful only if all of the following are true:

1. User input containing secrets or identifiers is persisted in `session.jsonl` as placeholders rather than raw values
2. Memory writes are persisted as scrubbed or placeholder values rather than raw values
3. Trusted tools in `restoreAllowedTools` receive restored values when required
4. Model-facing trace or equivalent evidence shows placeholder tokens before model execution

## Discord-Specific Rule

If the user explicitly requires this behavior:

```text
Discord monitor direct replies must show restored plaintext to end users
```

then the automation tool must not assume plugin installation is sufficient.

It must instead report:

- plugin installation is complete
- Discord direct-plaintext replies still require channel-side wiring into `message_sending`

## Failure Cases To Report Clearly

The automation tool should explicitly report these cases:

### Case 1. Plugin installed, but Discord direct plaintext not guaranteed

Report that:

- the plugin is installed correctly
- Discord direct plaintext is a separate integration concern

### Case 2. Model abstracts secrets on its own

Report that:

- the restore path may still be correct
- but the model may replace some secrets with abstractions like `<value>`
- once the model removes the recoverable placeholder signal, the plugin cannot reconstruct the original secret for the final reply

### Case 3. Trace disabled, so model-boundary proof is unavailable

Report that:

- configuration may still be correct
- but there is no direct trace evidence for model-facing redaction until trace is enabled temporarily

## Minimal Automation Output Format

A good automation summary should include:

```text
privacy-proxy installation: success|failed
config updated: yes|no
restart required: yes
session redaction verified: yes|no
memory redaction verified: yes|no
model-boundary redaction verified: yes|no
discord direct plaintext guaranteed: yes|no
notes: <short explanation>
```
