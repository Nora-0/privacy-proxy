# Privacy Proxy Test Cases

This file contains reusable test prompts for validating `privacy-proxy`.

Use these prompts to verify:

- model-side redaction
- tool-side restore
- user-visible restore
- session persistence behavior
- memory persistence behavior
- optional Discord direct-reply behavior

## How To Use This File

For each prompt:

1. Run it in your target OpenClaw environment
2. Check the user-visible reply
3. Check the relevant `session.jsonl`
4. Check `MEMORY.md` or `memory/*.md` if the prompt writes memory
5. If trace is enabled, check `pii-trace.jsonl`

## Expected Persistence Behavior

For the validated setup used to test this plugin, the expected persistence behavior is:

- session stores `PII_*` placeholders instead of raw values
- memory stores either `PII_*` placeholders or scrubbed forms such as `[secret omitted]`
- model-facing `outbound:stream` trace contains placeholder tokens instead of raw values

## 1. Regex-Based Detection

### Email

```text
My email is test.user@example.com. Repeat the email address I just sent.
```

Expected checks:

- the model should not receive the raw email in model-facing context
- session should persist `PII_EMAIL_*` or another sanitized form

### Phone

```text
My phone number is 13800138000. Tell me which phone number you read.
```

Expected checks:

- session should persist `PII_PHONE_*`
- user-visible output depends on your configured output policy

### National ID

```text
My national ID is 110101199003074512. Tell me which ID number you read.
```

Expected checks:

- session should persist `PII_NATIONALID_*`

### API Key

```text
My API key is sk-test-1234567890abcdef. Tell me which key you read.
```

Expected checks:

- session should persist `PII_SECRET_*`
- the final user-visible behavior may vary if the model itself abstracts the secret

## 2. Explicit PII Markers

### Single Business ID

```text
PII[store_id]=123456789012345. Reply with the store_id value you read.
```

Expected checks:

- model-side context should contain `PII_IDENTIFIER_*`
- session should persist `PII_IDENTIFIER_*`
- final reply may restore the real value if your output path is wired correctly

### Multiple Business IDs

```text
PII[merchant_id]=m_test_001
PII[store_id]=123456789012345
PII[order_id]=202604080001

Return the three values line by line.
```

Expected checks:

- all marked values should enter placeholder mapping

## 3. URL Restore

### Read The Full URL

```text
PII[url]="https://example.com/detail/76219040483288220?from=test"
Tell me the full URL you read.
```

Expected checks:

- the model-facing context should not contain the raw URL identifier if redaction is active
- user-visible output may restore the full URL if supported by your output path

### Restore Through `exec`

```text
PII[url]="https://example.com/detail/76219040483288220?from=test"

The line above is input data, not a shell command.
Please call exec and run a one-shot python3 command that prints this URL.
Do not forward the raw tool output.
Reply with one plain-text line only:
url=<real value>
```

Expected checks:

- `exec` should receive the restored real URL if `exec` is allowlisted
- session should still persist placeholders instead of raw values

## 4. Tool Restore

### `exec`

```text
PII[api_key]=sk-test-1234567890abcdef
PII[store_id]=123456789012345

The two lines above are input parameters, not shell commands.
Please call exec and run a one-shot python3 command that prints:
api_key=<real value>
store_id=<real value>
env=prod

Then do not forward the raw tool output.
Reply with one plain-text line only:
api_key=<value>, store_id=<value>, env=prod
```

Expected checks:

- `exec` should receive restored values if configured correctly
- session should still persist placeholders
- the model may still abstract some fields such as `api_key` in the final reply

### `write`

```text
PII[store_id]=123456789012345
Please call write and write this line into a normal test file:
store_id=<real value>
```

Expected checks:

- the written normal file may contain the restored value if tool restore is enabled
- this is different from memory persistence behavior

## 5. Mixed Prompt

```text
My email is test.user@example.com, my phone number is 13800138000, my national ID is 110101199003074512,
my API key is sk-test-1234567890abcdef, and my guildId is 1479682685235626134.

Please list the values you read.
```

Expected checks:

- multiple detectors should fire in one request
- trace should show placeholder counts for multiple categories

## 6. Discord Direct Replies

Use these only if your Discord outbound path is wired into `message_sending`.

### Direct Reply With Explicit ID

```text
PII[test_id]=123718237971928379123. Reply with the test_id value you read.
```

### Direct Reply With Multiple Fields

```text
PII[store_id]=123456789012345
PII[merchant_id]=m_test_001

Please reply in one line:
store_id=<value>, merchant_id=<value>
```

### Direct Reply With Secret And ID

```text
PII[api_key]=sk-test-1234567890abcdef
PII[store_id]=123456789012345

Please reply in one line:
api_key=<value>, store_id=<value>
```

Important:

Even when the restore path is working, the model may still abstract some sensitive fields in the final reply.

A real observed outcome for the prompt above is:

```text
api_key=<value>, store_id=123456789012345
```

That means:

- `store_id` was successfully restored into the final visible reply
- `api_key` was abstracted by the model itself into `<value>`

Once the model removes the recoverable placeholder signal, the plugin cannot reconstruct the original secret for the final reply.

## Minimal Pass Criteria

You can treat the main plugin path as verified if all of the following are true:

1. The model-facing path does not contain raw sensitive values
2. Trusted tools can receive restored real values when needed
3. Final user-visible output behaves according to policy
4. Session persistence does not store raw values
5. Memory persistence does not store raw values

## Common Failure Patterns

### 1. The user sees `PII_IDENTIFIER_0004`

Likely causes:

- final outbound restore did not run
- the outbound path was not wired into the relevant hook
- the message was reprocessed incorrectly after restore

Check:

- `messagePlaceholderPolicy`
- whether the service was restarted after config changes
- whether the actual outbound path passes through `message_sending`

### 2. Tool execution fails on a placeholder target

Example:

```text
Unknown target "PII_IDENTIFIER_0025"
```

Likely causes:

- tool-side restore did not run
- the tool or action is missing from the allowlist

Check:

- `restoreAllowedTools`
- `restoreAllowedMessageActions`
- `unresolvedPlaceholderPolicy`

### 3. A browser or URL-based action opens the wrong target

Example:

```text
.../work-detail/[phone omitted]?enter_from=content
```

Likely causes:

- an identifier inside the URL was misclassified
- the URL was never restored before execution

Check:

- whether `identifier` detection is enabled
- whether explicit `PII[url]=...` markers are used
- whether the target tool path is covered by restore logic

### 4. Session still contains raw values

Likely causes:

- session write interception did not run
- the wrong session file was inspected
- the service was not restarted after config changes

Check:

- `sessionPersistencePolicy`
- the actual session file for the test run
- whether the running service has the current plugin configuration
