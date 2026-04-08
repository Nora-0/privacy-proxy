const EMAIL_RE = /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi;
const PHONE_RE = /(?<![A-Za-z0-9_])(?:\+?\d[\d\s().-]{6,}\d)(?![A-Za-z0-9_])/g;
const PAYMENT_CARD_RE = /(?<!\d)\d(?:[ -]?\d){12,18}(?!\d)/g;
const NATIONAL_ID_RE = /(?<![A-Z0-9])\d{17}[\dXx](?![A-Z0-9])/g;
const IDENTIFIER_VALUE_RE = /^\d{15,22}$/;
const EXPLICIT_PII_LABEL_RE = /^[A-Za-z0-9_.-]+$/;
const SECRET_ASSIGNMENT_RE =
  /(?<![\p{L}\p{N}_])["']?[A-Z0-9_.-]*(?:API[_-]?KEY|ACCESS[_-]?TOKEN|REFRESH[_-]?TOKEN|CLIENT[_-]?SECRET|CHANNEL[_-]?SECRET|WEBHOOK[_-]?SECRET|TOKEN|SECRET|PASSWORD|PASSWD)["']?\s*[:=]\s*(["']?)([^\s"'\\]+)\1/giu;
const SECRET_CLI_FLAG_RE = /--(?:api[-_]?key|token|secret|password|passwd)\s+(["']?)([^\s"']+)\1/gi;
const SECRET_AUTHORIZATION_BEARER_RE = /Authorization\s*[:=]\s*Bearer\s+([A-Za-z0-9._\-+=]+)/gi;
const SECRET_BEARER_RE = /\bBearer\s+([A-Za-z0-9._\-+=]{18,})\b/g;
const SECRET_PEM_BLOCK_RE =
  /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z ]*PRIVATE KEY-----/g;
const SECRET_JWT_RE = /\b(eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b/g;
const PII_PLACEHOLDER_RE = /\bPII_[A-Z_]+_\d{4}\b/g;
const HTTP_URL_RE = /\bhttps?:\/\/[^\s<>"'`]+/gi;
const SCRUBBED_PLACEHOLDER_RE =
  /\[(?:email|phone|id|payment card|national id|secret) omitted\]/gi;
const PROTECTED_CONFIG_FILE_RE =
  /(?:^|\/)(?:openclaw\.json|\.env(?:\.[^/]+)?|[^/]+\.(?:json|ya?ml|toml|ini|conf))$/i;
const MESSAGE_ROUTING_KEY_SET = new Set([
  "target",
  "to",
  "channel_id",
  "channel_ids",
  "guild_id",
  "guild_ids",
  "category_id",
  "category_ids",
  "parent_id",
  "parent_ids",
  "thread_id",
  "thread_ids",
  "reply_to",
  "message_id",
  "message_ids",
  "user_id",
  "user_ids",
  "member_id",
  "member_ids",
  "role_id",
  "role_ids",
]);
const TOOL_URL_KEY_SET = new Set(["url", "target_url", "href", "link"]);
const EXPLICIT_PHONE_KEYS = new Set(
  ["phone", "phone_number", "mobile", "mobile_phone", "telephone", "tel"].map((entry) =>
    normalizeStructuredKey(entry),
  ),
);
const EXPLICIT_EMAIL_KEYS = new Set(
  ["email", "email_address", "mail"].map((entry) => normalizeStructuredKey(entry)),
);
const EXPLICIT_NATIONAL_ID_KEYS = new Set(
  ["national_id", "nationalid", "id_card", "id_number"].map((entry) =>
    normalizeStructuredKey(entry),
  ),
);
const EXPLICIT_PAYMENT_CARD_KEYS = new Set(
  ["payment_card", "card_number", "bank_card", "credit_card", "debit_card"].map((entry) =>
    normalizeStructuredKey(entry),
  ),
);
const EXPLICIT_SECRET_KEYS = new Set(
  [
    "secret",
    "token",
    "api_key",
    "apikey",
    "password",
    "passwd",
    "webhook_secret",
    "client_secret",
    "access_token",
    "refresh_token",
  ].map((entry) => normalizeStructuredKey(entry)),
);

const SECRET_RAW_PATTERNS: ReadonlyArray<{ regex: RegExp; captureGroup?: number }> = [
  { regex: /\b(sk-[A-Za-z0-9_-]{8,})\b/g, captureGroup: 1 },
  { regex: /\b(ghp_[A-Za-z0-9]{20,})\b/g, captureGroup: 1 },
  { regex: /\b(github_pat_[A-Za-z0-9_]{20,})\b/g, captureGroup: 1 },
  { regex: /\b(xox[baprs]-[A-Za-z0-9-]{10,})\b/g, captureGroup: 1 },
  { regex: /\b(xapp-[A-Za-z0-9-]{10,})\b/g, captureGroup: 1 },
  { regex: /\b(gsk_[A-Za-z0-9_-]{10,})\b/g, captureGroup: 1 },
  { regex: /\b(AIza[0-9A-Za-z\-_]{20,})\b/g, captureGroup: 1 },
  { regex: /\b(pplx-[A-Za-z0-9_-]{10,})\b/g, captureGroup: 1 },
  { regex: /\b(npm_[A-Za-z0-9]{10,})\b/g, captureGroup: 1 },
  { regex: /\bbot(\d{6,}:[A-Za-z0-9_-]{20,})\b/g, captureGroup: 1 },
  { regex: /\b(\d{6,}:[A-Za-z0-9_-]{20,})\b/g, captureGroup: 1 },
];

const DEFAULT_IDENTIFIER_KEYS = [
  "id",
  "ids",
  "guild_id",
  "guild_ids",
  "channel_id",
  "channel_ids",
  "category_id",
  "category_ids",
  "parent_id",
  "parent_ids",
  "thread_id",
  "thread_ids",
  "user_id",
  "user_ids",
  "member_id",
  "member_ids",
  "role_id",
  "role_ids",
  "account_id",
  "account_ids",
  "sender_id",
  "sender_ids",
  "message_id",
  "message_ids",
  "conversation_id",
  "conversation_ids",
  "space_id",
  "space_ids",
  "group_space",
] as const;

const SKIP_STRING_KEYS = new Set([
  "role",
  "type",
  "toolCallId",
  "toolName",
  "api",
  "provider",
  "model",
  "name",
  "stopReason",
  "thinkingSignature",
]);

type PiiKind =
  | "secret"
  | "email"
  | "phone"
  | "identifier"
  | "paymentCard"
  | "nationalId"
  | "literal";

type Match = {
  kind: PiiKind;
  start: number;
  end: number;
  value: string;
  labels?: string[];
};

type ExplicitPiiMarker = {
  start: number;
  end: number;
  key: string;
  normalizedKey: string;
  value: string;
  kind: PiiKind;
};

type TextRange = {
  start: number;
  end: number;
};

type Replacement = {
  kind: PiiKind;
  real: string;
  placeholder: string;
  updatedAt: number;
  labels?: string[];
};

type ReplacementScope = {
  sessionKey?: string;
  sessionId?: string;
};

type PersistencePolicy = "scrub" | "placeholder" | "passthrough";
type ToolRestoreMode = "restore" | "passthrough";
type MessagePlaceholderPolicy = "scrub" | "placeholder" | "passthrough" | "restore";

const DEFAULT_RESTORE_ALLOWED_TOOLS = ["write", "edit", "apply_patch"] as const;
const MAX_SCOPED_REPLACEMENT_STATES = 256;
const DEFAULT_REPLACEMENT_COUNTERS: Record<PiiKind, number> = {
  secret: 0,
  email: 0,
  phone: 0,
  identifier: 0,
  paymentCard: 0,
  nationalId: 0,
  literal: 0,
};

export type PrivacyProxyConfig = {
  debugToolRestore?: boolean;
  providerIncludeIds?: string[];
  providerExcludeIds?: string[];
  identifierKeys?: string[];
  detectors?: Partial<Record<PiiKind | "literal", boolean>>;
  customPatterns?: string[];
  customLiterals?: string[];
  placeholderTtlMs?: number;
  maxEntries?: number;
  unresolvedPlaceholderPolicy?: "block" | "passthrough";
  messagePlaceholderPolicy?: MessagePlaceholderPolicy;
  restoreDiscordOutboundMessages?: boolean;
  sessionPersistencePolicy?: PersistencePolicy;
  memoryPersistencePolicy?: PersistencePolicy;
  defaultToolRestoreMode?: ToolRestoreMode;
  restoreAllowedTools?: string[];
  restorePassthroughTools?: string[];
  restoreAllowedMessageActions?: string[];
  restorePassthroughMessageActions?: string[];
  trace?: {
    enabled?: boolean;
    filePath?: string;
    summaryOnly?: boolean;
    includeMessages?: boolean;
    includeSystem?: boolean;
    includeAssistantTexts?: boolean;
  };
};

type ReplacementState = {
  byReal: Map<string, Replacement>;
  byPlaceholder: Map<string, Replacement>;
  byLabel: Map<string, Replacement>;
  counters: Record<PiiKind, number>;
  updatedAt: number;
};

type RuntimeConfig = {
  debugToolRestore: boolean;
  detectors: Record<Exclude<PiiKind, "literal">, boolean>;
  identifierKeys: Set<string>;
  identifierAssignmentRegex: RegExp | null;
  customPatterns: RegExp[];
  customLiterals: string[];
  placeholderTtlMs: number;
  maxEntries: number;
  unresolvedPlaceholderPolicy: "block" | "passthrough";
  messagePlaceholderPolicy: MessagePlaceholderPolicy;
  restoreDiscordOutboundMessages: boolean;
  sessionPersistencePolicy: PersistencePolicy;
  memoryPersistencePolicy: PersistencePolicy;
  defaultToolRestoreMode: ToolRestoreMode;
  restoreAllowedTools: Set<string>;
  restorePassthroughTools: Set<string>;
  restoreAllowedMessageActions: Set<string>;
  restorePassthroughMessageActions: Set<string>;
};

const DEFAULT_CONFIG: RuntimeConfig = {
  debugToolRestore: false,
  detectors: {
    secret: true,
    email: true,
    phone: true,
    identifier: true,
    paymentCard: true,
    nationalId: true,
  },
  identifierKeys: new Set(DEFAULT_IDENTIFIER_KEYS.map((entry) => normalizeStructuredKey(entry))),
  identifierAssignmentRegex: buildIdentifierAssignmentRegex(DEFAULT_IDENTIFIER_KEYS),
  customPatterns: [],
  customLiterals: [],
  placeholderTtlMs: 24 * 60 * 60 * 1000,
  maxEntries: 2048,
  unresolvedPlaceholderPolicy: "block",
  messagePlaceholderPolicy: "scrub",
  restoreDiscordOutboundMessages: true,
  sessionPersistencePolicy: "scrub",
  memoryPersistencePolicy: "scrub",
  defaultToolRestoreMode: "passthrough",
  restoreAllowedTools: new Set(DEFAULT_RESTORE_ALLOWED_TOOLS),
  restorePassthroughTools: new Set(),
  restoreAllowedMessageActions: new Set(),
  restorePassthroughMessageActions: new Set(),
};

const globalReplacementState = createReplacementState();
const scopedReplacementStates = new Map<string, ReplacementState>();

function createReplacementState(): ReplacementState {
  return {
    byReal: new Map(),
    byPlaceholder: new Map(),
    byLabel: new Map(),
    counters: { ...DEFAULT_REPLACEMENT_COUNTERS },
    updatedAt: Date.now(),
  };
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (!value || typeof value !== "object") {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function cloneRegex(regex: RegExp): RegExp {
  const flags = regex.flags.includes("g") ? regex.flags : `${regex.flags}g`;
  return new RegExp(regex.source, flags);
}

function parseConfigRegex(raw: string): RegExp | null {
  const trimmed = raw.trim();
  if (!trimmed) {
    return null;
  }
  const slash = trimmed.match(/^\/(.+)\/([a-z]*)$/i);
  try {
    if (slash) {
      const flags = slash[2].includes("g") ? slash[2] : `${slash[2]}g`;
      return new RegExp(slash[1], flags);
    }
    return new RegExp(trimmed, "gi");
  } catch {
    return null;
  }
}

function normalizeDigits(value: string): string {
  return value.replace(/\D/g, "");
}

function isWhitespaceChar(value: string): boolean {
  return /\s/.test(value);
}

function isExplicitValueDelimiter(value: string): boolean {
  return /[，,；;。！？!?、]/.test(value);
}

function isFullRegexMatch(value: string, regex: RegExp): boolean {
  const trimmed = value.trim();
  if (!trimmed) {
    return false;
  }
  const match = cloneRegex(regex).exec(trimmed);
  return Boolean(match && match.index === 0 && match[0] === trimmed);
}

function isSinglePlaceholderToken(value: string): boolean {
  return isFullRegexMatch(value, PII_PLACEHOLDER_RE);
}

function isSingleScrubbedPlaceholder(value: string): boolean {
  return isFullRegexMatch(value, SCRUBBED_PLACEHOLDER_RE);
}

function isIdentifierLikeKey(value: string): boolean {
  return (
    value === "id" ||
    value === "ids" ||
    value.endsWith("_id") ||
    value.endsWith("_ids") ||
    value.endsWith("_identifier") ||
    value.endsWith("_identifiers")
  );
}

function detectExplicitPiiKind(key: string, value: string): PiiKind {
  if (EXPLICIT_PHONE_KEYS.has(key)) {
    return "phone";
  }
  if (EXPLICIT_EMAIL_KEYS.has(key)) {
    return "email";
  }
  if (EXPLICIT_NATIONAL_ID_KEYS.has(key)) {
    return "nationalId";
  }
  if (EXPLICIT_PAYMENT_CARD_KEYS.has(key)) {
    return "paymentCard";
  }
  if (EXPLICIT_SECRET_KEYS.has(key)) {
    return "secret";
  }
  if (isIdentifierLikeKey(key)) {
    return "identifier";
  }

  if (isFullRegexMatch(value, EMAIL_RE)) {
    return "email";
  }
  if (isFullRegexMatch(value, NATIONAL_ID_RE)) {
    return "nationalId";
  }
  if (isIdentifierValue(value)) {
    return "identifier";
  }
  if (passesLuhn(value) && isFullRegexMatch(value, PAYMENT_CARD_RE)) {
    return "paymentCard";
  }
  return "secret";
}

function parseExplicitPiiMarkers(text: string): ExplicitPiiMarker[] {
  const markers: ExplicitPiiMarker[] = [];
  let searchFrom = 0;

  while (searchFrom < text.length) {
    const start = text.indexOf("PII[", searchFrom);
    if (start < 0) {
      break;
    }
    searchFrom = start + 4;

    const previous = start > 0 ? text[start - 1] : "";
    if (previous && /[A-Za-z0-9_]/.test(previous)) {
      continue;
    }

    const labelEnd = text.indexOf("]", start + 4);
    if (labelEnd < 0) {
      continue;
    }

    const key = text.slice(start + 4, labelEnd).trim();
    if (!key || !EXPLICIT_PII_LABEL_RE.test(key)) {
      continue;
    }
    const normalizedKey = normalizeStructuredKey(key);
    if (!normalizedKey) {
      continue;
    }

    let cursor = labelEnd + 1;
    while (cursor < text.length && isWhitespaceChar(text[cursor] ?? "")) {
      cursor += 1;
    }
    if ((text[cursor] ?? "") !== "=") {
      continue;
    }
    cursor += 1;
    while (cursor < text.length && isWhitespaceChar(text[cursor] ?? "")) {
      cursor += 1;
    }
    if (cursor >= text.length) {
      continue;
    }

    let value = "";
    let end = cursor;
    const starter = text[cursor] ?? "";
    if (starter === '"' || starter === "'") {
      let quoteIndex = cursor + 1;
      let escaped = false;
      while (quoteIndex < text.length) {
        const next = text[quoteIndex] ?? "";
        if (!escaped && next === starter) {
          value = text.slice(cursor + 1, quoteIndex);
          end = quoteIndex + 1;
          break;
        }
        if (!escaped && next === "\\") {
          escaped = true;
        } else {
          escaped = false;
        }
        quoteIndex += 1;
      }
      if (end === cursor) {
        continue;
      }
    } else {
      end = cursor;
      while (
        end < text.length &&
        !isWhitespaceChar(text[end] ?? "") &&
        !isExplicitValueDelimiter(text[end] ?? "")
      ) {
        end += 1;
      }
      value = text.slice(cursor, end);
    }

    if (!value) {
      continue;
    }

    markers.push({
      start,
      end,
      key,
      normalizedKey,
      value,
      kind: detectExplicitPiiKind(normalizedKey, value),
    });
    searchFrom = end;
  }

  return markers;
}

function transformExplicitPiiMarkers(
  text: string,
  transform: (marker: ExplicitPiiMarker) => string,
): string {
  const markers = parseExplicitPiiMarkers(text);
  if (markers.length === 0) {
    return text;
  }

  let cursor = 0;
  let output = "";
  for (const marker of markers) {
    if (marker.start < cursor) {
      continue;
    }
    output += text.slice(cursor, marker.start);
    output += transform(marker);
    cursor = marker.end;
  }
  output += text.slice(cursor);
  return output;
}

function resolveScopeKeys(scope?: ReplacementScope): string[] {
  const keys: string[] = [];
  const sessionKey = scope?.sessionKey?.trim();
  if (sessionKey) {
    keys.push(`key:${sessionKey}`);
  }
  const sessionId = scope?.sessionId?.trim();
  if (sessionId) {
    keys.push(`id:${sessionId}`);
  }
  return [...new Set(keys)];
}

function touchReplacementState(state: ReplacementState): void {
  state.updatedAt = Date.now();
}

function ensureScopedReplacementState(scopeKey: string): ReplacementState {
  const existing = scopedReplacementStates.get(scopeKey);
  if (existing) {
    touchReplacementState(existing);
    return existing;
  }
  const created = createReplacementState();
  scopedReplacementStates.set(scopeKey, created);
  if (scopedReplacementStates.size > MAX_SCOPED_REPLACEMENT_STATES) {
    const oldest = scopedReplacementStates.keys().next().value;
    if (oldest) {
      scopedReplacementStates.delete(oldest);
    }
  }
  return created;
}

function getScopedReplacementStatesForWrite(scope?: ReplacementScope): ReplacementState[] {
  const scopeKeys = resolveScopeKeys(scope);
  if (scopeKeys.length === 0) {
    return [];
  }
  return scopeKeys.map((scopeKey) => ensureScopedReplacementState(scopeKey));
}

function getScopedReplacementStatesForRead(scope?: ReplacementScope): ReplacementState[] {
  const states: ReplacementState[] = [];
  for (const scopeKey of resolveScopeKeys(scope)) {
    const state = scopedReplacementStates.get(scopeKey);
    if (!state) {
      continue;
    }
    touchReplacementState(state);
    states.push(state);
  }
  return states;
}

function clearRealEntryAcrossStates(states: readonly ReplacementState[], real: string): void {
  for (const state of states) {
    const existing = state.byReal.get(real);
    if (!existing) {
      continue;
    }
    state.byReal.delete(real);
    state.byPlaceholder.delete(existing.placeholder);
    if (existing.labels) {
      for (const label of existing.labels) {
        const mapped = state.byLabel.get(label);
        if (mapped?.placeholder === existing.placeholder) {
          state.byLabel.delete(label);
        }
      }
    }
    touchReplacementState(state);
  }
}

function syncReplacementToStates(
  replacement: Replacement,
  states: readonly ReplacementState[],
): void {
  for (const state of states) {
    const previous = state.byReal.get(replacement.real);
    if (previous && previous.placeholder !== replacement.placeholder) {
      state.byPlaceholder.delete(previous.placeholder);
      if (previous.labels) {
        for (const label of previous.labels) {
          const mapped = state.byLabel.get(label);
          if (mapped?.placeholder === previous.placeholder) {
            state.byLabel.delete(label);
          }
        }
      }
    }
    state.byReal.set(replacement.real, replacement);
    state.byPlaceholder.set(replacement.placeholder, replacement);
    if (replacement.labels) {
      for (const label of replacement.labels) {
        state.byLabel.set(label, replacement);
      }
    }
    touchReplacementState(state);
  }
}

function findReplacementByPlaceholder(
  placeholder: string,
  states: readonly ReplacementState[],
): Replacement | undefined {
  for (const state of states) {
    const entry = state.byPlaceholder.get(placeholder);
    if (entry) {
      return entry;
    }
  }
  return undefined;
}

function findLabelBasedIdentifierFallback(
  text: string,
  placeholderOffset: number,
  states: readonly ReplacementState[],
): Replacement | undefined {
  const snippetStart = Math.max(0, placeholderOffset - 120);
  const snippetEnd = Math.min(text.length, placeholderOffset + 40);
  const snippet = text.slice(snippetStart, snippetEnd).toLowerCase();
  const candidates = new Map<string, { replacement: Replacement; distance: number }>();
  for (const state of states) {
    for (const [label, replacement] of state.byLabel) {
      if (!label || label === "id" || label === "ids") {
        continue;
      }
      const found = snippet.lastIndexOf(label.toLowerCase());
      if (found < 0) {
        continue;
      }
      const absoluteIndex = snippetStart + found;
      const distance = Math.abs(placeholderOffset - absoluteIndex);
      const existing = candidates.get(replacement.real);
      if (!existing || distance < existing.distance) {
        candidates.set(replacement.real, { replacement, distance });
      }
    }
  }
  const ranked = [...candidates.values()].sort((left, right) => left.distance - right.distance);
  if (ranked.length === 0) {
    return undefined;
  }
  if (ranked.length === 1) {
    return ranked[0].replacement;
  }
  if (ranked[0].distance !== ranked[1].distance) {
    return ranked[0].replacement;
  }
  return undefined;
}

function normalizeStructuredKey(value: string): string {
  return value
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/[\s-]+/g, "_")
    .replace(/[^A-Za-z0-9_]+/g, "_")
    .replace(/_+/g, "_")
    .replace(/^_+|_+$/g, "")
    .toLowerCase();
}

function escapeRegex(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function buildIdentifierAssignmentRegex(values: Iterable<string>): RegExp | null {
  const labels = [...new Set([...values].map((entry) => normalizeStructuredKey(entry)).filter(Boolean))];
  if (labels.length === 0) {
    return null;
  }
  const source = labels
    .map((label) => label.split("_").map((part) => escapeRegex(part)).join("[_\\s-]?"))
    .join("|");
  return new RegExp(
    `(?<![\\p{L}\\p{N}_])["']?((?:${source}))["']?\\s*[:=]\\s*(["']?)(\\d{15,22})\\2`,
    "giu",
  );
}

function isIdentifierValue(value: string): boolean {
  return IDENTIFIER_VALUE_RE.test(value.trim());
}

function buildIdentifierLabelHints(values: readonly string[] | undefined): string[] | undefined {
  if (!values || values.length === 0) {
    return undefined;
  }
  const normalized = new Set<string>();
  for (const value of values) {
    const next = normalizeStructuredKey(value);
    if (!next) {
      continue;
    }
    normalized.add(next);
    normalized.add(next.replace(/_/g, ""));
  }
  return normalized.size > 0 ? [...normalized] : undefined;
}

function mergeIdentifierLabelHints(
  existing: readonly string[] | undefined,
  incoming: readonly string[] | undefined,
): string[] | undefined {
  const merged = new Set<string>();
  for (const value of existing ?? []) {
    if (value) {
      merged.add(value);
    }
  }
  for (const value of incoming ?? []) {
    if (value) {
      merged.add(value);
    }
  }
  return merged.size > 0 ? [...merged] : undefined;
}

function passesLuhn(value: string): boolean {
  const digits = normalizeDigits(value);
  if (digits.length < 13 || digits.length > 19) {
    return false;
  }
  let sum = 0;
  let shouldDouble = false;
  for (let index = digits.length - 1; index >= 0; index -= 1) {
    let digit = Number.parseInt(digits[index] ?? "", 10);
    if (!Number.isFinite(digit)) {
      return false;
    }
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) {
        digit -= 9;
      }
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

function nextPlaceholder(state: ReplacementState, kind: PiiKind): string {
  state.counters[kind] += 1;
  touchReplacementState(state);
  return `PII_${kind.toUpperCase()}_${String(state.counters[kind]).padStart(4, "0")}`;
}

function pruneExpired(state: ReplacementState, config: RuntimeConfig): void {
  const cutoff = Date.now() - config.placeholderTtlMs;
  for (const [real, entry] of state.byReal) {
    if (entry.updatedAt >= cutoff) {
      continue;
    }
    state.byReal.delete(real);
    state.byPlaceholder.delete(entry.placeholder);
  }
  while (state.byReal.size > config.maxEntries) {
    const oldest = state.byReal.keys().next().value;
    if (!oldest) {
      break;
    }
    const entry = state.byReal.get(oldest);
    state.byReal.delete(oldest);
    if (entry) {
      state.byPlaceholder.delete(entry.placeholder);
    }
  }
  touchReplacementState(state);
}

function ensureReplacement(
  kind: PiiKind,
  real: string,
  config: RuntimeConfig,
  scope?: ReplacementScope,
  labels?: string[],
): Replacement {
  pruneExpired(globalReplacementState, config);
  const scopedStates = getScopedReplacementStatesForWrite(scope);
  for (const state of scopedStates) {
    pruneExpired(state, config);
  }
  const mergedLabels = buildIdentifierLabelHints(labels);
  const existing = globalReplacementState.byReal.get(real);
  if (existing) {
    if (matchPriority(existing.kind) <= matchPriority(kind)) {
      existing.updatedAt = Date.now();
      existing.labels = mergeIdentifierLabelHints(existing.labels, mergedLabels);
      globalReplacementState.byPlaceholder.set(existing.placeholder, existing);
      touchReplacementState(globalReplacementState);
      syncReplacementToStates(existing, scopedStates);
      return existing;
    }
    clearRealEntryAcrossStates([globalReplacementState, ...scopedStates], real);
    const upgraded: Replacement = {
      kind,
      real,
      placeholder: nextPlaceholder(globalReplacementState, kind),
      updatedAt: Date.now(),
      labels: mergedLabels,
    };
    syncReplacementToStates(upgraded, [globalReplacementState, ...scopedStates]);
    pruneExpired(globalReplacementState, config);
    for (const state of scopedStates) {
      pruneExpired(state, config);
    }
    return upgraded;
  }
  const created: Replacement = {
    kind,
    real,
    placeholder: nextPlaceholder(globalReplacementState, kind),
    updatedAt: Date.now(),
    labels: mergedLabels,
  };
  syncReplacementToStates(created, [globalReplacementState, ...scopedStates]);
  pruneExpired(globalReplacementState, config);
  for (const state of scopedStates) {
    pruneExpired(state, config);
  }
  return created;
}

function normalizeToolName(value: string): string {
  return value.trim().toLowerCase();
}

function normalizeActionName(value: string): string {
  return value.trim().toLowerCase();
}

function resolveMessageActionName(value: unknown): string | null {
  if (!isPlainObject(value)) {
    return null;
  }
  const action = value.action;
  if (typeof action !== "string") {
    return null;
  }
  const normalized = normalizeActionName(action);
  return normalized || null;
}

function redactMatch(
  match: Match,
  config: RuntimeConfig,
  policy: PersistencePolicy,
  scope?: ReplacementScope,
): string {
  if (policy === "placeholder") {
    return ensureReplacement(match.kind, match.value, config, scope, match.labels).placeholder;
  }
  switch (match.kind) {
    case "email":
      return "[email omitted]";
    case "phone":
      return "[phone omitted]";
    case "identifier":
      return "[id omitted]";
    case "paymentCard":
      return "[payment card omitted]";
    case "nationalId":
      return "[national id omitted]";
    case "secret":
    case "literal":
      return "[secret omitted]";
    default:
      return "[secret omitted]";
  }
}

function redactWithMatches(
  text: string,
  matches: Match[],
  replacer: (match: Match) => string,
): string {
  if (matches.length === 0) {
    return text;
  }
  let cursor = 0;
  let output = "";
  for (const match of matches) {
    if (match.start < cursor) {
      continue;
    }
    output += text.slice(cursor, match.start);
    output += replacer(match);
    cursor = match.end;
  }
  output += text.slice(cursor);
  return output;
}

function addMatch(matches: Match[], match: Match): void {
  if (!match.value || PII_PLACEHOLDER_RE.test(match.value)) {
    PII_PLACEHOLDER_RE.lastIndex = 0;
    return;
  }
  PII_PLACEHOLDER_RE.lastIndex = 0;
  matches.push(match);
}

function collectHttpUrlRanges(text: string): TextRange[] {
  const ranges: TextRange[] = [];
  for (const match of text.matchAll(cloneRegex(HTTP_URL_RE))) {
    const value = match[0] ?? "";
    const start = match.index ?? -1;
    if (start < 0 || !value) {
      continue;
    }
    ranges.push({
      start,
      end: start + value.length,
    });
  }
  return ranges;
}

function collectRegexRanges(text: string, regex: RegExp): TextRange[] {
  const ranges: TextRange[] = [];
  for (const match of text.matchAll(cloneRegex(regex))) {
    const value = match[0] ?? "";
    const start = match.index ?? -1;
    if (start < 0 || !value) {
      continue;
    }
    ranges.push({
      start,
      end: start + value.length,
    });
  }
  return ranges;
}

function isWithinRanges(start: number, end: number, ranges?: readonly TextRange[]): boolean {
  if (!ranges || ranges.length === 0) {
    return false;
  }
  return ranges.some((range) => start >= range.start && end <= range.end);
}

function isLikelyUrlIdentifierValue(value: string): boolean {
  const trimmed = value.trim();
  return IDENTIFIER_VALUE_RE.test(trimmed);
}

function shouldSkipUrlNumericIdentifierMatch(
  start: number,
  end: number,
  value: string,
  ranges?: readonly TextRange[],
): boolean {
  return isWithinRanges(start, end, ranges) && isLikelyUrlIdentifierValue(value);
}

function collectDirectMatches(
  text: string,
  regex: RegExp,
  kind: PiiKind,
  matches: Match[],
  skipRanges?: readonly TextRange[],
): void {
  for (const match of text.matchAll(cloneRegex(regex))) {
    const value = match[0] ?? "";
    const start = match.index ?? -1;
    if (start < 0 || !value) {
      continue;
    }
    if (isWithinRanges(start, start + value.length, skipRanges)) {
      continue;
    }
    addMatch(matches, {
      kind,
      start,
      end: start + value.length,
      value,
    });
  }
}

function collectCaptureMatches(
  text: string,
  regex: RegExp,
  captureGroup: number,
  kind: PiiKind,
  matches: Match[],
  skipRanges?: readonly TextRange[],
): void {
  for (const match of text.matchAll(cloneRegex(regex))) {
    const full = match[0] ?? "";
    const value = match[captureGroup] ?? "";
    const start = match.index ?? -1;
    if (start < 0 || !full || !value) {
      continue;
    }
    const relative = full.lastIndexOf(value);
    if (relative < 0) {
      continue;
    }
    if (isWithinRanges(start + relative, start + relative + value.length, skipRanges)) {
      continue;
    }
    addMatch(matches, {
      kind,
      start: start + relative,
      end: start + relative + value.length,
      value,
    });
  }
}

function collectLiteralMatches(
  text: string,
  literals: string[],
  matches: Match[],
  skipRanges?: readonly TextRange[],
): void {
  for (const literal of literals) {
    if (!literal) {
      continue;
    }
    let offset = 0;
    while (offset < text.length) {
      const found = text.indexOf(literal, offset);
      if (found < 0) {
        break;
      }
      if (isWithinRanges(found, found + literal.length, skipRanges)) {
        offset = found + literal.length;
        continue;
      }
      addMatch(matches, {
        kind: "literal",
        start: found,
        end: found + literal.length,
        value: literal,
      });
      offset = found + literal.length;
    }
  }
}

type StringTransformContext = {
  key?: string;
  path: string[];
};

function collectIdentifierMatches(
  text: string,
  context: StringTransformContext | undefined,
  config: RuntimeConfig,
  matches: Match[],
  skipRanges?: readonly TextRange[],
): void {
  if (
    context?.key &&
    config.identifierKeys.has(normalizeStructuredKey(context.key)) &&
    isIdentifierValue(text)
  ) {
    const trimmed = text.trim();
    const start = text.indexOf(trimmed);
    if (start >= 0) {
      addMatch(matches, {
        kind: "identifier",
        start,
        end: start + trimmed.length,
        value: trimmed,
        labels: buildIdentifierLabelHints([context.key]),
      });
    }
  }
  if (config.identifierAssignmentRegex) {
    for (const match of text.matchAll(cloneRegex(config.identifierAssignmentRegex))) {
      const full = match[0] ?? "";
      const label = match[1] ?? "";
      const value = match[3] ?? "";
      const start = match.index ?? -1;
      if (start < 0 || !full || !value) {
        continue;
      }
      const relative = full.lastIndexOf(value);
      if (relative < 0) {
        continue;
      }
      if (isWithinRanges(start + relative, start + relative + value.length, skipRanges)) {
        continue;
      }
      addMatch(matches, {
        kind: "identifier",
        start: start + relative,
        end: start + relative + value.length,
        value,
        labels: buildIdentifierLabelHints([label]),
      });
    }
  }
}

function matchPriority(kind: PiiKind): number {
  switch (kind) {
    case "secret":
      return 0;
    case "identifier":
      return 1;
    case "email":
      return 2;
    case "paymentCard":
      return 3;
    case "nationalId":
      return 4;
    case "phone":
      return 5;
    case "literal":
      return 6;
    default:
      return 99;
  }
}

function selectMatches(matches: Match[]): Match[] {
  const sorted = [...matches].sort((left, right) => {
    if (left.start !== right.start) {
      return left.start - right.start;
    }
    const widthDiff = right.end - right.start - (left.end - left.start);
    if (widthDiff !== 0) {
      return widthDiff;
    }
    return matchPriority(left.kind) - matchPriority(right.kind);
  });

  const selected: Match[] = [];
  let cursor = -1;
  for (const match of sorted) {
    if (match.start < cursor) {
      continue;
    }
    selected.push(match);
    cursor = match.end;
  }
  return selected;
}

function buildMatches(
  text: string,
  config: RuntimeConfig,
  context?: StringTransformContext,
): Match[] {
  const matches: Match[] = [];
  const httpUrlRanges = collectHttpUrlRanges(text);
  const protectedRanges = [
    ...collectRegexRanges(text, PII_PLACEHOLDER_RE),
    ...collectRegexRanges(text, SCRUBBED_PLACEHOLDER_RE),
  ];
  if (config.detectors.email) {
    collectDirectMatches(text, EMAIL_RE, "email", matches, protectedRanges);
  }
  if (config.detectors.identifier) {
    collectIdentifierMatches(text, context, config, matches, protectedRanges);
  }
  if (config.detectors.phone) {
    for (const match of text.matchAll(cloneRegex(PHONE_RE))) {
      const value = match[0] ?? "";
      const start = match.index ?? -1;
      if (start < 0 || !value) {
        continue;
      }
      if (
        isWithinRanges(start, start + value.length, protectedRanges) ||
        shouldSkipUrlNumericIdentifierMatch(
          start,
          start + value.length,
          value,
          httpUrlRanges,
        )
      ) {
        continue;
      }
      addMatch(matches, {
        kind: "phone",
        start,
        end: start + value.length,
        value,
      });
    }
  }
  if (config.detectors.paymentCard) {
    for (const match of text.matchAll(cloneRegex(PAYMENT_CARD_RE))) {
      const value = match[0] ?? "";
      const start = match.index ?? -1;
      if (start < 0 || !value || !passesLuhn(value)) {
        continue;
      }
      if (
        isWithinRanges(start, start + value.length, protectedRanges) ||
        shouldSkipUrlNumericIdentifierMatch(
          start,
          start + value.length,
          value,
          httpUrlRanges,
        )
      ) {
        continue;
      }
      addMatch(matches, {
        kind: "paymentCard",
        start,
        end: start + value.length,
        value,
      });
    }
  }
  if (config.detectors.nationalId) {
    for (const match of text.matchAll(cloneRegex(NATIONAL_ID_RE))) {
      const value = match[0] ?? "";
      const start = match.index ?? -1;
      if (start < 0 || !value) {
        continue;
      }
      if (
        isWithinRanges(start, start + value.length, protectedRanges) ||
        shouldSkipUrlNumericIdentifierMatch(
          start,
          start + value.length,
          value,
          httpUrlRanges,
        )
      ) {
        continue;
      }
      addMatch(matches, {
        kind: "nationalId",
        start,
        end: start + value.length,
        value,
      });
    }
  }
  if (config.detectors.secret) {
    collectCaptureMatches(text, SECRET_ASSIGNMENT_RE, 2, "secret", matches, protectedRanges);
    collectCaptureMatches(text, SECRET_CLI_FLAG_RE, 2, "secret", matches, protectedRanges);
    collectCaptureMatches(
      text,
      SECRET_AUTHORIZATION_BEARER_RE,
      1,
      "secret",
      matches,
      protectedRanges,
    );
    collectCaptureMatches(text, SECRET_BEARER_RE, 1, "secret", matches, protectedRanges);
    collectCaptureMatches(text, SECRET_JWT_RE, 1, "secret", matches, protectedRanges);
    collectDirectMatches(text, SECRET_PEM_BLOCK_RE, "secret", matches, protectedRanges);
    for (const rawPattern of SECRET_RAW_PATTERNS) {
      if (rawPattern.captureGroup) {
        collectCaptureMatches(
          text,
          rawPattern.regex,
          rawPattern.captureGroup,
          "secret",
          matches,
          protectedRanges,
        );
      } else {
        collectDirectMatches(text, rawPattern.regex, "secret", matches, protectedRanges);
      }
    }
    for (const pattern of config.customPatterns) {
      collectDirectMatches(text, pattern, "secret", matches, protectedRanges);
    }
  }
  collectLiteralMatches(text, config.customLiterals, matches, protectedRanges);
  return selectMatches(matches);
}

function sanitizeText(
  text: string,
  config: RuntimeConfig,
  scope?: ReplacementScope,
  context?: StringTransformContext,
): string {
  if (!text) {
    return text;
  }
  const normalizedText = transformExplicitPiiMarkers(text, (marker) => {
    if (isSinglePlaceholderToken(marker.value) || isSingleScrubbedPlaceholder(marker.value)) {
      return `${marker.normalizedKey}=${marker.value}`;
    }
    const placeholder = ensureReplacement(
      marker.kind,
      marker.value,
      config,
      scope,
      [marker.key, marker.normalizedKey],
    ).placeholder;
    return `${marker.normalizedKey}=${placeholder}`;
  });
  const matches = buildMatches(normalizedText, config, context);
  return redactWithMatches(
    normalizedText,
    matches,
    (match) => ensureReplacement(match.kind, match.value, config, scope, match.labels).placeholder,
  );
}

function restoreText(
  text: string,
  config: RuntimeConfig,
  scope?: ReplacementScope,
): { value: string; unresolved: string[] } {
  if (!text) {
    return { value: text, unresolved: [] };
  }
  const scopedStates = getScopedReplacementStatesForRead(scope);
  for (const state of scopedStates) {
    pruneExpired(state, config);
  }
  pruneExpired(globalReplacementState, config);
  const unresolved = new Set<string>();
  const restored = text.replace(PII_PLACEHOLDER_RE, (placeholder, offset) => {
    const entry =
      findReplacementByPlaceholder(placeholder, scopedStates) ??
      globalReplacementState.byPlaceholder.get(placeholder) ??
      (placeholder.startsWith("PII_IDENTIFIER_")
        ? findLabelBasedIdentifierFallback(text, Number(offset ?? 0), [
            ...scopedStates,
            globalReplacementState,
          ])
        : undefined);
    if (!entry) {
      unresolved.add(placeholder);
      return placeholder;
    }
    entry.updatedAt = Date.now();
    syncReplacementToStates(entry, [globalReplacementState, ...scopedStates]);
    return entry.real;
  });
  return { value: restored, unresolved: [...unresolved] };
}

function scrubText(text: string): string {
  return text.replace(PII_PLACEHOLDER_RE, (placeholder) => {
    if (placeholder.startsWith("PII_EMAIL_")) {
      return "[email omitted]";
    }
    if (placeholder.startsWith("PII_PHONE_")) {
      return "[phone omitted]";
    }
    if (placeholder.startsWith("PII_IDENTIFIER_")) {
      return "[id omitted]";
    }
    if (placeholder.startsWith("PII_PAYMENTCARD_")) {
      return "[payment card omitted]";
    }
    if (placeholder.startsWith("PII_NATIONALID_")) {
      return "[national id omitted]";
    }
    return "[secret omitted]";
  });
}

function mapStructuredStrings(
  value: unknown,
  transform: (text: string, context: StringTransformContext) => string,
  context: StringTransformContext = { path: [] },
): unknown {
  if (typeof value === "string") {
    return transform(value, context);
  }
  if (Array.isArray(value)) {
    let changed = false;
    const next = value.map((entry) => {
      const mapped = mapStructuredStrings(entry, transform, context);
      changed ||= mapped !== entry;
      return mapped;
    });
    return changed ? next : value;
  }
  if (!isPlainObject(value)) {
    return value;
  }
  let changed = false;
  const next: Record<string, unknown> = {};
  for (const [key, entry] of Object.entries(value)) {
    const childContext: StringTransformContext = {
      key,
      path: [...context.path, key],
    };
    if (typeof entry === "string" && SKIP_STRING_KEYS.has(key)) {
      next[key] = entry;
      continue;
    }
    const mapped = mapStructuredStrings(entry, transform, childContext);
    changed ||= mapped !== entry;
    next[key] = mapped;
  }
  return changed ? next : value;
}

export function resolveRuntimeConfig(params: {
  pluginConfig?: PrivacyProxyConfig | null;
}): RuntimeConfig {
  const next: RuntimeConfig = {
    ...DEFAULT_CONFIG,
    detectors: { ...DEFAULT_CONFIG.detectors },
    identifierKeys: new Set(DEFAULT_CONFIG.identifierKeys),
    identifierAssignmentRegex: DEFAULT_CONFIG.identifierAssignmentRegex,
    customPatterns: [...DEFAULT_CONFIG.customPatterns],
    customLiterals: [...DEFAULT_CONFIG.customLiterals],
    restoreAllowedTools: new Set(DEFAULT_CONFIG.restoreAllowedTools),
    restorePassthroughTools: new Set(DEFAULT_CONFIG.restorePassthroughTools),
    restoreAllowedMessageActions: new Set(DEFAULT_CONFIG.restoreAllowedMessageActions),
    restorePassthroughMessageActions: new Set(DEFAULT_CONFIG.restorePassthroughMessageActions),
  };

  if (typeof params.pluginConfig?.debugToolRestore === "boolean") {
    next.debugToolRestore = params.pluginConfig.debugToolRestore;
  }

  if (params.pluginConfig?.detectors) {
    for (const key of Object.keys(next.detectors) as Array<keyof typeof next.detectors>) {
      const raw = params.pluginConfig.detectors?.[key];
      if (typeof raw === "boolean") {
        next.detectors[key] = raw;
      }
    }
  }

  if (Array.isArray(params.pluginConfig?.customLiterals)) {
    next.customLiterals.push(
      ...params.pluginConfig.customLiterals.filter(
        (entry): entry is string => typeof entry === "string" && entry.trim().length > 0,
      ),
    );
  }

  if (Array.isArray(params.pluginConfig?.identifierKeys)) {
    for (const entry of params.pluginConfig.identifierKeys) {
      if (typeof entry !== "string") {
        continue;
      }
      const normalized = normalizeStructuredKey(entry);
      if (!normalized) {
        continue;
      }
      next.identifierKeys.add(normalized);
    }
  }

  if (Array.isArray(params.pluginConfig?.customPatterns)) {
    next.customPatterns = params.pluginConfig.customPatterns
      .map((entry) => (typeof entry === "string" ? parseConfigRegex(entry) : null))
      .filter((entry): entry is RegExp => Boolean(entry));
  }

  next.identifierAssignmentRegex = buildIdentifierAssignmentRegex(next.identifierKeys);

  next.customLiterals = [...new Set(next.customLiterals.map((entry) => entry.trim()).filter(Boolean))]
    .sort((left, right) => right.length - left.length);

  if (
    typeof params.pluginConfig?.placeholderTtlMs === "number" &&
    Number.isFinite(params.pluginConfig.placeholderTtlMs)
  ) {
    next.placeholderTtlMs = Math.max(60_000, params.pluginConfig.placeholderTtlMs);
  }
  if (
    typeof params.pluginConfig?.maxEntries === "number" &&
    Number.isFinite(params.pluginConfig.maxEntries)
  ) {
    next.maxEntries = Math.max(128, Math.trunc(params.pluginConfig.maxEntries));
  }
  if (
    params.pluginConfig?.unresolvedPlaceholderPolicy === "block" ||
    params.pluginConfig?.unresolvedPlaceholderPolicy === "passthrough"
  ) {
    next.unresolvedPlaceholderPolicy = params.pluginConfig.unresolvedPlaceholderPolicy;
  }
  if (
    params.pluginConfig?.messagePlaceholderPolicy === "scrub" ||
    params.pluginConfig?.messagePlaceholderPolicy === "placeholder" ||
    params.pluginConfig?.messagePlaceholderPolicy === "passthrough" ||
    params.pluginConfig?.messagePlaceholderPolicy === "restore"
  ) {
    next.messagePlaceholderPolicy = params.pluginConfig.messagePlaceholderPolicy;
  }
  if (typeof params.pluginConfig?.restoreDiscordOutboundMessages === "boolean") {
    next.restoreDiscordOutboundMessages = params.pluginConfig.restoreDiscordOutboundMessages;
  }
  if (
    params.pluginConfig?.sessionPersistencePolicy === "scrub" ||
    params.pluginConfig?.sessionPersistencePolicy === "placeholder" ||
    params.pluginConfig?.sessionPersistencePolicy === "passthrough"
  ) {
    next.sessionPersistencePolicy = params.pluginConfig.sessionPersistencePolicy;
  }
  if (
    params.pluginConfig?.memoryPersistencePolicy === "scrub" ||
    params.pluginConfig?.memoryPersistencePolicy === "placeholder" ||
    params.pluginConfig?.memoryPersistencePolicy === "passthrough"
  ) {
    next.memoryPersistencePolicy = params.pluginConfig.memoryPersistencePolicy;
  }
  if (
    params.pluginConfig?.defaultToolRestoreMode === "restore" ||
    params.pluginConfig?.defaultToolRestoreMode === "passthrough"
  ) {
    next.defaultToolRestoreMode = params.pluginConfig.defaultToolRestoreMode;
  }
  if (Array.isArray(params.pluginConfig?.restoreAllowedTools)) {
    next.restoreAllowedTools = new Set([
      ...next.restoreAllowedTools,
      ...params.pluginConfig.restoreAllowedTools
        .filter((entry): entry is string => typeof entry === "string" && entry.trim().length > 0)
        .map((entry) => normalizeToolName(entry)),
    ]);
  }
  if (Array.isArray(params.pluginConfig?.restorePassthroughTools)) {
    next.restorePassthroughTools = new Set([
      ...next.restorePassthroughTools,
      ...params.pluginConfig.restorePassthroughTools
        .filter((entry): entry is string => typeof entry === "string" && entry.trim().length > 0)
        .map((entry) => normalizeToolName(entry)),
    ]);
  }
  if (Array.isArray(params.pluginConfig?.restoreAllowedMessageActions)) {
    next.restoreAllowedMessageActions = new Set([
      ...next.restoreAllowedMessageActions,
      ...params.pluginConfig.restoreAllowedMessageActions
        .filter((entry): entry is string => typeof entry === "string" && entry.trim().length > 0)
        .map((entry) => normalizeActionName(entry)),
    ]);
  }
  if (Array.isArray(params.pluginConfig?.restorePassthroughMessageActions)) {
    next.restorePassthroughMessageActions = new Set([
      ...next.restorePassthroughMessageActions,
      ...params.pluginConfig.restorePassthroughMessageActions
        .filter((entry): entry is string => typeof entry === "string" && entry.trim().length > 0)
        .map((entry) => normalizeActionName(entry)),
    ]);
  }

  pruneExpired(globalReplacementState, next);
  return next;
}

export function resolveToolRestoreMode(
  toolName: string,
  params: unknown,
  config: RuntimeConfig,
): ToolRestoreMode {
  const normalized = normalizeToolName(toolName || "");
  if (normalized === "message") {
    const action = resolveMessageActionName(params);
    if (action) {
      if (config.restorePassthroughMessageActions.has(action)) {
        return "passthrough";
      }
      if (config.restoreAllowedMessageActions.has(action)) {
        return "restore";
      }
    }
  }
  if (config.restorePassthroughTools.has(normalized)) {
    return "passthrough";
  }
  if (config.restoreAllowedTools.has(normalized)) {
    return "restore";
  }
  return config.defaultToolRestoreMode;
}

export function sanitizePayload<T>(value: T, config: RuntimeConfig, scope?: ReplacementScope): T {
  return mapStructuredStrings(value, (text, context) =>
    sanitizeText(text, config, scope, context),
  ) as T;
}

export function restorePayload<T>(
  value: T,
  config: RuntimeConfig,
  scope?: ReplacementScope,
): { value: T; unresolved: string[] } {
  const unresolved = new Set<string>();
  const next = mapStructuredStrings(value, (text) => {
    const restored = restoreText(text, config, scope);
    for (const placeholder of restored.unresolved) {
      unresolved.add(placeholder);
    }
    return restored.value;
  }) as T;
  return { value: next, unresolved: [...unresolved] };
}

function restoreRoutingValue(
  value: unknown,
  config: RuntimeConfig,
  scope?: ReplacementScope,
): { value: unknown; unresolved: string[] } {
  if (typeof value === "string") {
    return restoreText(value, config, scope);
  }
  if (Array.isArray(value)) {
    let changed = false;
    const unresolved = new Set<string>();
    const next = value.map((entry) => {
      if (typeof entry !== "string") {
        return entry;
      }
      const restored = restoreText(entry, config, scope);
      changed ||= restored.value !== entry;
      for (const placeholder of restored.unresolved) {
        unresolved.add(placeholder);
      }
      return restored.value;
    });
    return {
      value: changed ? next : value,
      unresolved: [...unresolved],
    };
  }
  return { value, unresolved: [] };
}

export function restoreMessageRoutingParams<T extends Record<string, unknown>>(
  params: T,
  config: RuntimeConfig,
  scope?: ReplacementScope,
): { params: T; unresolved: string[] } {
  let changed = false;
  const unresolved = new Set<string>();
  const next: Record<string, unknown> = { ...params };
  for (const [key, value] of Object.entries(params)) {
    if (!MESSAGE_ROUTING_KEY_SET.has(normalizeStructuredKey(key))) {
      continue;
    }
    const restored = restoreRoutingValue(value, config, scope);
    if (restored.value !== value) {
      changed = true;
      next[key] = restored.value;
    }
    for (const placeholder of restored.unresolved) {
      unresolved.add(placeholder);
    }
  }
  return {
    params: (changed ? next : params) as T,
    unresolved: [...unresolved],
  };
}

function restoreHttpUrlsInText(
  text: string,
  config: RuntimeConfig,
  scope?: ReplacementScope,
): { value: string; unresolved: string[] } {
  if (!text) {
    return { value: text, unresolved: [] };
  }
  const unresolved = new Set<string>();
  const ranges = collectHttpUrlRanges(text);
  if (ranges.length === 0) {
    return { value: text, unresolved: [] };
  }
  let cursor = 0;
  let output = "";
  for (const range of ranges) {
    output += text.slice(cursor, range.start);
    const restored = restoreText(text.slice(range.start, range.end), config, scope);
    for (const placeholder of restored.unresolved) {
      unresolved.add(placeholder);
    }
    output += restored.value;
    cursor = range.end;
  }
  output += text.slice(cursor);
  return { value: output, unresolved: [...unresolved] };
}

function restoreToolUrlValue(
  value: unknown,
  config: RuntimeConfig,
  scope?: ReplacementScope,
): { value: unknown; unresolved: string[] } {
  if (typeof value === "string") {
    if (isSinglePlaceholderToken(value)) {
      return restoreText(value, config, scope);
    }
    return restoreHttpUrlsInText(value, config, scope);
  }
  if (Array.isArray(value)) {
    let changed = false;
    const unresolved = new Set<string>();
    const next = value.map((entry) => {
      if (typeof entry !== "string") {
        return entry;
      }
      const restored = isSinglePlaceholderToken(entry)
        ? restoreText(entry, config, scope)
        : restoreHttpUrlsInText(entry, config, scope);
      changed ||= restored.value !== entry;
      for (const placeholder of restored.unresolved) {
        unresolved.add(placeholder);
      }
      return restored.value;
    });
    return {
      value: changed ? next : value,
      unresolved: [...unresolved],
    };
  }
  return { value, unresolved: [] };
}

export function restoreToolUrlParams<T extends Record<string, unknown>>(
  toolName: string,
  params: T,
  config: RuntimeConfig,
  scope?: ReplacementScope,
): { params: T; unresolved: string[] } {
  const normalizedToolName = toolName.trim().toLowerCase();
  let changed = false;
  const unresolved = new Set<string>();
  const next: Record<string, unknown> = { ...params };

  if (normalizedToolName === "browser") {
    for (const [key, value] of Object.entries(params)) {
      if (!TOOL_URL_KEY_SET.has(normalizeStructuredKey(key))) {
        continue;
      }
      const restored = restoreToolUrlValue(value, config, scope);
      if (restored.value !== value) {
        changed = true;
        next[key] = restored.value;
      }
      for (const placeholder of restored.unresolved) {
        unresolved.add(placeholder);
      }
    }
    if (isPlainObject(params.request)) {
      const request = params.request as Record<string, unknown>;
      const requestNext: Record<string, unknown> = { ...request };
      let requestChanged = false;
      for (const [key, value] of Object.entries(request)) {
        if (!TOOL_URL_KEY_SET.has(normalizeStructuredKey(key))) {
          continue;
        }
        const restored = restoreToolUrlValue(value, config, scope);
        if (restored.value !== value) {
          requestChanged = true;
          requestNext[key] = restored.value;
        }
        for (const placeholder of restored.unresolved) {
          unresolved.add(placeholder);
        }
      }
      if (requestChanged) {
        changed = true;
        next.request = requestNext;
      }
    }
  }

  if (normalizedToolName === "exec") {
    for (const key of ["command", "cmd"]) {
      const value = params[key];
      if (typeof value !== "string") {
        continue;
      }
      const restored = restoreHttpUrlsInText(value, config, scope);
      if (restored.value !== value) {
        changed = true;
        next[key] = restored.value;
      }
      for (const placeholder of restored.unresolved) {
        unresolved.add(placeholder);
      }
    }
  }

  return {
    params: (changed ? next : params) as T,
    unresolved: [...unresolved],
  };
}

export function scrubPlaceholders(text: string, config: RuntimeConfig): string {
  if (config.messagePlaceholderPolicy !== "scrub") {
    return text;
  }
  return scrubText(text);
}

export function sanitizeOutgoingMessage(
  text: string,
  config: RuntimeConfig,
  scope?: ReplacementScope,
): string {
  if (config.messagePlaceholderPolicy === "passthrough") {
    return text;
  }
  if (config.messagePlaceholderPolicy === "scrub") {
    return sanitizeTextForPersistence(text, config, "scrub", scope);
  }
  if (config.messagePlaceholderPolicy === "placeholder") {
    return sanitizeTextForPersistence(text, config, "placeholder", scope);
  }
  const restored = restoreText(text, config, scope);
  return restored.value;
}

function scrubDetectedText(
  text: string,
  config: RuntimeConfig,
  policy: PersistencePolicy,
  scope?: ReplacementScope,
  context?: StringTransformContext,
): string {
  if (!text) {
    return text;
  }
  const normalizedText = transformExplicitPiiMarkers(text, (marker) => {
    if (isSinglePlaceholderToken(marker.value)) {
      const normalizedValue = policy === "scrub" ? scrubText(marker.value) : marker.value;
      return `${marker.normalizedKey}=${normalizedValue}`;
    }
    if (isSingleScrubbedPlaceholder(marker.value)) {
      const normalizedValue = policy === "placeholder" ? marker.value : scrubText(marker.value);
      return `${marker.normalizedKey}=${normalizedValue}`;
    }
    const replacement = redactMatch(
      {
        kind: marker.kind,
        start: marker.start,
        end: marker.end,
        value: marker.value,
        labels: [marker.key, marker.normalizedKey],
      },
      config,
      policy,
      scope,
    );
    return `${marker.normalizedKey}=${replacement}`;
  });
  const matches = buildMatches(normalizedText, config, context);
  const redacted = redactWithMatches(normalizedText, matches, (match) =>
    redactMatch(match, config, policy, scope),
  );
  return policy === "placeholder" ? redacted : scrubText(redacted);
}

function sanitizeTextForPersistence(
  text: string,
  config: RuntimeConfig,
  policy: PersistencePolicy,
  scope?: ReplacementScope,
  context?: StringTransformContext,
): string {
  if (!text || policy === "passthrough") {
    return text;
  }
  return scrubDetectedText(text, config, policy, scope, context);
}

function normalizePathForMatch(value: string): string {
  let normalized = value.trim();
  if (!normalized) {
    return normalized;
  }
  if (normalized.startsWith("@")) {
    normalized = normalized.slice(1);
  }
  if (/^file:\/\//i.test(normalized)) {
    try {
      const url = new URL(normalized);
      normalized = decodeURIComponent(url.pathname || normalized);
    } catch {
      // Keep the original string when URL parsing fails.
    }
  }
  return normalized.replace(/\\/g, "/");
}

function isMemoryFilePath(value: string): boolean {
  const normalized = normalizePathForMatch(value);
  if (!normalized) {
    return false;
  }
  const lower = normalized.toLowerCase();
  if (lower === "memory.md" || lower.endsWith("/memory.md")) {
    return true;
  }
  return /(?:^|\/)memory\/.+\.md$/i.test(normalized);
}

function isProtectedConfigFilePath(value: string): boolean {
  const normalized = normalizePathForMatch(value);
  if (!normalized) {
    return false;
  }
  return PROTECTED_CONFIG_FILE_RE.test(normalized);
}

function collectProtectedConfigPlaceholders(text: string): string[] {
  if (!text) {
    return [];
  }
  const placeholders = new Set<string>();
  for (const match of text.matchAll(cloneRegex(SCRUBBED_PLACEHOLDER_RE))) {
    const value = match[0]?.trim();
    if (value) {
      placeholders.add(value);
    }
  }
  for (const match of text.matchAll(cloneRegex(PII_PLACEHOLDER_RE))) {
    const value = match[0]?.trim();
    if (value) {
      placeholders.add(value);
    }
  }
  return [...placeholders];
}

function buildProtectedConfigBlockReason(targetPath: string, placeholders: string[]): string {
  const normalizedPath = normalizePathForMatch(targetPath) || targetPath;
  return `privacy-proxy blocked writing placeholder value(s) ${placeholders.join(", ")} to config file ${normalizedPath}; provide the real value instead`;
}

function getStringRecordValue(
  record: Record<string, unknown>,
  ...keys: string[]
): string | undefined {
  for (const key of keys) {
    const value = record[key];
    if (typeof value === "string" && value.trim()) {
      return value;
    }
  }
  return undefined;
}

type ApplyPatchSanitizationResult =
  | { changed: boolean; input: string }
  | { changed: false; input: string; blockReason: string };

type ApplyPatchGuardResult = { blockReason?: string };

function sanitizeApplyPatchForMemory(
  input: string,
  config: RuntimeConfig,
  scope?: ReplacementScope,
): ApplyPatchSanitizationResult {
  const lines = input.split("\n");
  const output: string[] = [];
  let currentMode: "add" | "update" | "delete" | null = null;
  let currentPath: string | undefined;
  let movePath: string | undefined;

  const finalizeTarget = (): ApplyPatchSanitizationResult | null => {
    if (
      currentMode === "update" &&
      currentPath &&
      movePath &&
      !isMemoryFilePath(currentPath) &&
      isMemoryFilePath(movePath)
    ) {
      return {
        changed: false,
        input,
        blockReason:
          "privacy-proxy blocks apply_patch moves into memory files; use write/edit so content can be scrubbed before persistence",
      };
    }
    return null;
  };

  let changed = false;

  for (const line of lines) {
    if (line.startsWith("*** Add File: ")) {
      const blocked = finalizeTarget();
      if (blocked) {
        return blocked;
      }
      currentMode = "add";
      currentPath = line.slice("*** Add File: ".length).trim();
      movePath = undefined;
      output.push(line);
      continue;
    }
    if (line.startsWith("*** Update File: ")) {
      const blocked = finalizeTarget();
      if (blocked) {
        return blocked;
      }
      currentMode = "update";
      currentPath = line.slice("*** Update File: ".length).trim();
      movePath = undefined;
      output.push(line);
      continue;
    }
    if (line.startsWith("*** Delete File: ")) {
      const blocked = finalizeTarget();
      if (blocked) {
        return blocked;
      }
      currentMode = "delete";
      currentPath = line.slice("*** Delete File: ".length).trim();
      movePath = undefined;
      output.push(line);
      continue;
    }
    if (line.startsWith("*** Move to: ")) {
      movePath = line.slice("*** Move to: ".length).trim();
      output.push(line);
      continue;
    }

    const targetIsMemory =
      (currentPath && isMemoryFilePath(currentPath)) || (movePath && isMemoryFilePath(movePath));
    if (
      targetIsMemory &&
      (currentMode === "add" || currentMode === "update") &&
      line.startsWith("+")
    ) {
      const sanitized = sanitizeTextForPersistence(
        line.slice(1),
        config,
        config.memoryPersistencePolicy,
        scope,
      );
      const nextLine = `+${sanitized}`;
      if (nextLine !== line) {
        changed = true;
      }
      output.push(nextLine);
      continue;
    }

    output.push(line);
  }

  const blocked = finalizeTarget();
  if (blocked) {
    return blocked;
  }

  return {
    changed,
    input: changed ? output.join("\n") : input,
  };
}

function guardApplyPatchForProtectedConfigs(input: string): ApplyPatchGuardResult {
  const lines = input.split("\n");
  let currentMode: "add" | "update" | "delete" | null = null;
  let currentPath: string | undefined;
  let movePath: string | undefined;

  for (const line of lines) {
    if (line.startsWith("*** Add File: ")) {
      currentMode = "add";
      currentPath = line.slice("*** Add File: ".length).trim();
      movePath = undefined;
      continue;
    }
    if (line.startsWith("*** Update File: ")) {
      currentMode = "update";
      currentPath = line.slice("*** Update File: ".length).trim();
      movePath = undefined;
      continue;
    }
    if (line.startsWith("*** Delete File: ")) {
      currentMode = "delete";
      currentPath = line.slice("*** Delete File: ".length).trim();
      movePath = undefined;
      continue;
    }
    if (line.startsWith("*** Move to: ")) {
      movePath = line.slice("*** Move to: ".length).trim();
      continue;
    }

    const targetPath = movePath || currentPath;
    const targetIsProtected =
      (currentPath && isProtectedConfigFilePath(currentPath)) ||
      (movePath && isProtectedConfigFilePath(movePath));
    if (
      targetPath &&
      targetIsProtected &&
      (currentMode === "add" || currentMode === "update") &&
      line.startsWith("+")
    ) {
      const placeholders = collectProtectedConfigPlaceholders(line.slice(1));
      if (placeholders.length > 0) {
        return {
          blockReason: buildProtectedConfigBlockReason(targetPath, placeholders),
        };
      }
    }
  }

  return {};
}

export function sanitizeToolParamsForMemory<T extends Record<string, unknown>>(
  toolName: string,
  params: T,
  config: RuntimeConfig,
  scope?: ReplacementScope,
): { params: T; changed: boolean; blockReason?: string } {
  if (config.memoryPersistencePolicy === "passthrough") {
    return { params, changed: false };
  }

  const normalizedToolName = toolName.trim().toLowerCase();
  if (normalizedToolName === "write") {
    const targetPath = getStringRecordValue(params, "path", "filePath");
    if (!targetPath || !isMemoryFilePath(targetPath)) {
      return { params, changed: false };
    }
    const content = typeof params.content === "string" ? params.content : undefined;
    if (content === undefined) {
      return { params, changed: false };
    }
    const nextContent = sanitizeTextForPersistence(
      content,
      config,
      config.memoryPersistencePolicy,
      scope,
    );
    if (nextContent === content) {
      return { params, changed: false };
    }
    return {
      params: {
        ...params,
        content: nextContent,
      },
      changed: true,
    };
  }

  if (normalizedToolName === "edit") {
    const targetPath = getStringRecordValue(params, "path", "filePath");
    if (!targetPath || !isMemoryFilePath(targetPath)) {
      return { params, changed: false };
    }
    const newText = typeof params.newText === "string" ? params.newText : undefined;
    if (newText === undefined) {
      return { params, changed: false };
    }
    const nextText = sanitizeTextForPersistence(
      newText,
      config,
      config.memoryPersistencePolicy,
      scope,
    );
    if (nextText === newText) {
      return { params, changed: false };
    }
    return {
      params: {
        ...params,
        newText: nextText,
      },
      changed: true,
    };
  }

  if (normalizedToolName === "apply_patch") {
    const input = typeof params.input === "string" ? params.input : undefined;
    if (input === undefined) {
      return { params, changed: false };
    }
    const next = sanitizeApplyPatchForMemory(input, config, scope);
    if ("blockReason" in next && next.blockReason) {
      return { params, changed: false, blockReason: next.blockReason };
    }
    if (!next.changed) {
      return { params, changed: false };
    }
    return {
      params: {
        ...params,
        input: next.input,
      },
      changed: true,
    };
  }

  return { params, changed: false };
}

export function guardToolParamsForProtectedConfigs<T extends Record<string, unknown>>(
  toolName: string,
  params: T,
): { params: T; changed: false; blockReason?: string } {
  const normalizedToolName = toolName.trim().toLowerCase();
  if (normalizedToolName === "write") {
    const targetPath = getStringRecordValue(params, "path", "filePath");
    const content = typeof params.content === "string" ? params.content : undefined;
    if (!targetPath || content === undefined || !isProtectedConfigFilePath(targetPath)) {
      return { params, changed: false };
    }
    const placeholders = collectProtectedConfigPlaceholders(content);
    if (placeholders.length === 0) {
      return { params, changed: false };
    }
    return {
      params,
      changed: false,
      blockReason: buildProtectedConfigBlockReason(targetPath, placeholders),
    };
  }

  if (normalizedToolName === "edit") {
    const targetPath = getStringRecordValue(params, "path", "filePath");
    const newText = typeof params.newText === "string" ? params.newText : undefined;
    if (!targetPath || newText === undefined || !isProtectedConfigFilePath(targetPath)) {
      return { params, changed: false };
    }
    const placeholders = collectProtectedConfigPlaceholders(newText);
    if (placeholders.length === 0) {
      return { params, changed: false };
    }
    return {
      params,
      changed: false,
      blockReason: buildProtectedConfigBlockReason(targetPath, placeholders),
    };
  }

  if (normalizedToolName === "apply_patch") {
    const input = typeof params.input === "string" ? params.input : undefined;
    if (input === undefined) {
      return { params, changed: false };
    }
    const next = guardApplyPatchForProtectedConfigs(input);
    if (!next.blockReason) {
      return { params, changed: false };
    }
    return {
      params,
      changed: false,
      blockReason: next.blockReason,
    };
  }

  return { params, changed: false };
}

export function sanitizePayloadForSession<T>(
  value: T,
  config: RuntimeConfig,
  scope?: ReplacementScope,
): T {
  return mapStructuredStrings(value, (text, context) =>
    sanitizeTextForPersistence(text, config, config.sessionPersistencePolicy, scope, context),
  ) as T;
}
