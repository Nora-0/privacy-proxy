const EMAIL_RE = /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi;
const PHONE_RE = /(?<![A-Za-z0-9_])(?:\+?\d[\d\s().-]{6,}\d)(?![A-Za-z0-9_])/g;
const PAYMENT_CARD_RE = /(?<!\d)\d(?:[ -]?\d){12,18}(?!\d)/g;
const NATIONAL_ID_RE = /(?<![A-Z0-9])\d{17}[\dXx](?![A-Z0-9])/g;
const IDENTIFIER_VALUE_RE = /^\d{15,22}$/;
const SECRET_ASSIGNMENT_RE =
  /(?<![\p{L}\p{N}_])["']?[A-Z0-9_.-]*(?:API[_-]?KEY|ACCESS[_-]?TOKEN|REFRESH[_-]?TOKEN|CLIENT[_-]?SECRET|CHANNEL[_-]?SECRET|WEBHOOK[_-]?SECRET|TOKEN|SECRET|PASSWORD|PASSWD)["']?\s*[:=]\s*(["']?)([^\s"'\\]+)\1/giu;
const SECRET_CLI_FLAG_RE = /--(?:api[-_]?key|token|secret|password|passwd)\s+(["']?)([^\s"']+)\1/gi;
const SECRET_AUTHORIZATION_BEARER_RE = /Authorization\s*[:=]\s*Bearer\s+([A-Za-z0-9._\-+=]+)/gi;
const SECRET_BEARER_RE = /\bBearer\s+([A-Za-z0-9._\-+=]{18,})\b/g;
const SECRET_PEM_BLOCK_RE =
  /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z ]*PRIVATE KEY-----/g;
const SECRET_JWT_RE = /\b(eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b/g;
const PII_PLACEHOLDER_RE = /\bPII_[A-Z_]+_\d{4}\b/g;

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
};

type Replacement = {
  kind: PiiKind;
  real: string;
  placeholder: string;
  updatedAt: number;
};

type PersistencePolicy = "scrub" | "placeholder" | "passthrough";
type ToolRestoreMode = "restore" | "passthrough";

const DEFAULT_RESTORE_ALLOWED_TOOLS = ["write", "edit", "apply_patch"] as const;

export type PrivacyProxyConfig = {
  debugToolRestore?: boolean;
  inheritPrivacyPii?: boolean;
  providerIncludeIds?: string[];
  providerExcludeIds?: string[];
  identifierKeys?: string[];
  detectors?: Partial<Record<PiiKind | "literal", boolean>>;
  customPatterns?: string[];
  customLiterals?: string[];
  placeholderTtlMs?: number;
  maxEntries?: number;
  unresolvedPlaceholderPolicy?: "block" | "passthrough";
  messagePlaceholderPolicy?: "scrub" | "passthrough";
  sessionPersistencePolicy?: PersistencePolicy;
  memoryPersistencePolicy?: PersistencePolicy;
  defaultToolRestoreMode?: ToolRestoreMode;
  restoreAllowedTools?: string[];
  restorePassthroughTools?: string[];
  restoreAllowedMessageActions?: string[];
  restorePassthroughMessageActions?: string[];
};

type ReplacementState = {
  byReal: Map<string, Replacement>;
  byPlaceholder: Map<string, Replacement>;
  counters: Record<PiiKind, number>;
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
  messagePlaceholderPolicy: "scrub" | "passthrough";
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
  sessionPersistencePolicy: "scrub",
  memoryPersistencePolicy: "scrub",
  defaultToolRestoreMode: "passthrough",
  restoreAllowedTools: new Set(DEFAULT_RESTORE_ALLOWED_TOOLS),
  restorePassthroughTools: new Set(),
  restoreAllowedMessageActions: new Set(),
  restorePassthroughMessageActions: new Set(),
};

const replacementState: ReplacementState = {
  byReal: new Map(),
  byPlaceholder: new Map(),
  counters: {
    secret: 0,
    email: 0,
    phone: 0,
    identifier: 0,
    paymentCard: 0,
    nationalId: 0,
    literal: 0,
  },
};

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
    `(?<![\\p{L}\\p{N}_])["']?(?:${source})["']?\\s*[:=]\\s*(["']?)(\\d{15,22})\\1`,
    "giu",
  );
}

function isIdentifierValue(value: string): boolean {
  return IDENTIFIER_VALUE_RE.test(value.trim());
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

function nextPlaceholder(kind: PiiKind): string {
  replacementState.counters[kind] += 1;
  return `PII_${kind.toUpperCase()}_${String(replacementState.counters[kind]).padStart(4, "0")}`;
}

function pruneExpired(config: RuntimeConfig): void {
  const cutoff = Date.now() - config.placeholderTtlMs;
  for (const [real, entry] of replacementState.byReal) {
    if (entry.updatedAt >= cutoff) {
      continue;
    }
    replacementState.byReal.delete(real);
    replacementState.byPlaceholder.delete(entry.placeholder);
  }
  while (replacementState.byReal.size > config.maxEntries) {
    const oldest = replacementState.byReal.keys().next().value;
    if (!oldest) {
      break;
    }
    const entry = replacementState.byReal.get(oldest);
    replacementState.byReal.delete(oldest);
    if (entry) {
      replacementState.byPlaceholder.delete(entry.placeholder);
    }
  }
}

function ensureReplacement(kind: PiiKind, real: string, config: RuntimeConfig): Replacement {
  pruneExpired(config);
  const existing = replacementState.byReal.get(real);
  if (existing) {
    if (matchPriority(existing.kind) <= matchPriority(kind)) {
      existing.updatedAt = Date.now();
      replacementState.byPlaceholder.set(existing.placeholder, existing);
      return existing;
    }
    const upgraded: Replacement = {
      kind,
      real,
      placeholder: nextPlaceholder(kind),
      updatedAt: Date.now(),
    };
    replacementState.byReal.set(real, upgraded);
    replacementState.byPlaceholder.set(upgraded.placeholder, upgraded);
    pruneExpired(config);
    return upgraded;
  }
  const created: Replacement = {
    kind,
    real,
    placeholder: nextPlaceholder(kind),
    updatedAt: Date.now(),
  };
  replacementState.byReal.set(real, created);
  replacementState.byPlaceholder.set(created.placeholder, created);
  pruneExpired(config);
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
): string {
  if (policy === "placeholder") {
    return ensureReplacement(match.kind, match.value, config).placeholder;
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

function collectDirectMatches(text: string, regex: RegExp, kind: PiiKind, matches: Match[]): void {
  for (const match of text.matchAll(cloneRegex(regex))) {
    const value = match[0] ?? "";
    const start = match.index ?? -1;
    if (start < 0 || !value) {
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
    addMatch(matches, {
      kind,
      start: start + relative,
      end: start + relative + value.length,
      value,
    });
  }
}

function collectLiteralMatches(text: string, literals: string[], matches: Match[]): void {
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
      });
    }
  }
  if (config.identifierAssignmentRegex) {
    collectCaptureMatches(text, config.identifierAssignmentRegex, 2, "identifier", matches);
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
  if (config.detectors.email) {
    collectDirectMatches(text, EMAIL_RE, "email", matches);
  }
  if (config.detectors.identifier) {
    collectIdentifierMatches(text, context, config, matches);
  }
  if (config.detectors.phone) {
    collectDirectMatches(text, PHONE_RE, "phone", matches);
  }
  if (config.detectors.paymentCard) {
    for (const match of text.matchAll(cloneRegex(PAYMENT_CARD_RE))) {
      const value = match[0] ?? "";
      const start = match.index ?? -1;
      if (start < 0 || !value || !passesLuhn(value)) {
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
    collectDirectMatches(text, NATIONAL_ID_RE, "nationalId", matches);
  }
  if (config.detectors.secret) {
    collectCaptureMatches(text, SECRET_ASSIGNMENT_RE, 2, "secret", matches);
    collectCaptureMatches(text, SECRET_CLI_FLAG_RE, 2, "secret", matches);
    collectCaptureMatches(text, SECRET_AUTHORIZATION_BEARER_RE, 1, "secret", matches);
    collectCaptureMatches(text, SECRET_BEARER_RE, 1, "secret", matches);
    collectCaptureMatches(text, SECRET_JWT_RE, 1, "secret", matches);
    collectDirectMatches(text, SECRET_PEM_BLOCK_RE, "secret", matches);
    for (const rawPattern of SECRET_RAW_PATTERNS) {
      if (rawPattern.captureGroup) {
        collectCaptureMatches(text, rawPattern.regex, rawPattern.captureGroup, "secret", matches);
      } else {
        collectDirectMatches(text, rawPattern.regex, "secret", matches);
      }
    }
    for (const pattern of config.customPatterns) {
      collectDirectMatches(text, pattern, "secret", matches);
    }
  }
  collectLiteralMatches(text, config.customLiterals, matches);
  return selectMatches(matches);
}

function sanitizeText(
  text: string,
  config: RuntimeConfig,
  context?: StringTransformContext,
): string {
  if (!text) {
    return text;
  }
  const matches = buildMatches(text, config, context);
  return redactWithMatches(
    text,
    matches,
    (match) => ensureReplacement(match.kind, match.value, config).placeholder,
  );
}

function restoreText(text: string, config: RuntimeConfig): { value: string; unresolved: string[] } {
  if (!text) {
    return { value: text, unresolved: [] };
  }
  pruneExpired(config);
  const unresolved = new Set<string>();
  const restored = text.replace(PII_PLACEHOLDER_RE, (placeholder) => {
    const entry = replacementState.byPlaceholder.get(placeholder);
    if (!entry) {
      unresolved.add(placeholder);
      return placeholder;
    }
    entry.updatedAt = Date.now();
    replacementState.byReal.set(entry.real, entry);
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
  privacyPii?: {
    detectors?: Partial<Record<"email" | "phone" | "paymentCard" | "nationalId", boolean>>;
    customLiterals?: string[];
  } | null;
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

  const inheritPrivacy = params.pluginConfig?.inheritPrivacyPii !== false;
  if (inheritPrivacy && params.privacyPii?.detectors) {
    for (const key of ["email", "phone", "paymentCard", "nationalId"] as const) {
      const raw = params.privacyPii.detectors[key];
      if (typeof raw === "boolean") {
        next.detectors[key] = raw;
      }
    }
  }

  if (inheritPrivacy && Array.isArray(params.privacyPii?.customLiterals)) {
    next.customLiterals.push(
      ...params.privacyPii.customLiterals.filter(
        (entry): entry is string => typeof entry === "string" && entry.trim().length > 0,
      ),
    );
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
    params.pluginConfig?.messagePlaceholderPolicy === "passthrough"
  ) {
    next.messagePlaceholderPolicy = params.pluginConfig.messagePlaceholderPolicy;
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

  pruneExpired(next);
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

export function sanitizePayload<T>(value: T, config: RuntimeConfig): T {
  return mapStructuredStrings(value, (text, context) => sanitizeText(text, config, context)) as T;
}

export function restorePayload<T>(
  value: T,
  config: RuntimeConfig,
): { value: T; unresolved: string[] } {
  const unresolved = new Set<string>();
  const next = mapStructuredStrings(value, (text) => {
    const restored = restoreText(text, config);
    for (const placeholder of restored.unresolved) {
      unresolved.add(placeholder);
    }
    return restored.value;
  }) as T;
  return { value: next, unresolved: [...unresolved] };
}

export function scrubPlaceholders(text: string, config: RuntimeConfig): string {
  if (config.messagePlaceholderPolicy !== "scrub") {
    return text;
  }
  return scrubText(text);
}

export function sanitizeOutgoingMessage(text: string, config: RuntimeConfig): string {
  if (config.messagePlaceholderPolicy !== "scrub") {
    return text;
  }
  return sanitizeTextForPersistence(text, config, "scrub");
}

function scrubDetectedText(
  text: string,
  config: RuntimeConfig,
  policy: PersistencePolicy,
  context?: StringTransformContext,
): string {
  if (!text) {
    return text;
  }
  const matches = buildMatches(text, config, context);
  const redacted = redactWithMatches(text, matches, (match) => redactMatch(match, config, policy));
  return policy === "placeholder" ? redacted : scrubText(redacted);
}

function sanitizeTextForPersistence(
  text: string,
  config: RuntimeConfig,
  policy: PersistencePolicy,
  context?: StringTransformContext,
): string {
  if (!text || policy === "passthrough") {
    return text;
  }
  return scrubDetectedText(text, config, policy, context);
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

function sanitizeApplyPatchForMemory(
  input: string,
  config: RuntimeConfig,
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

export function sanitizeToolParamsForMemory<T extends Record<string, unknown>>(
  toolName: string,
  params: T,
  config: RuntimeConfig,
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
    const nextContent = sanitizeTextForPersistence(content, config, config.memoryPersistencePolicy);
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
    const nextText = sanitizeTextForPersistence(newText, config, config.memoryPersistencePolicy);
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
    const next = sanitizeApplyPatchForMemory(input, config);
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

export function sanitizePayloadForSession<T>(value: T, config: RuntimeConfig): T {
  return mapStructuredStrings(value, (text, context) =>
    sanitizeTextForPersistence(text, config, config.sessionPersistencePolicy, context),
  ) as T;
}
