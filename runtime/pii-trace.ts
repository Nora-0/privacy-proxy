import crypto from "node:crypto";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import type { PrivacyProxyConfig } from "./privacy.ts";

type TraceStage = "outbound:stream" | "inbound:restored";

type TraceInit = {
  pluginConfig?: PrivacyProxyConfig | null;
  env?: NodeJS.ProcessEnv;
  logger?: {
    info?: (message: string) => void;
    warn?: (message: string) => void;
  };
};

type TraceContext = {
  runId?: string;
  sessionKey?: string;
  sessionId?: string;
  provider?: string;
  modelId?: string;
  modelApi?: string | null;
  workspaceDir?: string;
};

type PlaceholderSummary = {
  email: number;
  phone: number;
  paymentCard: number;
  nationalId: number;
  secret: number;
  identifier: number;
  literal: number;
  total: number;
  uniqueTotal: number;
  uniqueTokens: string[];
};

type TraceEvent = TraceContext & {
  ts: string;
  seq: number;
  stage: TraceStage;
  placeholderSummary: PlaceholderSummary;
  messageCount?: number;
  messageRoles?: Array<string | undefined>;
  messagesDigest?: string;
  messages?: unknown[];
  system?: unknown;
  assistantTextCount?: number;
  assistantTextsDigest?: string;
  assistantTexts?: string[];
  note?: string;
};

type TraceConfig = {
  enabled: boolean;
  filePath: string;
  summaryOnly: boolean;
  includeMessages: boolean;
  includeSystem: boolean;
  includeAssistantTexts: boolean;
};

export type RuntimePiiTrace = {
  enabled: true;
  filePath: string;
  recordOutbound: (ctx: TraceContext & { context: unknown }) => void;
  recordRestoredOutput: (
    ctx: TraceContext & { assistantTexts: string[]; note?: string },
  ) => void;
};

const PLACEHOLDER_RE = /\bPII_(EMAIL|PHONE|CARD|PAYMENT_CARD|NATIONAL_ID|SECRET|IDENTIFIER|ENTITY|LITERAL)_\d{4}\b/g;
const writeQueues = new Map<string, Promise<void>>();
const sequenceCounters = new Map<string, number>();

function parseBoolean(value: string | undefined): boolean | undefined {
  if (typeof value !== "string") {
    return undefined;
  }
  const normalized = value.trim().toLowerCase();
  if (["1", "true", "yes", "on"].includes(normalized)) {
    return true;
  }
  if (["0", "false", "no", "off"].includes(normalized)) {
    return false;
  }
  return undefined;
}

function resolveUserPath(value: string): string {
  const trimmed = value.trim();
  if (!trimmed) {
    return trimmed;
  }
  if (trimmed === "~") {
    return os.homedir();
  }
  if (trimmed.startsWith("~/")) {
    return path.join(os.homedir(), trimmed.slice(2));
  }
  return trimmed;
}

function resolveTraceConfig(params: TraceInit): TraceConfig {
  const env = params.env ?? process.env;
  const config = params.pluginConfig?.trace;
  const enabled = parseBoolean(env.OPENCLAW_PII_TRACE) ?? config?.enabled ?? false;
  const fileOverride = config?.filePath?.trim() || env.OPENCLAW_PII_TRACE_FILE?.trim();
  const filePath = fileOverride
    ? resolveUserPath(fileOverride)
    : path.join(resolveUserPath("~/.openclaw"), "logs", "pii-trace.jsonl");
  const summaryOnly =
    parseBoolean(env.OPENCLAW_PII_TRACE_SUMMARY_ONLY) ?? config?.summaryOnly ?? false;
  const includeMessages =
    parseBoolean(env.OPENCLAW_PII_TRACE_MESSAGES) ?? config?.includeMessages;
  const includeSystem = parseBoolean(env.OPENCLAW_PII_TRACE_SYSTEM) ?? config?.includeSystem;
  const includeAssistantTexts =
    parseBoolean(env.OPENCLAW_PII_TRACE_ASSISTANT_TEXTS) ?? config?.includeAssistantTexts;

  return {
    enabled,
    filePath,
    summaryOnly,
    includeMessages: summaryOnly ? false : (includeMessages ?? true),
    includeSystem: summaryOnly ? false : (includeSystem ?? true),
    includeAssistantTexts: summaryOnly ? false : (includeAssistantTexts ?? true),
  };
}

function safeJsonStringify(value: unknown): string | undefined {
  const seen = new WeakSet<object>();
  try {
    return JSON.stringify(value, (_key, entry) => {
      if (typeof entry === "bigint") {
        return entry.toString();
      }
      if (!entry || typeof entry !== "object") {
        return entry;
      }
      if (seen.has(entry)) {
        return "[Circular]";
      }
      seen.add(entry);
      return entry;
    });
  } catch {
    return undefined;
  }
}

function digest(value: unknown): string | undefined {
  const serialized = safeJsonStringify(value);
  if (!serialized) {
    return undefined;
  }
  return crypto.createHash("sha256").update(serialized).digest("hex");
}

function summarizeMessages(messages: unknown[]): {
  messageCount: number;
  messageRoles: Array<string | undefined>;
  messagesDigest?: string;
} {
  return {
    messageCount: messages.length,
    messageRoles: messages.map((message) =>
      message && typeof message === "object" && "role" in message
        ? typeof message.role === "string"
          ? message.role
          : undefined
        : undefined,
    ),
    messagesDigest: digest(messages),
  };
}

function countPlaceholders(value: unknown): PlaceholderSummary {
  const uniqueTokens = new Set<string>();
  const summary: PlaceholderSummary = {
    email: 0,
    phone: 0,
    paymentCard: 0,
    nationalId: 0,
    secret: 0,
    identifier: 0,
    literal: 0,
    total: 0,
    uniqueTotal: 0,
    uniqueTokens: [],
  };
  const seen = new WeakSet<object>();

  const visit = (input: unknown): void => {
    if (typeof input === "string") {
      PLACEHOLDER_RE.lastIndex = 0;
      let match: RegExpExecArray | null;
      while ((match = PLACEHOLDER_RE.exec(input)) !== null) {
        const token = match[0];
        const kind = match[1];
        if (!token || !kind) {
          continue;
        }
        summary.total += 1;
        uniqueTokens.add(token);
        switch (kind) {
          case "EMAIL":
            summary.email += 1;
            break;
          case "PHONE":
            summary.phone += 1;
            break;
          case "CARD":
          case "PAYMENT_CARD":
            summary.paymentCard += 1;
            break;
          case "NATIONAL_ID":
            summary.nationalId += 1;
            break;
          case "SECRET":
            summary.secret += 1;
            break;
          case "IDENTIFIER":
            summary.identifier += 1;
            break;
          case "ENTITY":
          case "LITERAL":
            summary.literal += 1;
            break;
        }
      }
      return;
    }
    if (!input || typeof input !== "object") {
      return;
    }
    if (seen.has(input)) {
      return;
    }
    seen.add(input);
    if (Array.isArray(input)) {
      for (const entry of input) {
        visit(entry);
      }
      return;
    }
    for (const entry of Object.values(input as Record<string, unknown>)) {
      visit(entry);
    }
  };

  visit(value);
  summary.uniqueTokens = [...uniqueTokens].toSorted();
  summary.uniqueTotal = summary.uniqueTokens.length;
  return summary;
}

function nextSequence(ctx: TraceContext): number {
  const key = [
    ctx.runId?.trim(),
    ctx.sessionId?.trim(),
    ctx.sessionKey?.trim(),
    ctx.provider?.trim(),
    ctx.modelId?.trim(),
  ]
    .filter(Boolean)
    .join("|");
  const current = sequenceCounters.get(key) ?? 0;
  const next = current + 1;
  sequenceCounters.set(key, next);
  return next;
}

function pickTraceContext(ctx: TraceContext): TraceContext {
  return {
    runId: ctx.runId,
    sessionKey: ctx.sessionKey,
    sessionId: ctx.sessionId,
    provider: ctx.provider,
    modelId: ctx.modelId,
    modelApi: ctx.modelApi,
    workspaceDir: ctx.workspaceDir,
  };
}

function queueWrite(filePath: string, line: string, logger?: TraceInit["logger"]): void {
  const pending = writeQueues.get(filePath) ?? Promise.resolve();
  const next = pending
    .catch(() => undefined)
    .then(async () => {
      await fs.mkdir(path.dirname(filePath), { recursive: true });
      await fs.appendFile(filePath, line, "utf8");
    })
    .catch((error) => {
      logger?.warn?.(`[privacy-proxy] pii-trace write failed: ${String(error)}`);
    });
  writeQueues.set(filePath, next);
}

export function createRuntimePiiTrace(params: TraceInit): RuntimePiiTrace | null {
  const cfg = resolveTraceConfig(params);
  if (!cfg.enabled) {
    return null;
  }

  params.logger?.info?.(
    `[privacy-proxy] pii trace enabled file=${cfg.filePath} summaryOnly=${String(cfg.summaryOnly)}`,
  );

  const record = (ctx: TraceContext, event: Omit<TraceEvent, keyof TraceContext | "ts" | "seq">) => {
    const baseContext = pickTraceContext(ctx);
    const payload: TraceEvent = {
      ...baseContext,
      ts: new Date().toISOString(),
      seq: nextSequence(baseContext),
      ...event,
    };
    const line = safeJsonStringify(payload);
    if (!line) {
      return;
    }
    queueWrite(cfg.filePath, `${line}\n`, params.logger);
  };

  return {
    enabled: true,
    filePath: cfg.filePath,
    recordOutbound(ctx) {
      const context =
        ctx.context && typeof ctx.context === "object"
          ? (ctx.context as { messages?: unknown; system?: unknown })
          : undefined;
      const messages = Array.isArray(context?.messages) ? context.messages : [];
      const event: Omit<TraceEvent, keyof TraceContext | "ts" | "seq"> = {
        stage: "outbound:stream",
        placeholderSummary: countPlaceholders(ctx.context),
      };
      if (messages.length > 0) {
        Object.assign(event, summarizeMessages(messages));
        if (cfg.includeMessages) {
          event.messages = messages;
        }
      }
      if (cfg.includeSystem && context && "system" in context) {
        event.system = context.system;
      }
      record(ctx, event);
    },
    recordRestoredOutput(ctx) {
      const event: Omit<TraceEvent, keyof TraceContext | "ts" | "seq"> = {
        stage: "inbound:restored",
        assistantTextCount: ctx.assistantTexts.length,
        assistantTextsDigest: digest(ctx.assistantTexts),
        placeholderSummary: countPlaceholders(ctx.assistantTexts),
      };
      if (cfg.includeAssistantTexts) {
        event.assistantTexts = ctx.assistantTexts;
      }
      if (ctx.note) {
        event.note = ctx.note;
      }
      record(ctx, event);
    },
  };
}
