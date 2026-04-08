import { definePluginEntry } from "openclaw/plugin-sdk/core";
import {
  guardToolParamsForProtectedConfigs,
  resolveRuntimeConfig,
  restoreMessageRoutingParams,
  restoreToolUrlParams,
  resolveToolRestoreMode,
  restorePayload,
  sanitizePayload,
  sanitizeOutgoingMessage,
  sanitizePayloadForSession,
  sanitizeToolParamsForMemory,
  type PrivacyProxyConfig,
} from "./runtime/privacy.ts";
import { createRuntimePiiTrace } from "./runtime/pii-trace.ts";

const LEGACY_PROVIDER_FALLBACK = ["codex", "bailian", "respyun", "edu"] as const;
const DEBUG_HTTP_URL_RE = /\bhttps?:\/\/[^\s<>"'`]+/gi;
const DEBUG_PII_PLACEHOLDER_RE = /\bPII_[A-Z_]+_\d{4}\b/g;
const DEBUG_SCRUBBED_PLACEHOLDER_RE =
  /\[(?:email|phone|id|payment card|national id|secret) omitted\]/gi;
const DEBUG_PARAM_KEYS = [
  "action",
  "channel",
  "provider",
  "accountId",
  "guildId",
  "channelId",
  "channelIds",
  "categoryId",
  "parentId",
  "threadId",
  "userId",
  "roleId",
  "name",
  "query",
];
const DEBUG_URL_PARAM_KEYS = ["url", "targetUrl", "href", "link"] as const;
const DELIVERY_RESTORE_CACHE_TTL_MS = 5 * 60 * 1000;
const REPLY_TO_CURRENT_PREFIX_RE = /^\[\[reply_to_current\]\]\s*/;

type DeliveryRestoreCacheEntry = {
  restored: string;
  updatedAt: number;
};

const deliveryRestoreCache = new Map<string, DeliveryRestoreCacheEntry>();

function normalizeProviderIds(values: readonly string[]): string[] {
  const unique = new Map<string, string>();
  for (const value of values) {
    const trimmed = value.trim();
    if (!trimmed) {
      continue;
    }
    const normalized = trimmed.toLowerCase();
    if (!unique.has(normalized)) {
      unique.set(normalized, trimmed);
    }
  }
  return [...unique.values()];
}

function resolveConfiguredProviderIds(value: unknown): string[] {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return [];
  }
  return normalizeProviderIds(Object.keys(value as Record<string, unknown>));
}

function resolveWrappedProviderIds(params: {
  pluginConfig: PrivacyProxyConfig;
  modelProviders: unknown;
}): string[] {
  const configured = resolveConfiguredProviderIds(params.modelProviders);
  const included = normalizeProviderIds(params.pluginConfig.providerIncludeIds ?? []);
  const excluded = new Set(
    normalizeProviderIds(params.pluginConfig.providerExcludeIds ?? []).map((entry) =>
      entry.toLowerCase(),
    ),
  );
  const candidates = normalizeProviderIds(
    configured.length > 0 || included.length > 0
      ? [...configured, ...included]
      : [...LEGACY_PROVIDER_FALLBACK],
  );
  return candidates.filter((providerId) => !excluded.has(providerId.toLowerCase()));
}

function labelForProvider(providerId: string): string {
  return `${providerId} (Privacy Proxy)`;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function pickDebugParams(value: unknown): Record<string, unknown> | undefined {
  if (!isPlainObject(value)) {
    return undefined;
  }
  const picked: Record<string, unknown> = {};
  for (const key of DEBUG_PARAM_KEYS) {
    const entry = value[key];
    if (entry === undefined) {
      continue;
    }
    picked[key] = entry;
  }
  return Object.keys(picked).length > 0 ? picked : undefined;
}

function summarizeUrlString(text: string): {
  urlCount: number;
  placeholderCount: number;
  scrubbedCount: number;
} {
  let urlCount = 0;
  let placeholderCount = 0;
  let scrubbedCount = 0;
  for (const match of text.matchAll(DEBUG_HTTP_URL_RE)) {
    const url = match[0] ?? "";
    if (!url) {
      continue;
    }
    urlCount += 1;
    for (const placeholder of url.matchAll(DEBUG_PII_PLACEHOLDER_RE)) {
      if (placeholder[0]) {
        placeholderCount += 1;
      }
    }
    for (const placeholder of url.matchAll(DEBUG_SCRUBBED_PLACEHOLDER_RE)) {
      if (placeholder[0]) {
        scrubbedCount += 1;
      }
    }
  }
  DEBUG_HTTP_URL_RE.lastIndex = 0;
  DEBUG_PII_PLACEHOLDER_RE.lastIndex = 0;
  DEBUG_SCRUBBED_PLACEHOLDER_RE.lastIndex = 0;
  return { urlCount, placeholderCount, scrubbedCount };
}

function pickBrowserDebugParams(value: unknown): Record<string, unknown> | undefined {
  if (!isPlainObject(value)) {
    return undefined;
  }
  const picked: Record<string, unknown> = {};
  for (const key of DEBUG_URL_PARAM_KEYS) {
    const entry = value[key];
    if (typeof entry !== "string") {
      continue;
    }
    picked[key] = summarizeUrlString(entry);
  }
  if (isPlainObject(value.request)) {
    const requestSummary: Record<string, unknown> = {};
    for (const key of DEBUG_URL_PARAM_KEYS) {
      const entry = value.request[key];
      if (typeof entry !== "string") {
        continue;
      }
      requestSummary[key] = summarizeUrlString(entry);
    }
    if (Object.keys(requestSummary).length > 0) {
      picked.request = requestSummary;
    }
  }
  return Object.keys(picked).length > 0 ? picked : undefined;
}

function pickExecDebugParams(value: unknown): Record<string, unknown> | undefined {
  if (!isPlainObject(value)) {
    return undefined;
  }
  const picked: Record<string, unknown> = {};
  for (const key of ["command", "cmd"] as const) {
    const entry = value[key];
    if (typeof entry !== "string") {
      continue;
    }
    picked[key] = summarizeUrlString(entry);
  }
  return Object.keys(picked).length > 0 ? picked : undefined;
}

function summarizeDebugText(text: string): {
  placeholderCount: number;
  scrubbedCount: number;
  urlCount: number;
} {
  let placeholderCount = 0;
  let scrubbedCount = 0;
  for (const match of text.matchAll(DEBUG_PII_PLACEHOLDER_RE)) {
    if (match[0]) {
      placeholderCount += 1;
    }
  }
  for (const match of text.matchAll(DEBUG_SCRUBBED_PLACEHOLDER_RE)) {
    if (match[0]) {
      scrubbedCount += 1;
    }
  }
  const urlCount = [...text.matchAll(DEBUG_HTTP_URL_RE)].filter((match) => Boolean(match[0])).length;
  DEBUG_HTTP_URL_RE.lastIndex = 0;
  DEBUG_PII_PLACEHOLDER_RE.lastIndex = 0;
  DEBUG_SCRUBBED_PLACEHOLDER_RE.lastIndex = 0;
  return { placeholderCount, scrubbedCount, urlCount };
}

function pickToolDebugParams(
  toolName: string,
  value: unknown,
): Record<string, unknown> | undefined {
  const normalizedToolName = toolName.trim().toLowerCase();
  if (normalizedToolName === "message") {
    return pickDebugParams(value);
  }
  if (normalizedToolName === "browser") {
    return pickBrowserDebugParams(value);
  }
  if (normalizedToolName === "exec") {
    return pickExecDebugParams(value);
  }
  return undefined;
}

function shouldRestoreOutgoingMessage(params: {
  runtimeConfig: { restoreDiscordOutboundMessages: boolean };
  metadata: unknown;
}): boolean {
  if (params.runtimeConfig.restoreDiscordOutboundMessages) {
    return true;
  }
  if (!isPlainObject(params.metadata)) {
    return true;
  }
  return params.metadata.channel !== "discord";
}

function pruneDeliveryRestoreCache(): void {
  const cutoff = Date.now() - DELIVERY_RESTORE_CACHE_TTL_MS;
  for (const [key, entry] of deliveryRestoreCache) {
    if (entry.updatedAt >= cutoff) {
      continue;
    }
    deliveryRestoreCache.delete(key);
  }
}

function cacheDeliveryRestoreVariant(raw: string, restored: string): void {
  if (!raw || raw === restored) {
    return;
  }
  deliveryRestoreCache.set(raw, {
    restored,
    updatedAt: Date.now(),
  });
}

function cacheDeliveryRestore(raw: string, restored: string): void {
  pruneDeliveryRestoreCache();
  cacheDeliveryRestoreVariant(raw, restored);

  const rawWithoutReplyPrefix = raw.replace(REPLY_TO_CURRENT_PREFIX_RE, "");
  const restoredWithoutReplyPrefix = restored.replace(REPLY_TO_CURRENT_PREFIX_RE, "");
  if (
    rawWithoutReplyPrefix !== raw ||
    restoredWithoutReplyPrefix !== restored
  ) {
    cacheDeliveryRestoreVariant(rawWithoutReplyPrefix, restoredWithoutReplyPrefix);
  }
}

function lookupDeliveryRestore(raw: string): string | null {
  pruneDeliveryRestoreCache();
  const entry = deliveryRestoreCache.get(raw);
  if (!entry) {
    return null;
  }
  entry.updatedAt = Date.now();
  return entry.restored;
}

function debugRestoreLog(params: {
  enabled: boolean;
  logger?: { info?: (message: string) => void };
  toolName: string;
  stage: string;
  restoreMode: string;
  payload: unknown;
}): void {
  if (!params.enabled) {
    return;
  }
  const snapshot = pickToolDebugParams(params.toolName, params.payload);
  if (!snapshot) {
    return;
  }
  params.logger?.info?.(
    `[privacy-proxy] restore-debug stage=${params.stage} tool=${params.toolName} mode=${params.restoreMode} params=${JSON.stringify(snapshot)}`,
  );
}

export default definePluginEntry({
  id: "privacy-proxy",
  name: "Privacy Proxy",
  description: "Runtime PII redaction and reversible restore for custom model providers",
  register(api) {
    const pluginConfig = (api.pluginConfig ?? {}) as PrivacyProxyConfig;
    const runtimeConfig = resolveRuntimeConfig({ pluginConfig });
    const piiTrace = createRuntimePiiTrace({
      pluginConfig,
      env: process.env,
      logger: api.logger,
    });

    for (
      const providerId of resolveWrappedProviderIds({
        pluginConfig,
        modelProviders: api.config?.models?.providers,
      })
    ) {
      api.registerProvider({
        id: providerId,
        label: labelForProvider(providerId),
        auth: [],
        wrapStreamFn: ({ streamFn, workspaceDir }) => {
          if (!streamFn) {
            return undefined;
          }
          return (model, context, options) => {
            // Keep provider wrapping compatible with upstream plugin SDK types.
            // The global placeholder registry is sufficient for restore, so
            // provider-side sanitization no longer depends on session scope.
            const sanitizedContext = sanitizePayload(context, runtimeConfig);
            piiTrace?.recordOutbound({
              provider: providerId,
              modelId: typeof model?.id === "string" ? model.id : undefined,
              modelApi: typeof model?.api === "string" ? model.api : undefined,
              workspaceDir,
              context: sanitizedContext,
            });
            return streamFn(model, sanitizedContext, options);
          };
        },
      });
    }

    api.on("llm_output", (event, ctx) => {
      const scope = {
        sessionId: event.sessionId,
      };
      const restoredTexts = event.assistantTexts.map((text) =>
        sanitizeOutgoingMessage(text, runtimeConfig, scope),
      );
      const changed = restoredTexts.some((text, index) => text !== event.assistantTexts[index]);
      for (const [index, restoredText] of restoredTexts.entries()) {
        cacheDeliveryRestore(event.assistantTexts[index] ?? "", restoredText);
      }
      piiTrace?.recordRestoredOutput({
        runId: event.runId,
        sessionId: event.sessionId,
        provider: event.provider,
        modelId: event.model,
        workspaceDir: ctx.workspaceDir,
        assistantTexts: restoredTexts,
        note: changed ? "restored-for-delivery" : "unchanged-for-delivery",
      });
    });

    api.on("before_tool_call", async (event, ctx) => {
      const scope = {
        sessionKey: ctx.sessionKey,
        sessionId: ctx.sessionId,
      };
      const restoreMode = resolveToolRestoreMode(event.toolName, event.params, runtimeConfig);
      debugRestoreLog({
        enabled: runtimeConfig.debugToolRestore,
        logger: api.logger,
        toolName: event.toolName,
        stage: "incoming",
        restoreMode,
        payload: event.params,
      });
      const toolParams =
        restoreMode === "restore"
          ? (() => {
              const restored = restorePayload(event.params, runtimeConfig, scope);
              debugRestoreLog({
                enabled: runtimeConfig.debugToolRestore,
                logger: api.logger,
                toolName: event.toolName,
                stage: "after-restore",
                restoreMode,
                payload: restored.value,
              });
              if (
                restored.unresolved.length > 0 &&
                runtimeConfig.unresolvedPlaceholderPolicy === "block"
              ) {
                if (runtimeConfig.debugToolRestore) {
                  api.logger.info?.(
                    `[privacy-proxy] restore-debug stage=blocked tool=${event.toolName} mode=${restoreMode} unresolved=${restored.unresolved.join(",")}`,
                  );
                }
                return {
                  block: true as const,
                  blockReason: `privacy-proxy could not restore placeholder(s): ${restored.unresolved.join(", ")}`,
                };
              }
              return {
                block: false as const,
                params: restored.value as Record<string, unknown>,
              };
            })()
          : {
              block: false as const,
              params: sanitizePayload(event.params, runtimeConfig, scope) as Record<
                string,
                unknown
              >,
            };
      debugRestoreLog({
        enabled: runtimeConfig.debugToolRestore,
        logger: api.logger,
        toolName: event.toolName,
        stage: restoreMode === "restore" ? "tool-params" : "after-sanitize",
        restoreMode,
        payload: toolParams.block ? event.params : toolParams.params,
      });
      if (toolParams.block) {
        return {
          block: true,
          blockReason: toolParams.blockReason,
        };
      }
      const routedParams =
        event.toolName.trim().toLowerCase() === "message"
          ? (() => {
              const restored = restoreMessageRoutingParams(
                toolParams.params as Record<string, unknown>,
                runtimeConfig,
                scope,
              );
              debugRestoreLog({
                enabled: runtimeConfig.debugToolRestore,
                logger: api.logger,
                toolName: event.toolName,
                stage: "after-routing-restore",
                restoreMode,
                payload: restored.params,
              });
              if (
                restored.unresolved.length > 0 &&
                runtimeConfig.unresolvedPlaceholderPolicy === "block"
              ) {
                if (runtimeConfig.debugToolRestore) {
                  api.logger.info?.(
                    `[privacy-proxy] restore-debug stage=routing-blocked tool=${event.toolName} mode=${restoreMode} unresolved=${restored.unresolved.join(",")}`,
                  );
                }
                return {
                  block: true as const,
                  blockReason: `privacy-proxy could not restore routing placeholder(s): ${restored.unresolved.join(", ")}`,
                };
              }
              return {
                block: false as const,
                params: restored.params as Record<string, unknown>,
              };
            })()
          : {
              block: false as const,
              params: toolParams.params as Record<string, unknown>,
            };
      if (routedParams.block) {
        return {
          block: true,
          blockReason: routedParams.blockReason,
        };
      }
      const urlParams = (() => {
        const restored = restoreToolUrlParams(
          event.toolName,
          routedParams.params as Record<string, unknown>,
          runtimeConfig,
          scope,
        );
        debugRestoreLog({
          enabled: runtimeConfig.debugToolRestore,
          logger: api.logger,
          toolName: event.toolName,
          stage: "after-url-restore",
          restoreMode,
          payload: restored.params,
        });
        if (
          restored.unresolved.length > 0 &&
          runtimeConfig.unresolvedPlaceholderPolicy === "block"
        ) {
          if (runtimeConfig.debugToolRestore) {
            api.logger.info?.(
              `[privacy-proxy] restore-debug stage=url-blocked tool=${event.toolName} mode=${restoreMode} unresolved=${restored.unresolved.join(",")}`,
            );
          }
          return {
            block: true as const,
            blockReason: `privacy-proxy could not restore url placeholder(s): ${restored.unresolved.join(", ")}`,
          };
        }
        return {
          block: false as const,
          params: restored.params as Record<string, unknown>,
        };
      })();
      if (urlParams.block) {
        return {
          block: true,
          blockReason: urlParams.blockReason,
        };
      }
      const memoryParams = sanitizeToolParamsForMemory(
        event.toolName,
        urlParams.params,
        runtimeConfig,
        scope,
      );
      if (memoryParams.blockReason) {
        if (runtimeConfig.debugToolRestore && event.toolName.trim().toLowerCase() === "message") {
          api.logger.info?.(
            `[privacy-proxy] restore-debug stage=memory-blocked tool=${event.toolName} mode=${restoreMode} reason=${memoryParams.blockReason}`,
          );
        }
        return {
          block: true,
          blockReason: memoryParams.blockReason,
        };
      }
      const protectedConfigParams = guardToolParamsForProtectedConfigs(
        event.toolName,
        memoryParams.params as Record<string, unknown>,
      );
      if (protectedConfigParams.blockReason) {
        if (runtimeConfig.debugToolRestore) {
          api.logger.info?.(
            `[privacy-proxy] restore-debug stage=config-blocked tool=${event.toolName} mode=${restoreMode} reason=${protectedConfigParams.blockReason}`,
          );
        }
        return {
          block: true,
          blockReason: protectedConfigParams.blockReason,
        };
      }
      debugRestoreLog({
        enabled: runtimeConfig.debugToolRestore,
        logger: api.logger,
        toolName: event.toolName,
        stage: "after-memory-scrub",
        restoreMode,
        payload: protectedConfigParams.params,
      });
      return {
        params: protectedConfigParams.params as Record<string, unknown>,
      };
    });

    api.on("message_sending", async (event) => {
      if (
        !shouldRestoreOutgoingMessage({
          runtimeConfig,
          metadata: event.metadata,
        })
      ) {
        return;
      }
      if (runtimeConfig.debugToolRestore) {
        api.logger.info?.(
          `[privacy-proxy] restore-debug stage=message_sending:incoming text=${JSON.stringify(summarizeDebugText(event.content))}`,
        );
      }
      const cachedContent = lookupDeliveryRestore(event.content);
      const nextContent =
        cachedContent ?? sanitizeOutgoingMessage(event.content, runtimeConfig);
      if (runtimeConfig.debugToolRestore) {
        api.logger.info?.(
          `[privacy-proxy] restore-debug stage=message_sending:outgoing source=${cachedContent ? "llm_output_cache" : "direct"} changed=${nextContent !== event.content} text=${JSON.stringify(summarizeDebugText(nextContent))}`,
        );
      }
      if (nextContent === event.content) {
        return;
      }
      return {
        content: nextContent,
      };
    });

    api.on("before_message_write", (event, ctx) => {
      const nextMessage = sanitizePayloadForSession(event.message, runtimeConfig, {
        sessionKey: ctx.sessionKey,
      });
      if (nextMessage === event.message) {
        return;
      }
      return {
        message: nextMessage,
      };
    });
  },
});
