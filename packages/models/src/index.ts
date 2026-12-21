// Model providers for calls the installation makes with its own credential. Callers reach a
// provider through the budget functions in @panoptes/capabilities, which reserve the bound of a
// prepared call before it is sent. The local test stand-in is exported separately from
// `@panoptes/models/testing` and is not part of any service bundle.
export {
  ANTHROPIC_API,
  ANTHROPIC_VERSION,
  type AnthropicOptions,
  anthropicBaseUrl,
  anthropicPricingFor,
  anthropicProvider,
} from './anthropic.js';
export {
  GEMINI_API,
  type GeminiOptions,
  geminiBaseUrl,
  geminiPricingFor,
  geminiProvider,
} from './gemini.js';
export {
  BodyError,
  type ModelTokenPricing,
  type ResolvedVendorModel,
  type TokenCostCounts,
  calculateTokenCostMicros,
  canonicalizeReturnedModel,
  readJson,
  resolveVendorModel,
  servedModelMatchesRequested,
  unwrapJsonFence,
} from './http-common.js';
export {
  PROVIDER_KEY_FILE_ENV,
  type Environment,
  readOpenRouterKey,
  readProviderKeyFile,
} from './key-file.js';
export {
  LLAMACPP_DEFAULT_BASE_URL,
  LLAMACPP_DEFAULT_MODEL,
  type LlamaCppEndpointPolicy,
  type LlamaCppOptions,
  llamaCppProvider,
  resolveAndVerifyLlamaCppHost,
  validateLlamaCppEndpointUrl,
  verifyLlamaCppResolvedHost,
} from './llamacpp.js';
export {
  OLLAMA_DEFAULT_BASE_URL,
  OLLAMA_DEFAULT_MODEL,
  type OllamaEndpointPolicy,
  type OllamaOptions,
  ollamaProvider,
  resolveAndVerifyOllamaHost,
  validateOllamaEndpointUrl,
  verifyOllamaResolvedHost,
} from './ollama.js';
export {
  OPENAI_API,
  type OpenAiOptions,
  openAiBaseUrl,
  openAiPricingFor,
  openAiProvider,
} from './openai.js';
export {
  OPENROUTER_API,
  type OpenRouterOptions,
  maxPriceField,
  openRouterBaseUrl,
  openRouterProvider,
} from './openrouter.js';
export {
  type RedactedMessages,
  redactModelMessages,
  redactSourceForAudit,
  scrubKeyShapes,
} from './redact.js';
export {
  MODEL_PROVIDER_METADATA,
  type CreateModelProviderOptions,
  type DispatchModelCallOptions,
  type ModelProviderMetadata,
  createModelProvider,
  dispatchModelCall,
} from './router.js';
export {
  ANTHROPIC_KEY_SHAPE,
  GEMINI_KEY_SHAPE,
  LLAMACPP_KEY_SHAPE,
  LLAMACPP_NO_AUTH_SENTINEL,
  MODEL_KEY_ENCRYPTION_KEY_ENV,
  OLLAMA_KEY_SHAPE,
  OLLAMA_NO_AUTH_SENTINEL,
  OPENAI_KEY_SHAPE,
  OPENROUTER_KEY_SHAPE,
  PROVIDER_KEY_SHAPES,
  SECRET_BOX_IV_BYTES,
  SECRET_BOX_KEY_BYTES,
  SECRET_BOX_TAG_BYTES,
  SECRET_BOX_VERSION,
  type EncryptedModelProviderSecret,
  type SealedModelProviderSecret,
  type SealedOpaqueSecret,
  alertSinkSecretAad,
  fingerprintOpaqueSecret,
  fingerprintOpenRouterKey,
  fingerprintProviderKey,
  hasModelKeyEncryptionKey,
  isValidOpenRouterKey,
  isValidProviderKey,
  maskOpaqueSecret,
  maskOpenRouterKey,
  maskProviderKey,
  openModelProviderSecret,
  openOpaqueSecret,
  parseModelKeyEncryptionKey,
  readModelKeyEncryptionKey,
  sealModelProviderSecret,
  sealOpaqueSecret,
} from './secret-box.js';
