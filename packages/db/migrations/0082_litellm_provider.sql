-- Append-only migration: add LiteLLM / OpenAI-compatible AI gateway as a first-class
-- LLM provider across model_provider_secrets, model_settings, and model_calls.

alter table model_provider_secrets
  drop constraint model_provider_secrets_provider_check,
  add constraint model_provider_secrets_provider_check check (
    provider in ('openrouter', 'anthropic', 'openai', 'gemini', 'ollama', 'llamacpp', 'litellm')
  );

alter table model_settings
  drop constraint model_settings_active_provider_check,
  add constraint model_settings_active_provider_check check (
    active_provider in ('openrouter', 'anthropic', 'openai', 'gemini', 'ollama', 'llamacpp', 'litellm')
  );

alter table model_calls
  drop constraint model_calls_provider_check,
  add constraint model_calls_provider_check check (
    provider in ('openrouter', 'anthropic', 'openai', 'gemini', 'ollama', 'llamacpp', 'litellm')
  );

-- The resolved gateway address the stored key and the retention attestation were saved for.
-- endpoint_url stays null while the address comes from the environment, so an attestation is
-- compared with this column and stops applying when the environment moves to another gateway.
alter table model_provider_secrets
  add column bound_endpoint_url text check (
    bound_endpoint_url is null
    or (bound_endpoint_url ~ '^https?://[^\s]+$' and length(bound_endpoint_url) <= 500)
  );

alter table security_searches
  drop constraint security_searches_fallback_reason_check,
  add constraint security_searches_fallback_reason_check check (
    fallback_reason in (
      'switched_off', 'zdr_not_enforced', 'key_missing', 'profile_held', 'budget_exceeded',
      'per_call_cap', 'provider_error', 'invalid_output'
    )
  );
