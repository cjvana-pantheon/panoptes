-- Append-only migration: add llama.cpp (llama-server) as a first-class local/self-hosted
-- LLM provider across model_provider_secrets, model_settings, and model_calls.

alter table model_provider_secrets
  drop constraint model_provider_secrets_provider_check,
  add constraint model_provider_secrets_provider_check check (
    provider in ('openrouter', 'anthropic', 'openai', 'gemini', 'ollama', 'llamacpp')
  );

alter table model_settings
  drop constraint model_settings_active_provider_check,
  add constraint model_settings_active_provider_check check (
    active_provider in ('openrouter', 'anthropic', 'openai', 'gemini', 'ollama', 'llamacpp')
  );

alter table model_calls
  drop constraint model_calls_provider_check,
  add constraint model_calls_provider_check check (
    provider in ('openrouter', 'anthropic', 'openai', 'gemini', 'ollama', 'llamacpp')
  );
