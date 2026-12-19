// Unified Wave 2C barrel combining CTEM blast-radius/crown-jewel scoring,
// MITRE ATT&CK detection coverage, defensive STRIDE threat modeling, and
// OWASP LLM/MCP guardrail auditing for Stage 2 registry wiring.

export * from './ctem.js';
export * from './threat-model.js';

import { ctemCapabilities } from './ctem.js';
import { threatModelCapabilities } from './threat-model.js';

export const ctemThreatCapabilities = [...ctemCapabilities, ...threatModelCapabilities] as const;
