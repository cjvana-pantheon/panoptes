// Native SARIF 2.1.0 emitter for Panoptes Agent Guard reports.
// Emits valid SARIF 2.1.0 compatible with GitHub Code Scanning and Panoptes's own SARIF intake.

import { createHash } from 'node:crypto';
import {
  AGENT_GUARD_RULES,
  type AgentGuardFinding,
  type AgentGuardReport,
  type AgentGuardRuleId,
  type AgentGuardSeverity,
} from './types.js';

export const AGENT_GUARD_SARIF_SCHEMA = 'https://json.schemastore.org/sarif-2.1.0.json';
export const AGENT_GUARD_SARIF_VERSION = '2.1.0';
export const AGENT_GUARD_TOOL_NAME = 'Panoptes Agent Guard';
export const AGENT_GUARD_TOOL_VERSION = '1.0.0';
export const AGENT_GUARD_TOOL_INFO_URI =
  'https://github.com/eventools-io/panoptes/blob/main/docs/agent-supply-chain-scanner.md';

type SarifLevel = 'error' | 'warning' | 'note' | 'none';

const SARIF_LEVEL: Readonly<Record<AgentGuardSeverity, SarifLevel>> = Object.freeze({
  critical: 'error',
  high: 'error',
  medium: 'warning',
  low: 'note',
  info: 'note',
});

const SARIF_SECURITY_SCORE: Readonly<Record<AgentGuardSeverity, string>> = Object.freeze({
  critical: '9.5',
  high: '8.0',
  medium: '5.5',
  low: '2.5',
  info: '0.0',
});

export interface SarifRuleDescriptor {
  id: string;
  name: string;
  shortDescription: { text: string };
  fullDescription: { text: string };
  help: { text: string };
  defaultConfiguration: { level: SarifLevel };
  properties: {
    'security-severity': string;
    tags: string[];
    cwe: string;
    owaspLlm: string;
    mitreAtlas: string;
    category: string;
  };
}

export interface SarifResult {
  ruleId: string;
  ruleIndex: number;
  level: SarifLevel;
  message: { text: string };
  locations: {
    physicalLocation: {
      artifactLocation: { uri: string };
      region: {
        startLine: number;
        startColumn: number;
        endLine?: number;
      };
    };
  }[];
  partialFingerprints: {
    primaryLocationLineHash: string;
  };
  properties: {
    severity: AgentGuardSeverity;
    'security-severity': string;
    category: string;
    cwe: string;
    owaspLlm: string;
    mitreAtlas: string;
    anchor: string;
    evidence: AgentGuardFinding['evidence'];
  };
}

export interface SarifLog {
  $schema: string;
  version: '2.1.0';
  runs: {
    tool: {
      driver: {
        name: string;
        version: string;
        informationUri: string;
        rules: SarifRuleDescriptor[];
      };
    };
    invocations: {
      executionSuccessful: boolean;
      properties: {
        filesScanned: number;
        filesDiscovered: number;
        symlinksSkipped: number;
        truncated: boolean;
        mcpServersAudited: number;
        mcpToolsFingerprinted: number;
        baselineCompared: boolean;
      };
    }[];
    results: SarifResult[];
  }[];
}

function stableResultFingerprint(finding: AgentGuardFinding): string {
  return createHash('sha256')
    .update(JSON.stringify([finding.ruleId, finding.path, finding.anchor]))
    .digest('hex');
}

export interface AgentGuardSarifOptions {
  /** Include every rule in the driver catalog even when zero findings fired (default: false, triggered rules only). */
  includeAllRules?: boolean;
}

/**
 * Converts an `AgentGuardReport` into a valid SARIF 2.1.0 document ready for GitHub Code
 * Scanning upload or Panoptes SARIF intake (`reports.import`).
 */
export function agentGuardToSarif(
  report: AgentGuardReport,
  options: AgentGuardSarifOptions = {}
): SarifLog {
  const ruleIdSet = new Set<AgentGuardRuleId>();
  if (options.includeAllRules === true) {
    for (const id of Object.keys(AGENT_GUARD_RULES) as AgentGuardRuleId[]) {
      ruleIdSet.add(id);
    }
  }
  for (const finding of report.findings) {
    ruleIdSet.add(finding.ruleId);
  }
  const orderedRuleIds = [...ruleIdSet].sort();
  const ruleIndexById = new Map<string, number>(orderedRuleIds.map((id, idx) => [id, idx]));

  const rules: SarifRuleDescriptor[] = orderedRuleIds.map((id) => {
    const def = AGENT_GUARD_RULES[id];
    const score = SARIF_SECURITY_SCORE[def.defaultSeverity];
    return {
      id: def.id,
      name: def.name,
      shortDescription: { text: def.shortDescription },
      fullDescription: { text: def.fullDescription },
      help: { text: def.remediation },
      defaultConfiguration: { level: SARIF_LEVEL[def.defaultSeverity] },
      properties: {
        'security-severity': score,
        tags: [
          'security',
          'panoptes',
          'agent-guard',
          def.category,
          def.cwe,
          `OWASP-${def.owaspLlm}`,
          def.mitreAtlas,
        ],
        cwe: def.cwe,
        owaspLlm: def.owaspLlm,
        mitreAtlas: def.mitreAtlas,
        category: def.category,
      },
    };
  });

  const results: SarifResult[] = report.findings.map((finding) => {
    const score = SARIF_SECURITY_SCORE[finding.severity];
    const region: { startLine: number; startColumn: number; endLine?: number } = {
      startLine: Math.max(1, finding.line),
      startColumn: Math.max(1, finding.column),
      ...(finding.endLine !== undefined && finding.endLine > finding.line
        ? { endLine: finding.endLine }
        : {}),
    };
    return {
      ruleId: finding.ruleId,
      ruleIndex: ruleIndexById.get(finding.ruleId) ?? 0,
      level: SARIF_LEVEL[finding.severity],
      message: { text: `${finding.title}. ${finding.description}` },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: finding.path },
            region,
          },
        },
      ],
      partialFingerprints: {
        primaryLocationLineHash: stableResultFingerprint(finding),
      },
      properties: {
        severity: finding.severity,
        'security-severity': score,
        category: finding.category,
        cwe: finding.cwe,
        owaspLlm: finding.owaspLlm,
        mitreAtlas: finding.mitreAtlas,
        anchor: finding.anchor,
        evidence: finding.evidence,
      },
    };
  });

  return {
    $schema: AGENT_GUARD_SARIF_SCHEMA,
    version: AGENT_GUARD_SARIF_VERSION,
    runs: [
      {
        tool: {
          driver: {
            name: AGENT_GUARD_TOOL_NAME,
            version: AGENT_GUARD_TOOL_VERSION,
            informationUri: AGENT_GUARD_TOOL_INFO_URI,
            rules,
          },
        },
        invocations: [
          {
            executionSuccessful: true,
            properties: {
              filesScanned: report.stats.filesScanned,
              filesDiscovered: report.stats.filesDiscovered,
              symlinksSkipped: report.stats.symlinksSkipped,
              truncated: report.stats.truncated,
              mcpServersAudited: report.stats.mcpServersAudited,
              mcpToolsFingerprinted: report.stats.mcpToolsFingerprinted,
              baselineCompared: report.stats.baselineCompared,
            },
          },
        ],
        results,
      },
    ],
  };
}
