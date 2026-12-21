export {
  extractRoutes,
  normalizeRoutePath,
  joinRoutePaths,
  blankJsCode,
  isTestFilePath,
  type RouteFramework,
  type HttpMethod,
  type SourceFile,
  type ExtractedRoute,
  type ExtractRoutesOptions,
} from './extract-routes.js';

export { extractPolyglotRoutes } from './extract-polyglot.js';

export {
  extractProxyRules,
  isProxyConfigPath,
  type ProxyKind,
  type ProxyMatchKind,
  type ProxyAction,
  type ExtractedProxyRule,
} from './extract-proxy.js';

export {
  AUTH_PARITY_RULE_IDS,
  analyzeAuthParityMatrix,
  computeNamespacePrefix,
  isInherentlyPublicRoute,
  workspaceRootOf,
  type AuthParityRuleId,
  type AuthParitySeverity,
  type PeerEvidence,
  type PrefixCoverageStat,
  type AuthParityFinding,
  type MatrixAnalysisOptions,
  type MatrixAnalysisResult,
} from './matrix.js';

export {
  AUTH_PARITY_VERSION,
  SARIF_SCHEMA_URI,
  SARIF_VERSION,
  scanAuthParity,
  scanAuthParityFiles,
  authParityToSarif,
  renderAuthParityMarkdown,
  isAuthParityCandidatePath,
  type AuthParityOptions,
  type ScanAuthParityOptions,
  type AuthParitySummary,
  type AuthParityReport,
  type SarifLog,
  type SarifResult,
  type SarifRuleDescriptor,
  type SarifRelatedLocation,
} from './scan.js';
