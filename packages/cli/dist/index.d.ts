export type ChangeClassification =
  'breaking' | 'non_breaking' | 'informational' | 'indeterminate';
export type CanonicalPassport = Record<string, unknown> & {
  schemaVersion: string;
  fingerprints: {
    passport: { value: string; projectionVersion: string; complete: boolean };
  };
};
export type TargetScope =
  | {
      scopeVersion: 'target-scope-v1';
      origin: string;
      explicitMcpEndpoint: string | null;
    }
  | {
      scopeVersion: 'target-scope-v2';
      origin: string;
      explicitMcpEndpoint: string | null;
      monitoredPage: string;
    };
export type ChangeEvent = {
  semanticId: string;
  code: string;
  classification: ChangeClassification;
  entityKind: string;
  entityId: string;
  path: string;
  reasonCode: string;
  before: unknown;
  after: unknown;
};
export type ChangeCounts = {
  breaking: number;
  nonBreaking: number;
  informational: number;
  indeterminate: number;
};
export type PassportComparison = {
  state: 'baseline' | 'unchanged' | 'changed' | 'incompatible_version';
  ruleVersion: string;
  previousFingerprint: string | null;
  currentFingerprint: string;
  changes: ChangeEvent[];
  counts: ChangeCounts;
  highestClassification: ChangeClassification | 'none';
  changeSetFingerprint: {
    algorithm: 'sha256';
    canonicalization: string;
    projectionVersion: string;
    value: string;
  };
};
export type BaselineArtifact = {
  formatVersion: 'interfacedelta-baseline-v2';
  generatedAt: string;
  cliVersion: string;
  targetScope: TargetScope;
  /** Origin and path the CLI inspected; never a query or fragment. */
  inspectionUrl: string;
  /** Whether a named bearer credential was sent to the MCP endpoint. */
  authenticated: boolean;
  passport: CanonicalPassport;
  fingerprint: { algorithm: 'sha256'; value: string };
};
/** A change classification, or `metadata`: publisher text such as tool descriptions. */
export type FailSelector = ChangeClassification | 'metadata';
export type OnError = 'fail' | 'warn';
export type CheckResult = {
  formatVersion: 'interfacedelta-check-v2';
  targetScope: TargetScope;
  inspectionUrl: string;
  previousFingerprint: string;
  currentFingerprint: string;
  comparison: PassportComparison;
  /** True when the check was signed in with a bearer token, like its baseline. */
  authenticated: boolean;
  /** Names of the capabilities and endpoints the changes touch, by entityId. */
  subjects: Record<string, Subject>;
  /** One decision per change, in `comparison.changes` order. */
  decisions: Decision[];
  /** Present when a likely-uses scan ran: hints, never proof of use. */
  likelyUses?: LikelyUsesReport;
  /** Acceptances that expired or no longer match. */
  notes: string[];
  policy: {
    version: 'ci-policy-v2';
    rulesVersion: 'decision-rules-v1';
    failOn: FailSelector[];
    /** `failed` when any decision blocks. */
    result: 'passed' | 'failed';
  };
};
export type GuardAction = 'block' | 'warn' | 'allow';
export type Domain = 'product' | 'security_compliance' | 'finance';
export type Attention = 'review_first' | 'review' | 'for_the_record';
export type Rule = {
  id: string;
  when: {
    dependency?: string[];
    classification?: string[];
    code?: string[];
    domain?: Domain[];
    name?: string[];
  };
  then: GuardAction;
  owner?: string;
  note?: string;
};
export type Acceptance = {
  dependency: string;
  change: string;
  reason: string;
  expires: string;
  by?: string;
};
export type Guard = {
  dependency?: string;
  owner?: string;
  rules?: readonly Rule[];
  accepted?: readonly Acceptance[];
  now?: () => Date;
};
export type Subject = {
  kind: string;
  name: string;
  /** The endpoint the bearer token was sent to: its access changes describe the signed-in view. */
  signedIn?: true;
};
export type Decision = {
  change: string;
  action: GuardAction;
  source: 'acceptance' | 'rule' | 'policy';
  rule?: string;
  owner?: string;
  note?: string;
  accepted?: { reason: string; expires: string; by?: string };
  card: { attention: Attention; domains: Domain[]; step: string };
};
export type AcceptInput = {
  dependency: string;
  change: string;
  reason: string;
  expires: string | number;
  by?: string;
};
/** `skipped`: a fork pull request had no secret for a bound token; never fails. */
export type ErrorKind =
  'configuration' | 'credentials' | 'skipped' | 'inspection' | 'internal';
export type DependencyEntry = {
  name: string;
  url: string;
  mcpEndpoint: string | null;
  baseline: string;
  owner?: string;
};
export type DependencyOutcome = DependencyEntry &
  (
    | { status: 'checked'; result: CheckResult }
    | { status: 'error'; error: { kind: ErrorKind; message: string } }
  );
export type CheckSetResult = {
  formatVersion: 'interfacedelta-check-set-v1';
  policy: { version: 'ci-policy-v2'; failOn: FailSelector[]; onError: OnError };
  result: 'passed' | 'failed' | 'error';
  /** 0 pass, 1 policy failure, 2 configuration error, 3 inspection error. */
  exitCode: 0 | 1 | 2 | 3;
  counts: ChangeCounts & {
    dependencies: number;
    failed: number;
    errored: number;
    skipped: number;
    blocked: number;
    warned: number;
    accepted: number;
  };
  dependencies: DependencyOutcome[];
};
export type DependenciesFile = {
  path: string;
  failOn?: string;
  onError?: string;
  owner?: string;
  dependencies: DependencyEntry[];
  rules: Rule[];
  accepted: Acceptance[];
};
export type BaselineSetOutcome = DependencyEntry & {
  status: 'written' | 'kept' | 'error';
  kind?: ErrorKind;
  message?: string;
};
export type SarifEntry = {
  name?: string;
  baselineUri: string;
  result?: CheckResult;
  error?: string;
};
export type Inspector = (
  url: string,
  mcpEndpoint?: string,
  monitoredPage?: string | null,
  /** Sent as a bearer token to `mcpEndpoint` only. */
  bearerToken?: string,
) => Promise<CanonicalPassport>;
export const CLI_VERSION: '0.8.1';
export const BASELINE_FORMAT_VERSION: 'interfacedelta-baseline-v2';
export const INSPECTION_FORMAT_VERSION: 'interfacedelta-inspection-v2';
export const CHECK_FORMAT_VERSION: 'interfacedelta-check-v2';
export const CHECK_SET_FORMAT_VERSION: 'interfacedelta-check-set-v1';
export const CHECK_ERROR_FORMAT_VERSION: 'interfacedelta-check-error-v1';
export const DEPENDENCIES_FORMAT_VERSION: 'interfacedelta-dependencies-v1';
export const CI_POLICY_VERSION: 'ci-policy-v2';
export const DEFAULT_DEPENDENCIES_PATH: string;
export const MAX_DEPENDENCIES: number;
export class ConfigurationError extends Error {
  readonly exitCode: 2;
}
export class InspectionError extends Error {
  readonly exitCode: 3;
}
/** A bound credential is missing, refused, unused or redirected; always fails. */
export class CredentialError extends Error {
  readonly exitCode: 2;
}
/** A pull request from a fork has no secrets; the target is skipped. */
export class CredentialUnavailableError extends Error {
  readonly exitCode: 2;
}
export function exitCodeFor(error: unknown): number;
export function localInspector(
  url: string,
  mcpEndpoint?: string,
  monitoredPage?: string | null,
  bearerToken?: string,
): Promise<CanonicalPassport>;
/** A bearer token allowed for MCP endpoints on one origin. */
export type TokenBinding = {
  origin: string;
  /** Set when the binding names an exact endpoint URL. */
  endpoint?: string;
  variable: string;
};
export const TOKEN_VARIABLE_PREFIX: 'INTERFACEDELTA_TOKEN_';
export const TOKEN_MIN_LENGTH: number;
/** Parses `<https-origin>=INTERFACEDELTA_TOKEN_<NAME>` invocation bindings. */
export function parseTokenBindings(values: readonly string[]): TokenBinding[];
/** True in a GitHub Actions pull request run without secrets: a fork, a deleted fork, or Dependabot. */
export function isForkPullRequest(
  env?: Record<string, string | undefined>,
): boolean;
/** The binding that applies to an explicit MCP endpoint: exact first, then origin. */
export function bindingFor(
  bindings: readonly TokenBinding[],
  mcpEndpoint: string | null | undefined,
): TokenBinding | undefined;
/** Throws a ConfigurationError for any binding no endpoint uses. */
export function assertBindingsUsed(
  bindings: readonly TokenBinding[],
  mcpEndpoints: readonly (string | null | undefined)[],
): void;
/** The bearer token bound to an explicit MCP endpoint's origin, if any. */
export function credentialFor(
  bindings: readonly TokenBinding[],
  mcpEndpoint: string | null | undefined,
  env?: Record<string, string | undefined>,
): string | undefined;
/** Throws a CredentialError unless the token was sent to its endpoint and not refused. */
export function assertCredentialAccepted(
  report: unknown,
  endpointHref: string,
  sent: boolean,
  redirectedTo?: string,
): void;
/** Replaces every registered credential value with `***`. */
export function redact(text: string): string;
/** Registers a credential value so `redact` hides it from all later output. */
export function registerSecret(value: string): void;

/** `interfacedelta watch` (Pro and Team): the hosted service's default origin. */
export const DEFAULT_API_URL: 'https://interfacedelta.com';
export type WatchOptions = {
  dependencies: string;
  repository?: string;
  ref?: string;
  force: boolean;
  off: boolean;
};
export type WatchEnvironment = {
  env: Record<string, string | undefined>;
  fetch: typeof fetch;
  /** Runs git with arguments, no shell; returns the exit status and stdout. */
  git: (args: string[]) => { status: number | null; stdout: string };
  now?: () => Date;
};
export type WatchOutcome =
  | {
      status: 'synced';
      repository: string;
      ref: string;
      commitSha: string;
      syncVersion: string;
      monitors: number;
      dependencies: number;
    }
  | {
      status: 'skipped';
      repository: string;
      ref: string;
      commitSha: string;
      storedCommitSha: string;
      reason: 'behind' | 'diverged';
    }
  | { status: 'unwatched'; repository: string; ref: string };
export const defaultGit: WatchEnvironment['git'];
/** Syncs the dependencies file, or stops watching it with `off`. */
export function runWatch(
  options: WatchOptions,
  environment: WatchEnvironment,
): Promise<WatchOutcome>;
export function formatWatch(outcome: WatchOutcome): string;
/** Error kinds that on-error: warn reports without failing the run. */
export function downgradable(kind: ErrorKind): boolean;
export function resolveTarget(
  url: string,
  mcpEndpoint?: string,
): {
  targetScope: TargetScope;
  inspectionUrl: string;
  monitoredPage: string | null;
};
export function inspectForDistribution(
  url: string,
  mcpEndpoint?: string,
  inspector?: Inspector,
  bearerToken?: string,
): Promise<{
  formatVersion: 'interfacedelta-inspection-v2';
  targetScope: TargetScope;
  inspectionUrl: string;
  authenticated: boolean;
  passport: CanonicalPassport;
}>;
export function createBaseline(
  url: string,
  mcpEndpoint?: string,
  inspector?: Inspector,
  now?: () => Date,
  bearerToken?: string,
): Promise<BaselineArtifact>;
export function validateBaseline(input: unknown): BaselineArtifact;
/** True when any request in a discovery report got an HTTP response. */
export function reportAnswered(report: unknown): boolean;
export function parseFailOn(value?: string): FailSelector[];
export function parseOnError(value?: string): OnError;
export function changeMatches(
  change: ChangeEvent,
  failOn: FailSelector[],
): boolean;
export function applyPolicy(
  comparison: PassportComparison,
  failOn: FailSelector[],
): CheckResult['policy'];
export function checkBaseline(
  url: string,
  baseline: unknown,
  options?: {
    mcpEndpoint?: string;
    failOn?: string;
    inspector?: Inspector;
    bearerToken?: string;
    guard?: Guard;
  },
): Promise<CheckResult>;
export function loadDependencies(
  path?: string,
  now?: Date,
): Promise<DependenciesFile>;
/** The rules, acceptances and owner that apply to one dependency. */
export function guardFor(
  file: Pick<DependenciesFile, 'owner' | 'rules' | 'accepted'>,
  entry: DependencyEntry,
  now?: () => Date,
): Guard;
/** Records one accepted change in the dependencies file. */
export function acceptChange(
  path: string,
  input: AcceptInput,
  now?: Date,
): Promise<Acceptance>;
export const MAX_RULES: number;
export const MAX_ACCEPTANCES: number;
export const MAX_ACCEPTANCE_DAYS: number;
export const DECISION_RULES_VERSION: 'decision-rules-v1';
export const GUARD_ACTIONS: readonly GuardAction[];
export const DOMAINS: readonly Domain[];
/** Every compatibility change code a rule may name. */
export const KNOWN_CODES: ReadonlySet<string>;
/** Names for the capabilities and endpoints the changes touch. */
export function subjectsFor(
  passports: readonly CanonicalPassport[],
  changes: readonly ChangeEvent[],
): Record<string, Subject>;
/** `*` matches any run of characters; linear time. */
export function wildcardMatch(pattern: string, text: string): boolean;
export function ruleMatches(
  rule: Rule,
  change: ChangeEvent,
  domains: readonly Domain[],
  subject: Subject | undefined,
  dependency: string | undefined,
): boolean;
/** One decision per change: acceptance, then first matching rule, then fail-on policy. */
export function decide(
  changes: readonly ChangeEvent[],
  subjects: Readonly<Record<string, Subject>>,
  failOn: FailSelector[],
  comparisonState: string,
  guard?: Guard,
): { decisions: Decision[]; notes: string[] };
/** `mcp.tool create_pull_request`, or the entity id when no name is known. */
export function subjectLabel(result: CheckResult, change: ChangeEvent): string;
export function baselinePathFor(
  file: DependenciesFile,
  entry: DependencyEntry,
): string;
export function checkDependencies(
  file: DependenciesFile,
  options?: {
    failOn?: string;
    onError?: string;
    inspector?: Inspector;
    tokens?: readonly TokenBinding[];
    now?: () => Date;
  },
): Promise<CheckSetResult>;
/** Totals and the run's exit code for a set of outcomes. */
export function summarizeOutcomes(
  dependencies: DependencyOutcome[],
  failOn: FailSelector[],
  onError: OnError,
): CheckSetResult;
export function errorKind(error: unknown): ErrorKind;
export function errorMessage(error: unknown): string;
export function writeDependencyBaselines(
  file: DependenciesFile,
  options?: {
    force?: boolean;
    inspector?: Inspector;
    now?: () => Date;
    tokens?: readonly TokenBinding[];
    only?: readonly string[];
  },
): Promise<BaselineSetOutcome[]>;
/** SARIF 2.1.0 log for GitHub code scanning. */
export function toSarif(entries: SarifEntry[]): Record<string, unknown>;
export const SARIF_RESULT_LIMIT: number;
export function sanitizeGithub(value: unknown, maxLength?: number): string;
export function sanitizeTerminal(value: unknown, maxLength?: number): string;
export function machineJson(value: unknown): string;
/** Reads a JSON file; unreadable or invalid files are ConfigurationErrors. */
export function readJsonFile(path: string, label?: string): Promise<unknown>;
/** Writes through a temporary file and rename; refuses an existing file unless `force`. */
export function writeAtomic(
  path: string,
  contents: string,
  force?: boolean,
  root?: string,
): Promise<void>;
export function formatInspection(passport: CanonicalPassport): string;
export function formatCheck(result: CheckResult): string;
export function formatCheckSet(result: CheckSetResult): string;
export function formatBaselineSet(outcomes: BaselineSetOutcome[]): string;
/** Deterministic plain-text explanation of a change, or undefined when the evidence cannot name it. Unsanitized. */
export function changeExplanation(
  change: ChangeEvent,
  result?: CheckResult,
): string | undefined;
/** Publisher-declared facts in a Passport (MCP Apps UI, OpenAPI payment, HTTP 402), never exercised. Unsanitized. */
export function declaredFacts(passport: unknown): string[];
/** Maximum changes listed by the human-readable check output. */
export const CHECK_CHANGE_LIMIT: number;

export const ALLOWLIST_FORMAT_VERSION: 'interfacedelta-allowlist-v1';

/** Same path as DEFAULT_DEPENDENCIES_PATH, kept local to avoid I/O imports. */
export const DEFAULT_POLICY_SOURCE: '.interfacedelta/dependencies.json';

/** Project config files agent-check searches inside a directory, in order. */
export const PROJECT_CONFIG_FILES: readonly [
  '.mcp.json',
  '.cursor/mcp.json',
  '.vscode/mcp.json',
  '.vscode/settings.json',
];

/** One server in an MCP client config: a remote HTTP(S) URL or a stdio command. */
export type AgentConfigServer =
  | { kind: 'remote'; name: string; url: string; config: string }
  | { kind: 'stdio'; name: string; command: string; config: string };

export type AgentConfigOptions = {
  /** File or directory; a directory is searched for PROJECT_CONFIG_FILES. */
  path?: string;
  /** Force exactly one config file, whatever its name. */
  config?: string;
  /** Also read the user's Claude Desktop, Cursor and VS Code configs. */
  includeUserConfigs?: boolean;
};

/** User-home config paths per platform; read only when includeUserConfigs is set. */
export function userConfigPaths(
  platform: NodeJS.Platform,
  home: string,
): string[];

/** Parses one config by content: mcpServers, servers or mcp.servers. */
export function parseAgentConfig(
  path: string,
  contents: string,
): AgentConfigServer[];

/** Reads and dedupes the requested configs; the first definition wins. */
export function readAgentConfigs(
  options: AgentConfigOptions,
  defaults?: { home: string; platform: NodeJS.Platform },
): Promise<{ configs: string[]; servers: AgentConfigServer[] }>;

/** Conditions for agent-check --fail-on, backed by returned summary counts. */
export const AGENT_CHECK_FAIL_ON: readonly [
  'breaking',
  'changed',
  'stale',
  'payment',
  'money',
  'not_observed',
];
export type AgentFailCondition = (typeof AGENT_CHECK_FAIL_ON)[number];
export function parseAgentFailOn(value?: string): AgentFailCondition[];

export type ToolReport = {
  name: string;
  status:
    | 'observed'
    | 'not_observed'
    | 'removed'
    | 'requires_sign_in'
    | 'not_checked';
  changed: boolean;
  breakingSinceStart: boolean;
  stale: boolean;
  asksForPayment: boolean;
  declaredPaid: boolean;
  movesMoney: boolean;
  deletes: boolean;
  sendsMessages: boolean;
  /** The signed Record Check answer for this tool, complete and unmodified. */
  check?: unknown;
};

export type ServerReport = {
  name: string;
  config: string;
  kind: 'remote' | 'stdio';
  status: 'checked' | 'not_observed' | 'not_checkable' | 'not_checkable_local';
  /** Display URL without userinfo/query/fragment (remote), or command basename. */
  target: string;
  reason?: string;
  /** The recorded endpoint URL the tools were checked against. */
  recordedEndpoint?: string;
  firstObservedAt?: string;
  tools?: ToolReport[];
};

export type AgentCheckReport = {
  formatVersion: 'interfacedelta-agent-check-v1';
  cliVersion: string;
  configs: string[];
  sinceTime: string | null;
  sinceSource: '--since' | 'first-observed';
  transport: 'mcp-public' | 'rest';
  keylessLimit: {
    limit: number;
    checked: number;
    unchecked: number;
  } | null;
  summary: {
    checked: number;
    changedSinceStart: number;
    breakingSinceStart: number;
    notObserved: number;
    stale: number;
    movesMoneyOrDeletes: number;
    asksForPayment: number;
    declaredPaid?: number;
  };
  servers: ServerReport[];
  /** Every signed goal response, parsed and complete, in request order. */
  goalResponses: {
    transport: 'mcp-public' | 'rest';
    goal: unknown;
    quota?: unknown;
  }[];
};

export type AgentCheckOutcome = {
  report: AgentCheckReport;
  human: string;
  json: string;
  sarif: string;
  exitCode: number;
};

export type AgentCheckOptions = {
  path?: string;
  config?: string;
  includeUserConfigs?: boolean;
  since?: string;
  failOn?: string;
  apiUrl?: string;
};

/**
 * Reads an agent's MCP client config and reports, per configured tool, what
 * the stored InterfaceDelta record says. Never calls the configured servers.
 */
export function runAgentCheck(
  options: AgentCheckOptions,
  environment: { env: Record<string, string | undefined>; fetch: typeof fetch },
): Promise<AgentCheckOutcome>;

export function formatAgentCheck(report: AgentCheckReport): string;

/** SARIF 2.1.0 for the Action's agent-check mode: facts as results, never verdicts. */
export function agentCheckSarif(
  report: AgentCheckReport,
  limit?: number,
  repositoryRoot?: string,
): Record<string, unknown>;

/** A dependency to export: its dependencies-file fields plus its latest check. */
export type PolicyExportEntry = {
  name: string;
  url: string;
  /** MCP endpoint when the dependency speaks MCP; the URL allowlists use. */
  mcpEndpoint?: string | null;
  /** Wire protocol shown in the generic export; 'mcp' when an endpoint is set. */
  protocol?: string;
  /** Latest outcome from checkDependencies; absent when no check has run. */
  outcome?: DependencyOutcome;
};

export type PolicyExportOptions = {
  /** Defaults to passing. The legacy all spelling never admits a failed or unchecked URL. */
  include?: 'all' | 'passing';
  /** Path recorded as `generatedFrom`; defaults to the default dependencies path. */
  generatedFrom?: string;
};

export type AllowlistServer = {
  name: string;
  protocol: string;
  url: string;
  decision: 'allow' | 'review';
  reasons: string[];
};

export type AllowlistExclusion = {
  decision: 'review';
  name: string;
  url: string;
  reasons: string[];
};

/** InterfaceDelta's own documented allowlist format. */
export type GenericAllowlist = {
  format: typeof ALLOWLIST_FORMAT_VERSION;
  generatedFrom: string;
  servers: AllowlistServer[];
  excluded: AllowlistExclusion[];
};

/** One GitHub matcher; InterfaceDelta only emits the remote `serverUrl`. */
export type GitHubServerMatcher = { serverUrl: string };

export type GitHubAllowlistExport = {
  generatedFrom: string;
  /** Content for `copilot/managed-settings.json`, in GitHub's format. */
  managedSettings: { allowedMcpServers: GitHubServerMatcher[] };
  /** Dependencies left out of the allowlist, with the reasons. */
  excluded: AllowlistExclusion[];
};

export function toGenericAllowlist(
  entries: readonly PolicyExportEntry[],
  options?: PolicyExportOptions,
): GenericAllowlist;
export function toGitHubAllowlist(
  entries: readonly PolicyExportEntry[],
  options?: PolicyExportOptions,
): GitHubAllowlistExport;

/** One place a changed name appears in the scanned tree. Never line text. */
export type LikelyUse = {
  /** The search term that matched: a capability name or path segment. */
  term: string;
  /** Repository-relative path with forward slashes. */
  path: string;
  /** 1-based line number of the match. */
  line: number;
};
/** Likely uses for one change, by its semanticId. */
export type ChangeLikelyUses = { change: string; uses: LikelyUse[] };
export type LikelyUsesReport = {
  /** True when the scan stopped at its file or byte cap. */
  truncated: boolean;
  changes: ChangeLikelyUses[];
};
export type LikelyUsesLimits = {
  maxFiles: number;
  maxBytes: number;
  maxPerChange: number;
  maxTotal: number;
};
export const DEFAULT_LIKELY_USES_LIMITS: LikelyUsesLimits;
/** Case-sensitive whole-identifier match: no `[A-Za-z0-9_]` on either side. */
export function matchesWholeIdentifier(text: string, term: string): boolean;
/**
 * Searches `root` for likely uses of the names each blocked or warned change
 * touched; the returned array lines up with `results`. Hints only, and line
 * text never leaves the scanner.
 */
export function scanLikelyUses(
  root: string,
  results: readonly CheckResult[],
  limits?: Partial<LikelyUsesLimits>,
): Promise<(LikelyUsesReport | undefined)[]>;

export type SkillFileOptions = {
  include?: string[];
  limits?: Partial<LikelyUsesLimits>;
};
export type SkillFilesReport = {
  files: string[];
  filesRead: number;
  bytesRead: number;
  truncated: boolean;
};
export function skillFileMatcher(include?: string[]): (path: string) => boolean;
export function findSkillFiles(
  root?: string,
  options?: SkillFileOptions,
): Promise<SkillFilesReport>;
export function scanSkillFiles(
  root: string,
  options?: SkillFileOptions,
  visit?: (path: string, content: string) => void | boolean,
): Promise<SkillFilesReport>;
export type SkillsReason =
  | 'tool_changed_since'
  | 'breaking_change'
  | 'tool_removed'
  | 'input_not_recorded'
  | 'asks_for_payment'
  | 'not_observed';
export const SKILLS_REASONS: readonly SkillsReason[];
export type SkillMention = {
  path: string;
  line: number;
  term: string;
  tool: string;
  endpoint: string;
  why: SkillsReason[];
};
export type SkillsReport = {
  formatVersion: 'interfacedelta-skills-v1';
  truncated: boolean;
  filesRead: number;
  bytesRead: number;
  checked: { endpoint: string; tool: string; sinceTime: string }[];
  mentions: SkillMention[];
  /** Exact signed response JSON strings, in batch order. */
  signedAnswers: string[];
};
export type SkillsOptions = {
  dependencies?: string;
  skillsDir?: string;
  skillIncludes?: string[];
  mcpConfig?: string;
  since?: string;
  apiUrl?: string;
  failOn?: string;
  json?: boolean;
  sarif?: string;
};
export function skillsFailOn(value?: string): SkillsReason[];
export function skillConfigEndpoints(file: string): Promise<string[]>;
export function formatSkills(report: SkillsReport): string;
export function skillsToSarif(report: SkillsReport): Record<string, unknown>;
export function runSkills(
  args: SkillsOptions,
  env: { env: Record<string, string | undefined>; fetch: typeof fetch },
): Promise<{ report: SkillsReport; output: string; exitCode: number }>;

export type CitationMetadata = { checked?: string; label?: string };
export type ToolCitation = CitationMetadata & {
  kind?: 'mcp-tool';
  endpoint: string;
  tool: string;
  fingerprint: string;
  answer?: string;
};
export type FileCitation = CitationMetadata & {
  kind: 'file';
  path: string;
  sha256: string;
};
export type UrlCitation = CitationMetadata & {
  kind: 'url';
  uri: string;
  sha256: string;
};
export type GitCitation = CitationMetadata & {
  kind: 'git';
  repo: string;
  commit: string;
  path?: string;
};
export type SourceCitation = FileCitation | UrlCitation | GitCitation;
export type Citation = ToolCitation | SourceCitation;
export function isToolCitation(citation: Citation): citation is ToolCitation;
export type ParsedCitation = { line: number; start: number; end: number } & (
  { citation: Citation; error?: never } | { error: string; citation?: never }
);
export const CITATION_FINGERPRINT: RegExp;
export function citationFingerprint(value: unknown): string | undefined;
export function citationEndpoint(value: string): boolean;
export function citationPath(value: string): boolean;
export function citationUri(value: string): boolean;
export function citationIdentity(citation: Citation): string;
export function citationTarget(citation: Citation): string;
export function validCitation(value: Citation): boolean;
export function parseCitations(content: string): ParsedCitation[];
export function formatCitation(citation: Citation): string;
export function insertCitation(content: string, citation: Citation): string;
export function verifyCitationAnswer(
  input: unknown,
  publishedKeys: unknown,
): boolean;
export type CiteOptions = {
  endpoint?: string;
  tool?: string;
  fileSource?: string;
  url?: string;
  git?: string;
  file?: string;
  apiUrl?: string;
};
export function runCite(
  args: CiteOptions & { endpoint: string; tool: string },
  env: { env: Record<string, string | undefined>; fetch: typeof fetch },
  now?: Date,
): Promise<{ citation: ToolCitation; output: string }>;
export function runCite(
  args: CiteOptions,
  env: { env: Record<string, string | undefined>; fetch: typeof fetch },
  now?: Date,
): Promise<{ citation: Citation; output: string }>;
export const CITATION_STATUSES: readonly CitationStatus[];
export type CitationStatus =
  | 'current'
  | 'changed'
  | 'removed'
  | 'not_observed'
  | 'malformed'
  | 'signature_invalid'
  | 'missing'
  | 'unreachable'
  | 'not_checked';
export type CitationResult = {
  path: string;
  line: number;
  status: CitationStatus;
  citation?: Citation;
  currentSha256?: string;
  currentFingerprint?: string;
  changeClass?: string;
  changedAt?: string;
  signature?: 'valid' | 'invalid';
};
export type CitationsReport = {
  formatVersion: 'interfacedelta-citations-v1';
  truncated: boolean;
  filesRead: number;
  bytesRead: number;
  toolsChecked: number;
  citations: CitationResult[];
};
export type CitationsOptions = SkillFileOptions & {
  dir?: string;
  apiUrl?: string;
  fetch?: boolean;
  /** Explicit trusted published keys file, relative to the scan root. */
  keys?: string;
  json?: boolean;
  sarif?: string;
  failOn?: string;
};

export function citationsFailOn(value?: string): CitationStatus[];
export function formatCitations(report: CitationsReport): string;
export function citationsToSarif(
  report: CitationsReport,
): Record<string, unknown>;
export function runCitations(
  args: CitationsOptions,
  env: { env: Record<string, string | undefined>; fetch: typeof fetch },
): Promise<{ report: CitationsReport; output: string; exitCode: number }>;

/** Reject symlinks at every path component within a canonical boundary. */
export function assertNoSymlinkAncestors(
  root: string,
  destination: string,
  allowMissing?: boolean,
): Promise<string>;
/** Validate a directory, optionally contained within a workspace boundary. */
export function validateScanRoot(
  root: string,
  boundaryRoot?: string,
): Promise<string>;
