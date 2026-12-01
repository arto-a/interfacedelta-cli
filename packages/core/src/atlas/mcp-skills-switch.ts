import { atlasBuildEnvironment } from './build-environment';
/** Default off; server-only, including snapshot-local build overrides. */
export const mcpSkillsRecordEnabled = () =>
  atlasBuildEnvironment().INTERFACEDELTA_MCP_SKILLS_RECORD === '1';
