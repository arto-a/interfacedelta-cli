import { AsyncLocalStorage } from 'node:async_hooks';

export type AtlasBuildSwitches = {
  incremental?: boolean;
  classifyAll?: boolean;
  commerce: boolean;
  mcpEvents?: boolean;
  mcpSkills?: boolean;
  changeDetails?: boolean;
  linkPopularity?: boolean;
  commerceSources?: boolean;
  commerceDisplayEnabled: boolean;
  understanding: boolean;
  labels: boolean;
  declaredObserved: boolean;
};
const buildEnvironment = new AsyncLocalStorage<
  Record<string, string | undefined>
>();
/** Request-local overrides only. Never mutate the process or public switches. */
export const atlasBuildEnvironment = () =>
  buildEnvironment.getStore() ?? process.env;
export function withAtlasBuildSwitches<T>(
  switches: AtlasBuildSwitches,
  run: () => T,
): T {
  return buildEnvironment.run(
    {
      ...process.env,
      INTERFACEDELTA_ATLAS_CLASSIFY_ALL: switches.classifyAll ? '1' : '0',
      ...(switches.incremental === undefined
        ? {}
        : {
            INTERFACEDELTA_ATLAS_INCREMENTAL: switches.incremental ? '1' : '0',
          }),
      INTERFACEDELTA_ATLAS_CHANGE_DETAILS: switches.changeDetails ? '1' : '0',
      INTERFACEDELTA_MCP_EVENTS_ATLAS: switches.mcpEvents ? '1' : '0',
      INTERFACEDELTA_MCP_SKILLS_RECORD: switches.mcpSkills ? '1' : '0',
      INTERFACEDELTA_LINK_POPULARITY: switches.linkPopularity ? '1' : '0',
      INTERFACEDELTA_ATLAS_COMMERCE_SOURCES: switches.commerceSources
        ? '1'
        : '0',
      INTERFACEDELTA_COMMERCE_PASSPORT_ENABLED: String(
        switches.commerceDisplayEnabled,
      ),
      INTERFACEDELTA_COMMERCE_ATLAS_ENABLED: String(switches.commerce),
      INTERFACEDELTA_UNDERSTANDING_DISPLAY: switches.understanding ? '1' : '0',
      INTERFACEDELTA_CAPABILITY_LABELS: switches.labels ? '1' : '0',
      INTERFACEDELTA_DECLARED_OBSERVED_INDEX: switches.declaredObserved
        ? '1'
        : '0',
    },
    run,
  );
}
