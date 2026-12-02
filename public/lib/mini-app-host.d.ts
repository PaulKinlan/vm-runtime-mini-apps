export const UNKERNEL_VERSION: string;
export const WORKSPACE_ROOT: string;
export const ALLOWED_VM_COMMANDS: readonly string[];
export const MAX_FILE_BYTES: number;
export const MAX_APP_HTML_BYTES: number;
export const MAX_ARGS: number;
export const MAX_ARG_LENGTH: number;

export const DEFAULT_METRICS_CSV: string;
export const DEFAULT_TODO_MD: string;
export const DEFAULT_APP_LOG: string;

export interface BlueprintApp {
  readonly slug: string;
  readonly title: string;
  readonly summary: string;
  readonly promptHint: string;
  readonly html: string;
}

export const BLUEPRINT_APPS: readonly BlueprintApp[];
export const HOSTILE_PROBE_APP: {
  readonly slug: string;
  readonly title: string;
  readonly summary: string;
  readonly html: string;
};

export function validateAppSlug(rawSlug: string): {
  ok: boolean;
  slug?: string;
  code?: string;
  reason?: string;
};

export function normalizeWorkspacePath(
  rawPath: string,
  options?: { allowRoot?: boolean }
): {
  ok: boolean;
  workspacePath?: string;
  relativePath?: string;
  code?: string;
  reason?: string;
};

export function validateVmExecRequest(
  command: string,
  rawArgs?: unknown
): {
  ok: boolean;
  command?: string;
  args?: string[];
  code?: string;
  reason?: string;
};

export function createInitialWorkspaceTree(): Record<string, unknown>;

export function matchPromptToBlueprint(promptText: string): {
  slug: string;
  title: string;
  html: string;
  matchedBlueprint: string;
};

export function extractHtmlFromLlmOutput(rawText: string): {
  ok: boolean;
  html?: string;
  reason?: string;
};

export function createLaunchAppCommand(
  workspaceFs: {
    readText(path: string): string;
    writeFile(path: string, content: string): void;
    list(path?: string): string[];
    exists(path: string): boolean;
  },
  onLaunch?: (event: {
    slug: string;
    title: string;
    path: string;
    bytes: number;
    html: string;
    source: string;
  }) => void
): (ctx: {
  args: readonly string[];
  stdin: ReadableStream<Uint8Array>;
}) => Promise<string>;

export interface MiniAppToolDescriptor {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
}

export interface MiniAppAuditEntry {
  time: string;
  appId: string;
  op: string;
  target: string;
  decision: "ALLOW" | "DENY";
  detail: string;
}

export function createMiniAppHostBroker(opts: {
  port: MessagePort;
  appId: string;
  vmClient: {
    readFile(workspacePath: string): Promise<{ path: string; content: string; bytes: number }>;
    writeFile(workspacePath: string, content: string): Promise<{ path: string; bytes: number }>;
    listFiles(workspaceDir: string): Promise<{ dir: string; entries: string[] }>;
    exec(
      command: string,
      args: string[]
    ): Promise<{ stdout: string; stderr: string; exitCode: number; durationMs: number }>;
  };
  onMounted?: (info: { appId: string; origin: string }) => void;
  onToolRegister?: (tool: MiniAppToolDescriptor) => void;
  onVoiceMessage?: (text: string) => void;
  onAudit?: (entry: MiniAppAuditEntry) => void;
}): {
  getRegisteredTools(): MiniAppToolDescriptor[];
  invokeTool(
    name: string,
    args?: Record<string, unknown>,
    timeoutMs?: number
  ): Promise<unknown>;
  dispose(): void;
};
