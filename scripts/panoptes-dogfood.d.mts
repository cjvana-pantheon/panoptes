export const CLI_VERSION: string;

export class DogfoodCliUsageError extends Error {
  exitCode: number;
  constructor(message: string);
}

export interface DogfoodCliWritable {
  write(chunk: string): unknown;
}

export interface DogfoodCliDeps {
  cwd?: string;
  stdout?: DogfoodCliWritable;
  stderr?: DogfoodCliWritable;
  now?: () => Date;
  stdinText?: string;
}

export function usageText(): string;
export function loadDogfoodEngine(): Promise<Record<string, unknown>>;
export function runDogfoodCli(argv?: string[], deps?: DogfoodCliDeps): Promise<number>;
