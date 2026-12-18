export class PsbtParseError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PsbtParseError';
  }
}

export function messageFrom(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}
