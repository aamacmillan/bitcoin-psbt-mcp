import { readFileSync } from 'node:fs';

export function examplePsbt(name: string): string {
  return readFileSync(new URL(`../examples/psbts/${name}.psbt`, import.meta.url), 'utf8').trim();
}

export type VectorFile = {
  source: string;
  vectors: { valid: boolean; section?: string; name: string; base64: string }[];
};

export function loadVectors(name: string): VectorFile {
  const raw = readFileSync(new URL(`./fixtures/${name}.json`, import.meta.url), 'utf8');
  return JSON.parse(raw) as VectorFile;
}
