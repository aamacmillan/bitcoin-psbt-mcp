import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import dns from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { createServer } from '../src/server.js';
import { examplePsbt } from './helpers.js';

const TOOLS = [
  'decode_psbt',
  'summarize_psbt',
  'signing_status',
  'explain_scripts',
  'validate_psbt',
] as const;

const FIXTURES = [
  'p2wsh-2of3-partial',
  'p2wpkh-change',
  'high-fee',
  'sighash-none',
  'p2tr-keypath',
] as const;

const CASES = TOOLS.flatMap((tool) => FIXTURES.map((fixture) => ({ tool, fixture })));

function rejectNetworkCall(): never {
  throw new Error('Unexpected outbound network call');
}

function installNetworkGuards() {
  return [
    vi.spyOn(globalThis, 'fetch').mockImplementation(rejectNetworkCall),
    vi.spyOn(http, 'request').mockImplementation(rejectNetworkCall),
    vi.spyOn(http, 'get').mockImplementation(rejectNetworkCall),
    vi.spyOn(https, 'request').mockImplementation(rejectNetworkCall),
    vi.spyOn(https, 'get').mockImplementation(rejectNetworkCall),
    vi.spyOn(net, 'connect').mockImplementation(rejectNetworkCall),
    vi.spyOn(net, 'createConnection').mockImplementation(rejectNetworkCall),
    vi.spyOn(tls, 'connect').mockImplementation(rejectNetworkCall),
    vi.spyOn(dns, 'lookup').mockImplementation(rejectNetworkCall),
  ];
}

function textContentOf(result: unknown): string {
  const content = (result as { content?: { type: string; text?: string }[] }).content ?? [];
  return content
    .flatMap((block) =>
      block.type === 'text' && typeof block.text === 'string' ? [block.text] : [],
    )
    .join('\n');
}

describe('no outbound network access', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it.each(CASES)('$tool makes no network calls for $fixture', async ({ tool, fixture }) => {
    const guards = installNetworkGuards();
    const server = createServer();
    const client = new Client({ name: 'no-network-tests', version: '1.0.0' });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();

    await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);

    try {
      const args =
        tool === 'signing_status'
          ? { psbt: examplePsbt(fixture) }
          : { psbt: examplePsbt(fixture), network: 'regtest' };
      const result = await client.callTool({ name: tool, arguments: args });

      expect(result.isError).not.toBe(true);
      expect(textContentOf(result).trim().length).toBeGreaterThan(0);

      for (const guard of guards) {
        expect(guard).not.toHaveBeenCalled();
      }
    } finally {
      await client.close();
      await server.close();
    }
  });
});
