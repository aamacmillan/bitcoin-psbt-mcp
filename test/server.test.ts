import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { describe, expect, it } from 'vitest';
import { createServer } from '../src/server.js';
import { examplePsbt } from './helpers.js';

async function withClient<T>(fn: (client: Client) => Promise<T>): Promise<T> {
  const server = createServer();
  const client = new Client({ name: 'bitcoin-psbt-mcp-test', version: '0.0.0' });
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await Promise.all([client.connect(clientTransport), server.connect(serverTransport)]);
  try {
    return await fn(client);
  } finally {
    await client.close();
    await server.close();
  }
}

function textOf(result: unknown): string {
  const content = (result as { content?: { type: string; text?: string }[] }).content;
  const text = content?.find((item) => item.type === 'text')?.text;
  if (!text) throw new Error('Tool result had no text content.');
  return text;
}

describe('MCP server', () => {
  it('lists the five tools and the review prompt', async () => {
    await withClient(async (client) => {
      const tools = await client.listTools();
      expect(tools.tools.map((tool) => tool.name).sort()).toEqual([
        'decode_psbt',
        'explain_scripts',
        'signing_status',
        'summarize_psbt',
        'validate_psbt',
      ]);
      expect(tools.tools.every((tool) => tool.annotations?.readOnlyHint === true)).toBe(true);
      const prompts = await client.listPrompts();
      expect(prompts.prompts.map((prompt) => prompt.name)).toEqual(['review-psbt']);
    });
  });

  it('calls every tool and returns a tool error for a bad PSBT', async () => {
    await withClient(async (client) => {
      const psbt = examplePsbt('p2wpkh-change');
      const decoded = await client.callTool({
        name: 'decode_psbt',
        arguments: { psbt, network: 'regtest' },
      });
      expect(textOf(decoded)).toContain('P2WPKH');
      const summary = await client.callTool({
        name: 'summarize_psbt',
        arguments: { psbt, network: 'regtest' },
      });
      expect(JSON.parse(textOf(summary)).feeSats).toBe(1_000);
      const status = await client.callTool({ name: 'signing_status', arguments: { psbt } });
      expect(JSON.parse(textOf(status)).finalizable).toBe(false);
      const explained = await client.callTool({
        name: 'explain_scripts',
        arguments: { psbt, network: 'regtest' },
      });
      expect(textOf(explained)).toContain('OP_0');
      const validated = await client.callTool({
        name: 'validate_psbt',
        arguments: { psbt, network: 'regtest', maxFeeRateSatVb: 500, maxFeePercent: 5 },
      });
      const findings = JSON.parse(textOf(validated)).findings as { code: string }[];
      expect(findings.map((finding) => finding.code)).toEqual(['segwit_witness_utxo_only']);
      const bad = await client.callTool({ name: 'decode_psbt', arguments: { psbt: 'nope' } });
      expect(bad.isError).toBe(true);
    });
  });

  it('builds the review prompt in tool order and ends with the device reminder', async () => {
    await withClient(async (client) => {
      const prompt = await client.getPrompt({
        name: 'review-psbt',
        arguments: { psbt: examplePsbt('p2wsh-2of3-partial'), network: 'regtest' },
      });
      const text = prompt.messages
        .map((message) => ('text' in message.content ? message.content.text : ''))
        .join('\n');
      const decodeAt = text.indexOf('decode_psbt');
      const summarizeAt = text.indexOf('summarize_psbt');
      const statusAt = text.indexOf('signing_status');
      const explainAt = text.indexOf('explain_scripts');
      const validateAt = text.indexOf('validate_psbt');
      expect(decodeAt).toBeLessThan(summarizeAt);
      expect(summarizeAt).toBeLessThan(statusAt);
      expect(statusAt).toBeLessThan(explainAt);
      expect(explainAt).toBeLessThan(validateAt);
      expect(text).toContain(
        'Verify every output address, amount, and the fee on the signing device',
      );
      expect(text).not.toContain('\u2014');
    });
  });
});
