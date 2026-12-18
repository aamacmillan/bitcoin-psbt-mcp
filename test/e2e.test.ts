import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { describe, expect, it } from 'vitest';
import { examplePsbt } from './helpers.js';

describe('stdio server', () => {
  it('lists tools and summarizes a PSBT', async () => {
    const transport = new StdioClientTransport({
      command: 'node',
      args: ['dist/index.js'],
      stderr: 'pipe',
      cwd: new URL('..', import.meta.url).pathname,
    });
    const client = new Client({ name: 'bitcoin-psbt-mcp-e2e', version: '0.0.0' });
    await client.connect(transport);
    try {
      const tools = await client.listTools();
      expect(tools.tools.map((tool) => tool.name)).toContain('summarize_psbt');
      const result = (await client.callTool({
        name: 'summarize_psbt',
        arguments: { psbt: examplePsbt('p2wsh-2of3-partial'), network: 'regtest' },
      })) as { content?: { type: string; text?: string }[] };
      const text = result.content?.find((item) => item.type === 'text')?.text ?? '';
      expect(text).toContain('"feeSats": 10000');
    } finally {
      await client.close();
    }
  }, 20_000);
});
