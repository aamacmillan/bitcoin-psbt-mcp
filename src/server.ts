import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { VERSION } from './constants.js';
import {
  decodePsbt,
  explainScripts,
  signingStatus,
  summarizePsbt,
  validatePsbt,
} from './psbt/analyze.js';
import { messageFrom } from './psbt/error.js';
import { NETWORK_NAMES, type NetworkName } from './psbt/network.js';

const networkSchema = z.enum(NETWORK_NAMES).describe('Bitcoin network used to encode addresses.');

const psbtSchema = z.string().min(1).describe('PSBT encoded as base64 or hex.');

const readOnly = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
} as const;

function toolText(value: unknown) {
  return {
    content: [{ type: 'text' as const, text: JSON.stringify(value, null, 2) }],
  };
}

function toolError(error: unknown) {
  return {
    isError: true as const,
    content: [{ type: 'text' as const, text: messageFrom(error) }],
  };
}

function run(fn: () => unknown) {
  try {
    return toolText(fn());
  } catch (error) {
    return toolError(error);
  }
}

function networkOrDefault(value: NetworkName | undefined): NetworkName {
  return value ?? 'mainnet';
}

const INSTRUCTIONS = [
  'bitcoin-psbt-mcp decodes and checks a Bitcoin PSBT before a person signs it.',
  'It is read-only and offline. It never asks for private keys or seeds, never signs, and never broadcasts.',
  'Findings are advisory. The signing device remains the source of truth.',
  'Use the review-psbt prompt, or call decode_psbt, summarize_psbt, signing_status, explain_scripts, and validate_psbt in that order.',
].join(' ');

export function createServer(): McpServer {
  const server = new McpServer(
    { name: 'bitcoin-psbt-mcp', version: VERSION },
    { instructions: INSTRUCTIONS },
  );

  server.registerTool(
    'decode_psbt',
    {
      title: 'Decode PSBT',
      description:
        'Decode a Bitcoin PSBT (base64 or hex) into version, global fields, inputs, and outputs. Addresses use the requested network, defaulting to mainnet. Read-only.',
      inputSchema: {
        psbt: psbtSchema,
        network: networkSchema.optional().describe('Address network. Defaults to mainnet.'),
      },
      annotations: readOnly,
    },
    async ({ psbt, network }) => run(() => decodePsbt(psbt, networkOrDefault(network))),
  );

  server.registerTool(
    'summarize_psbt',
    {
      title: 'Summarize PSBT',
      description:
        'Summarise input and output totals, the fee, an estimated fee rate in sat/vB, likely change outputs, and a short plain-language summary. The fee rate is an estimate unless the PSBT is already finalized.',
      inputSchema: {
        psbt: psbtSchema,
        network: networkSchema,
      },
      annotations: readOnly,
    },
    async ({ psbt, network }) => run(() => summarizePsbt(psbt, network)),
  );

  server.registerTool(
    'signing_status',
    {
      title: 'PSBT signing status',
      description:
        'Report signatures present and required for each input, where the script makes that determinable, and whether the PSBT is finalizable. Does not verify signatures cryptographically.',
      inputSchema: { psbt: psbtSchema },
      annotations: readOnly,
    },
    async ({ psbt }) => run(() => signingStatus(psbt)),
  );

  server.registerTool(
    'explain_scripts',
    {
      title: 'Explain PSBT scripts',
      description:
        'Classify each input and output script (P2PKH, P2SH-P2WPKH, P2WPKH, P2WSH, P2TR key path, P2TR script path) and disassemble redeem scripts, witness scripts, and tapscript leaves.',
      inputSchema: {
        psbt: psbtSchema,
        network: networkSchema.optional().describe('Address network. Defaults to mainnet.'),
      },
      annotations: readOnly,
    },
    async ({ psbt, network }) => run(() => explainScripts(psbt, networkOrDefault(network))),
  );

  server.registerTool(
    'validate_psbt',
    {
      title: 'Validate PSBT',
      description:
        'List sanity-check findings with severity info, warning, or error. Checks missing UTXOs, high fee rate (default 500 sat/vB), high fee share (default 5 percent of inputs), network mismatches, non-default sighash types, dust outputs, and mixed or unknown script types.',
      inputSchema: {
        psbt: psbtSchema,
        network: networkSchema,
        maxFeeRateSatVb: z
          .number()
          .positive()
          .optional()
          .describe('Warn when the estimated fee rate is above this many sat/vB. Default 500.'),
        maxFeePercent: z
          .number()
          .positive()
          .max(100)
          .optional()
          .describe('Warn when the fee is above this percent of total input value. Default 5.'),
      },
      annotations: readOnly,
    },
    async ({ psbt, network, maxFeeRateSatVb, maxFeePercent }) =>
      run(() =>
        validatePsbt(psbt, {
          network,
          ...(maxFeeRateSatVb !== undefined ? { maxFeeRateSatVb } : {}),
          ...(maxFeePercent !== undefined ? { maxFeePercent } : {}),
        }),
      ),
  );

  server.registerPrompt(
    'review-psbt',
    {
      title: 'Review a PSBT before signing',
      description:
        'Guide a review of a Bitcoin PSBT before a person signs it. Call the read-only tools in order and present the findings. Remind the person to verify the transaction on the signing device.',
      argsSchema: {
        psbt: z.string().describe('PSBT encoded as base64 or hex.'),
        network: networkSchema
          .optional()
          .describe('Network the signer intends to use. Defaults to mainnet.'),
      },
    },
    ({ psbt, network }) => {
      const selected = network ?? 'mainnet';
      return {
        messages: [
          {
            role: 'user' as const,
            content: {
              type: 'text' as const,
              text: [
                'You are reviewing a Bitcoin PSBT before a person signs it.',
                'Do not sign, do not broadcast, and do not ask for private keys or a seed.',
                'Use only this PSBT and the bitcoin-psbt-mcp tools.',
                '',
                `Network: ${selected}`,
                'PSBT:',
                psbt,
                '',
                'Call the tools in this order:',
                '1. decode_psbt with the PSBT and the network.',
                '2. summarize_psbt with the PSBT and the network.',
                '3. signing_status with the PSBT.',
                '4. explain_scripts with the PSBT and the network.',
                '5. validate_psbt with the PSBT and the network.',
                '',
                'Then tell the person, in plain language:',
                '- which inputs are spent and which outputs are created, with amounts and addresses',
                '- the fee and the fee rate, and that the fee rate is an estimate unless the PSBT is finalized',
                '- which output looks like change, and that change detection is a heuristic',
                '- how many signatures are present and whether the PSBT can be finalized',
                '- every validate_psbt finding, keeping its severity',
                '',
                'End with this reminder: Verify every output address, amount, and the fee on the signing device before you sign. This review is advisory. The signing device remains the source of truth. This tool does not sign or broadcast.',
              ].join('\n'),
            },
          },
        ],
      };
    },
  );

  return server;
}
