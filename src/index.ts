#!/usr/bin/env node
/**
 * Entry point. Default: stdio. `--http` (or MCP_TRANSPORT=http): Streamable HTTP on 127.0.0.1:$PORT (default 3000), path /mcp, stateless.
 */
import http from 'node:http';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { createServer } from './server.js';

const MAX_BODY = 5_000_000;

async function main(): Promise<void> {
    const useHttp = process.argv.includes('--http') || process.env.MCP_TRANSPORT === 'http';
    if (!useHttp) {
        await createServer().connect(new StdioServerTransport());
        return;
    }
    const port = Number(process.env.PORT ?? 3000);
    const host = process.env.HOST ?? '127.0.0.1';
    http.createServer(async (req, res) => {
        if (!req.url?.startsWith('/mcp')) {
            res.writeHead(404).end();
            return;
        }
        if (req.method !== 'POST') {
            res.writeHead(405, { Allow: 'POST' }).end();
            return;
        }
        let size = 0;
        const chunks: Buffer[] = [];
        for await (const c of req) {
            size += (c as Buffer).length;
            if (size > MAX_BODY) {
                res.writeHead(413).end();
                return;
            }
            chunks.push(c as Buffer);
        }
        let body: unknown;
        try {
            body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        } catch {
            res.writeHead(400).end();
            return;
        }
        const server = createServer();
        const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
        res.on('close', () => {
            void transport.close();
            void server.close();
        });
        await server.connect(transport);
        await transport.handleRequest(req, res, body);
    }).listen(port, host, () => console.error(`fairquery-agent-trust MCP listening on http://${host}:${port}/mcp`));
}

main().catch((err) => {
    console.error('fairquery-agent-trust MCP server failed to start:', err instanceof Error ? err.message : err);
    process.exit(1);
});
