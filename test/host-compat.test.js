import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import test from 'node:test';
import * as plugin from '../src/index.js';
import { fixture } from './support/mcp-fixture.js';

// CI installs each supported host in its own directory, never a user's profile.
test('supported DSH host loads, signs in, persists credentials and reconnects', {
  skip: !process.env.DSH_TEST_HOST,
}, async () => {
  const require = createRequire(join(resolve(process.env.DSH_TEST_HOST), 'package.json'));
  const load = name => import(pathToFileURL(require.resolve(name)).href);
  const { Context } = await load('@deepseek-ai/cordis');
  const { default: Tools } = await load('@deepseek-ai/dsh-tools');
  const { default: Credentials } = await load('@deepseek-ai/dsh-credentials-local');
  const { version } = require('@deepseek-ai/dsh-tools/package.json');
  const manifest = JSON.parse(await readFile(new URL('../package.json', import.meta.url)));
  assert.equal(manifest.dsh.compatibility.dshReleases[version], 'compatible');
  const directory = await mkdtemp(join(tmpdir(), 'dsh-oauth-host-'));
  const service = await fixture();
  let ctx;
  const start = async () => {
    ctx = new Context();
    // No model or system prompt is needed to inspect registered plugin tools.
    ctx.provide('systemPrompt', { tools: () => () => {} });
    await ctx.plugin(Tools).await();
    await ctx.plugin(Credentials, { path: join(directory, 'credentials.yaml'), watch: false }).await();
    await ctx.plugin(plugin, { serverName: 'host', url: service.base + '/mcp',
      scope: 'mcp', allowInsecureLoopback: true }).await();
    return ctx.get('tools');
  };
  const call = (tools, name, args = {}) => tools.get('mcp__host__' + name).execute(args, {
    signal: new AbortController().signal,
  });
  try {
    let tools = await start();
    assert.equal((await call(tools, 'oauth_status')).status, 'sign_in_required');
    const login = await call(tools, 'oauth_login');
    const response = await fetch(login.authorizationUrl, { redirect: 'manual' });
    await fetch(response.headers.get('location'));
    for (let i = 0; i < 100 && !tools.get('mcp__host__echo'); i++) {
      await new Promise(resolve => setTimeout(resolve, 5));
    }
    assert.equal((await call(tools, 'echo', { text: 'real host' })).content[0].text, 'real host');
    await ctx.fiber.dispose();
    tools = await start();
    assert.equal((await call(tools, 'oauth_status')).status, 'connected');
    assert.equal((await call(tools, 'echo', { text: 'cold reconnect' })).content[0].text, 'cold reconnect');
    await call(tools, 'oauth_logout');
    assert.equal((await call(tools, 'oauth_status')).status, 'signed_out');
    assert.equal(tools.get('mcp__host__echo'), undefined);
    assert.deepEqual(await ctx.get('credentials').listRecords(), []);
    assert.equal(service.writes, 0);
  } finally {
    await ctx?.fiber.dispose();
    await service.close();
    await rm(directory, { recursive: true, force: true });
  }
});
