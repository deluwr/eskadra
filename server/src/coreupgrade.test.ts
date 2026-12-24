import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { openDb, setSetting } from './db.js';
import { Sealer } from './lib/crypto.js';
import { Ctx } from './ctx.js';
import { Ops, renderHash } from './ops.js';
import { kitVersion, readKitFile } from './nodekit.js';

function fixture() {
  const db = openDb(fs.mkdtempSync(path.join(os.tmpdir(), 'esk-cu-')));
  const ctx = new Ctx(db, new Sealer(Buffer.alloc(32, 5)));
  db.prepare(`INSERT INTO servers (id, name, host, role, key_pub, key_priv_sealed, sudo_mode, host_key_fp, cores) VALUES ('nl', 'nl-1', '203.0.113.7', 'exit', 'k', 'x', 'restricted', 'fp', '{"xray":{"version":"26.11.9"}}')`).run();
  db.prepare(`INSERT INTO templates (id, name, core, protocol, port, sni, node_ids) VALUES ('t1', 'rv', 'xray', 'vless-reality', 8443, '["sni.example"]', '["nl"]')`).run();
  db.prepare(`INSERT INTO inbounds (id, template_id, server_id, kind, port, proto, state, private_key_sealed, public_key, short_id) VALUES ('ib1', 't1', 'nl', 'direct', 8443, 'tcp', 'active', ?, 'PUB', 'aa11')`).run(ctx.seal('PRIV'));
  const calls: string[] = [];
  const n = {
    op: async (a: (string | number)[]) => {
      calls.push(String(a[0]));
      return { code: 0, stdout: a[0] === 'version' ? kitVersion() : a[0] === 'core-status' ? 'tcp *:8443 ' : 'ok', stderr: '' };
    },
    must: async (a: (string | number)[]) => (await n.op(a)).stdout,
    stage: async () => 'sha',
  };
  (ctx as unknown as { onNode: unknown }).onNode = async (_s: unknown, fn: (s: unknown) => Promise<unknown>) => fn(n);
  return { db, ctx, calls, ops: new Ops(ctx) };
}

test('обновление ядра: устаревший конфиг узла сначала переприменяется, свежий — нет', async (t) => {
  t.mock.method(globalThis, 'fetch', async () => new Response(JSON.stringify({
    tag_name: 'v26.12.22', prerelease: false, draft: false, published_at: '2026-12-22T00:00:00Z',
    assets: [{ name: 'Xray-linux-64.zip', digest: 'sha256:' + 'a'.repeat(64), browser_download_url: 'https://example.test/x' }],
  }), { status: 200 }));
  const f = fixture();
  setSetting(f.db, 'applied.nl', 'отпечаток прежней версии панели');
  assert.equal(await f.ops.upgradeCore(f.ctx.server('nl'), 'xray', '26.12.22', () => undefined), '26.12.22');
  const seq = f.calls.filter((c) => c === 'core-apply' || c === 'core-install');
  assert.deepEqual(seq, ['core-apply', 'core-install']);

  const g = fixture();
  setSetting(g.db, 'applied.nl', renderHash(g.ops.vpn, g.ctx.server('nl')));
  await g.ops.upgradeCore(g.ctx.server('nl'), 'xray', '26.12.22', () => undefined);
  assert.ok(!g.calls.includes('core-apply'), 'лишнего перезапуска нет');
});

test('fleet-core: отказ новой версии от конфига показывает причину', () => {
  const src = readKitFile('sbin/fleet-core').replace(/\r/g, '');
  const fn = src.slice(src.indexOf('TEST_ERR=""\n'), src.indexOf('\nrestart_ok()'));
  const script = `set -euo pipefail
d="$(mktemp -d)"; trap 'rm -rf "$d"' EXIT
cfg_of() { echo "$d/c.json"; }
exe_of() { echo "$d/xray-$2"; }
echo '{}' > "$d/c.json"
printf '#!/bin/sh\\necho banner\\necho "Failed to start: vnext removed"\\nexit 23\\n' > "$d/xray-new"
printf '#!/bin/sh\\nexit 0\\n' > "$d/xray-old"
chmod +x "$d"/xray-*
${fn}
test_cfg xray new && echo accepted || echo "err=$TEST_ERR"
test_cfg xray old && echo "ok=$TEST_ERR"
`;
  assert.equal(execFileSync('bash', ['-c', script], { encoding: 'utf8' }), 'err=Failed to start: vnext removed\nok=\n');
});
