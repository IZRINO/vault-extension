import { expect, it } from 'vitest';
import { buildLockedAccountIndex, matchLockedAccounts } from './locked-account-index';

it('projects the account allowlist and matches without retaining raw URL data or other item fields', async () => {
  const source = {
    itemId: '056ea433-df5d-47fd-8156-781bc9e9c61b', title: 'Work account',
    username: 'person@example.test', requireReprompt: true, hasOtp: true,
    password: 'fixture-password', note: 'fixture-note', privateKey: 'fixture-private-key',
    totpUri: 'fixture-seed', recoveryCode: 'fixture-recovery-code',
    uris: [{ uri: 'https://login.example.test/access?session=fixture-url-secret', matchRule: 'exact' }],
  };
  const index = await buildLockedAccountIndex('sample-state', [source], { sites: {}, equivalentDomains: [] });
  const stored = JSON.stringify(index);
  for (const secret of ['password', 'note', 'privateKey', 'totpUri', 'recoveryCode', 'fixture-', '/access', 'login.example.test']) {
    expect(stored).not.toContain(secret);
  }
  const expected = [{ id: source.itemId, title: source.title, account: source.username, requireReprompt: true, hasOtp: true }];
  await expect(matchLockedAccounts(index, 'sample-state', new URL(source.uris[0]!.uri), 'otp')).resolves.toEqual(expected);
  await expect(matchLockedAccounts(index, 'sample-state', new URL('https://login.example.test/access'), 'login')).resolves.toEqual([]);
  await expect(matchLockedAccounts(index, 'changed-state', new URL(source.uris[0]!.uri), 'otp')).resolves.toBeNull();
});

it('honors website blocks, equivalent domains, URI exclusions and loopback boundaries', async () => {
  const source = {
    itemId: '43d38a7f-fc64-4252-8a9f-2cdf7f82f38d', title: 'Work', username: 'person',
    requireReprompt: false, hasOtp: false,
    uris: [{ uri: 'https://login.example.com', matchRule: 'base_domain' },
      { uri: 'https://accounts.example.net/separate?keyword=dont-keep', matchRule: 'never' },
      { uri: 'https://partner.example.org/authorize?flow=dont-keep', matchRule: 'starts_with' },
      { uri: '^https://unsafe[012]\\.invalid/dont-keep$', matchRule: 'regex' },
      { uri: 'http://127.0.0.1:3000/login', matchRule: 'base_domain' }],
  };
  const index = await buildLockedAccountIndex('sample-state', [source], {
    sites: { 'https://*.disable.example.com': { inlineDisabled: true, passkeyDisabled: false, saveDisabled: false } },
    equivalentDomains: [['example.com', 'example.net']],
  });
  expect(JSON.stringify(index)).not.toMatch(/dont-keep|disable|127\.0\.0\.1/);
  const match = (url: string, kind: 'login' | 'username' | 'otp' = 'login') =>
    matchLockedAccounts(index, 'sample-state', new URL(url), kind);
  expect(await match('https://accounts.example.net/ordinary', 'username')).toHaveLength(1);
  expect(await match('https://accounts.example.net/separate?keyword=other')).toEqual([]);
  expect(await match('https://accounts.example.net:9090/ordinary')).toEqual([]);
  expect(await match('https://disable.example.com/login')).toHaveLength(1);
  await expect(match('https://one.disable.example.com/login')).rejects.toThrow('此网站已停用填充。');
  expect(await match('https://one.disable.example.com:9090/login')).toEqual([]);
  expect(await match('https://partner.example.org/authorize?flow=dont-keep&new=1')).toHaveLength(1);
  expect(await match('https://partner.example.org/authorize?flow=other')).toEqual([]);
  expect(await match('https://unsafe1.invalid/dont-keep')).toEqual([]);
  expect(await match('http://127.0.0.1:3000/other')).toHaveLength(1);
  expect(await match('http://127.0.0.1:3001/login')).toEqual([]);
  expect(await match('http://localhost:3000/login')).toEqual([]);
  expect(await match('http://127.0.0.1:3000/login', 'otp')).toEqual([]);
});

it('rejects a projection with altered account metadata or a malformed field', async () => {
  const source = {
    itemId: '43d38a7f-fc64-4252-8a9f-2cdf7f82f38d', title: 'Work', username: 'person',
    requireReprompt: false, hasOtp: false, uris: [{ uri: 'https://example.com', matchRule: 'host' }],
  };
  const index = (await buildLockedAccountIndex('sample-state', [source], { sites: {}, equivalentDomains: [] }))!;
  const target = new URL('https://example.com/');
  const reordered = { ...index, accounts: index.accounts.map(row =>
    Object.fromEntries(Object.entries(row).sort(([left], [right]) => left.localeCompare(right)))) };
  await expect(matchLockedAccounts(reordered, 'sample-state', target, 'login')).resolves.toHaveLength(1);
  const changed = { ...index, accounts: [{ ...index.accounts[0]!, username: 'altered title' }] };
  await expect(matchLockedAccounts(changed, 'sample-state', target, 'login')).resolves.toBeNull();
  const malformed = { ...index, accounts: [{ ...index.accounts[0]!, uri: 'should never be present' }] };
  await expect(matchLockedAccounts(malformed, 'sample-state', target, 'login')).resolves.toBeNull();
});
