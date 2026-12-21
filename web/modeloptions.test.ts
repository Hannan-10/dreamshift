import { test } from 'node:test';
import assert from 'node:assert/strict';
import { claudeOptions, claudeRun, codexOptions, currentValue, parseTraits, triggerDetail, validTraits, type OptionDescriptor } from './modeloptions.ts';

const ids = (o: OptionDescriptor[]) => o.map((d) => d.id);
const sel = (o: OptionDescriptor[], id: string) => {
  const d = o.find((x) => x.id === id);
  assert.ok(d && d.type === 'select', id);
  return d as Extract<OptionDescriptor, { type: 'select' }>;
};

test('claudeOptions: aliases, full ids, suffixes; unknown models have none', () => {
  assert.deepEqual(ids(claudeOptions('opus')), ['effort', 'fastMode', 'ultracode']);
  assert.deepEqual(claudeOptions('opus'), claudeOptions('claude-opus-5-5'));
  assert.deepEqual(claudeOptions(''), claudeOptions('opus'));
  assert.deepEqual(claudeOptions(undefined), claudeOptions('opus'));
  assert.deepEqual(ids(claudeOptions('claude-fable-5-2')), ['effort', 'fastMode', 'ultracode']);
  assert.deepEqual(ids(claudeOptions('claude-opus-5-6')), ['effort', 'fastMode', 'ultracode']);
  assert.deepEqual(ids(claudeOptions('fable')), ['effort', 'fastMode', 'ultracode']);
  assert.deepEqual(ids(claudeOptions('sonnet')), ['effort', 'ultracode']);
  assert.deepEqual(ids(claudeOptions('claude-opus-4-7[1m]')), ['effort', 'fastMode']);
  assert.deepEqual(ids(claudeOptions('claude-haiku-4-5-20251001')), ['thinking']);
  assert.deepEqual(ids(claudeOptions('claude-sonnet-4.6')), ['effort']);
  assert.deepEqual(claudeOptions('gpt-6'), []);
  assert.deepEqual(claudeOptions('claude-unknown-9'), []);
  // Defaults and the ultrathink choice per model.
  assert.equal(sel(claudeOptions('opus'), 'effort').options.find((o) => o.isDefault)?.id, 'medium');
  // Recommended (the default) is Medium for every Claude model that has it; `native` keeps the model's own.
  assert.equal(sel(claudeOptions('claude-opus-4-7'), 'effort').options.find((o) => o.isDefault)?.id, 'medium');
  assert.equal(sel(claudeOptions('claude-opus-4-7'), 'effort').native, 'xhigh');
  assert.equal(sel(claudeOptions('sonnet'), 'effort').options.find((o) => o.isDefault)?.id, 'medium');
  assert.deepEqual(sel(claudeOptions('opus'), 'effort').promptInjectedValues, ['ultrathink']);
  assert.equal(sel(claudeOptions('claude-opus-4-5'), 'effort').options.some((o) => o.id === 'ultrathink'), false);
});

test('codexOptions: reasoning levels and service tiers from model/list', () => {
  const o = codexOptions({
    supportedReasoningEfforts: [{ reasoningEffort: 'low', description: '' }, { reasoningEffort: 'medium', description: '' }, { reasoningEffort: 'xhigh', description: '' }],
    defaultReasoningEffort: 'low',
    serviceTiers: [{ id: 'fast', name: 'Fast', description: '' }, { id: 'default', name: 'Default', description: '' }],
    additionalSpeedTiers: ['fast', 'ultrafast'],
  });
  assert.deepEqual(ids(o), ['reasoningEffort', 'serviceTier']);
  const r = sel(o, 'reasoningEffort');
  assert.deepEqual(r.options.map((x) => x.label), ['Low', 'Medium', 'Extra High']);
  assert.equal(r.options.find((x) => x.isDefault)?.id, 'medium');
  assert.deepEqual(sel(o, 'serviceTier').options.map((x) => x.id), ['default', 'fast', 'ultrafast']);
  // Plain strings work too; nothing listed gives nothing.
  assert.deepEqual(sel(codexOptions({ supportedReasoningEfforts: ['high'], defaultReasoningEffort: 'high' }), 'reasoningEffort').options, [{ id: 'high', label: 'High', isDefault: true }]);
  assert.deepEqual(codexOptions({}), []);
  assert.deepEqual(codexOptions({ supportedReasoningEfforts: 'high', serviceTiers: [{ id: 'default' }] }), []);
});

test('currentValue: the pick when the model offers it, else its default', () => {
  const o = claudeOptions('opus');
  assert.equal(currentValue(sel(o, 'effort'), undefined), 'medium');
  assert.equal(currentValue(sel(o, 'effort'), { effort: 'max' }), 'max');
  assert.equal(currentValue(sel(o, 'effort'), { effort: 'huge' }), 'medium');
  const fast = o.find((d) => d.id === 'fastMode')!;
  assert.equal(currentValue(fast, undefined), false);
  assert.equal(currentValue(fast, { fastMode: true }), true);
  assert.equal(currentValue(fast, { fastMode: 'yes' }), false);
});

test('validTraits: only the picks this model offers', () => {
  assert.deepEqual(validTraits(claudeOptions('opus'), { effort: 'high', fastMode: true, ultracode: 'on', serviceTier: 'fast' }), { effort: 'high', fastMode: true });
  assert.deepEqual(validTraits(claudeOptions('sonnet'), { effort: 'high', fastMode: true }), { effort: 'high' });
  assert.deepEqual(validTraits([], { effort: 'high' }), {});
  assert.deepEqual(validTraits(claudeOptions('opus'), undefined), {});
});

test('triggerDetail: the words after the model name', () => {
  const o = claudeOptions('opus');
  assert.equal(triggerDetail(o, undefined), 'Medium');
  assert.equal(triggerDetail(o, { effort: 'high', fastMode: true }), 'High · Fast');
  assert.equal(triggerDetail(o, { effort: 'low', ultracode: true }), 'Ultracode');
  assert.equal(triggerDetail(o, { effort: 'ultrathink' }), 'Ultrathink');
  const c = codexOptions({ supportedReasoningEfforts: ['low', 'high'], defaultReasoningEffort: 'high', serviceTiers: [{ id: 'fast' }] });
  assert.equal(triggerDetail(c, undefined), 'High');
  assert.equal(triggerDetail(c, { serviceTier: 'fast', reasoningEffort: 'low' }), 'Low · Fast');
  assert.equal(triggerDetail([], { effort: 'high' }), '');
});

test('claudeRun: effort, settings flags and the ultrathink prefix', () => {
  assert.deepEqual(claudeRun('opus', undefined), { settings: {}, prefix: '' });
  assert.deepEqual(claudeRun('opus', { effort: 'high', fastMode: true }), { effort: 'high', settings: { fastMode: true }, prefix: '' });
  assert.deepEqual(claudeRun('opus', { effort: 'low', ultracode: true }), { effort: 'xhigh', settings: { ultracode: true }, prefix: '' });
  assert.deepEqual(claudeRun('opus', { effort: 'ultrathink' }), { settings: {}, prefix: 'ultrathink: ' });
  // No pick on a model whose own default is not Medium: Medium is sent (the recommended level).
  assert.deepEqual(claudeRun('sonnet', undefined), { defaultEffort: 'medium', settings: {}, prefix: '' });
  assert.deepEqual(claudeRun('claude-haiku-4-5', { thinking: true, effort: 'high' }), { settings: { alwaysThinkingEnabled: true }, prefix: '' });
  // Picks the model does not offer are dropped.
  assert.deepEqual(claudeRun('sonnet', { fastMode: true, effort: 'max' }), { effort: 'max', settings: {}, prefix: '' });
  assert.deepEqual(claudeRun('gpt-6', { effort: 'high' }), { settings: {}, prefix: '' });
});

test('parseTraits: a small plain object of strings and booleans', () => {
  assert.deepEqual(parseTraits({ effort: 'high', fastMode: false }), { effort: 'high', fastMode: false });
  assert.deepEqual(parseTraits({}), {});
  for (const bad of [null, undefined, 'high', 3, ['a'], { a: 1 }, { a: null }, { a: 'x'.repeat(41) }, { ['k'.repeat(41)]: true }, Object.fromEntries(Array.from({ length: 17 }, (_, i) => [`k${i}`, true]))]) assert.equal(parseTraits(bad), null, JSON.stringify(bad));
  assert.equal(parseTraits(new Date()), null);
});

// The cases the phones run too (ios ModelOptionsTests, android ModelOptionsTest): the web's rules must give the same.
test('modeloptions.cases.json: currentValue, validTraits, nextTraits, reasoningOf and triggerDetail as the phones run them', async () => {
  const { readFileSync } = await import('node:fs');
  const { nextTraits, reasoningOf } = await import('./modeloptions.ts');
  const c = JSON.parse(readFileSync(new URL('./modeloptions.cases.json', import.meta.url), 'utf8'));
  const set = (n: string): OptionDescriptor[] => c.sets[n];
  const t = (x: unknown) => (x ?? undefined) as Record<string, string | boolean> | undefined;
  assert.ok(c.current.length > 50);
  for (const x of c.current) assert.deepEqual(currentValue(set(x.set).find((d) => d.id === x.id)!, t(x.traits)), x.out, `${x.set} ${x.id}`);
  for (const x of c.valid) assert.deepEqual(validTraits(set(x.set), t(x.traits)), x.out);
  for (const x of c.next) assert.deepEqual(nextTraits(set(x.set), t(x.traits), x.id, x.value), x.out, `${x.set} ${x.id}=${x.value}`);
  for (const x of c.reasoning) assert.equal(reasoningOf(set(x.set))?.id ?? null, x.id);
  for (const x of c.detail) assert.equal(triggerDetail(set(x.set), t(x.traits)), x.out);
});
