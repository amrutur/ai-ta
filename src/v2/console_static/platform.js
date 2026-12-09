// Platform administration (console step 2): institutions, admins, LMS
// connections, models, limits and usage. Platform admins only; the API
// enforces that too.
import { api } from './api.js';
import { badge, h } from './dom.js';
import { actionButton, field, fmt, splitList, statusLine, table, tabs } from './ui.js';

const TABS = [
  ['orgs', 'Institutions'],
  ['admins', 'Admins'],
  ['lti', 'LMS connections'],
  ['models', 'Models'],
  ['limits', 'Limits'],
  ['usage', 'Usage'],
];

export async function platformPage(ctx, tab = 'orgs') {
  const view = VIEWS[tab];
  const label = (TABS.find(([k]) => k === tab) || [])[1];
  if (!ctx.me.platform_admin || !view) return null;      // the caller shows "not found"
  ctx.setCrumbs([['Platform', '/console/platform'], [label, null]]);
  return [
    h('h1', {}, 'Platform administration'),
    tabs(TABS.map(([k, l]) => [l, `/console/platform/${k}`, k === tab])),
    ...[await view(ctx)].flat(),
  ];
}

const STATUS_BADGE = {
  pending: () => badge('Pending', 'pending'),
  active: () => badge('Active', 'ok'),
  suspended: () => badge('Suspended', 'bad'),
  disabled: () => badge('Disabled', 'bad'),
};

function thisMonth() {
  const d = new Date();
  return `${d.getUTCFullYear()}-${String(d.getUTCMonth() + 1).padStart(2, '0')}`;
}

// ------------------------------------------------------------------ institutions

async function orgsView(ctx) {
  const [{ orgs }, usage, settings] = await Promise.all([
    api('/platform/orgs'), api('/platform/usage'), api('/platform/settings')]);
  const used = Object.fromEntries(usage.orgs.map((u) => [u.org_id, u.total_tokens]));
  const defaultQuota = settings.default_quota.override ?? settings.default_quota.file_default;
  const status = statusLine();
  const pending = orgs.filter((o) => o.status === 'pending');

  const DONE = { Approve: 'approved', Reactivate: 'reactivated', Suspend: 'suspended' };
  const setStatus = (o, value, verb) => actionButton(verb, async () => {
    await api(`/platform/orgs/${encodeURIComponent(o.org_id)}`, { method: 'PATCH', body: { status: value } });
    ctx.refresh(`${o.name}: ${DONE[verb]}.`);
  }, { confirm: `${verb} ${o.name}?`, kind: value === 'suspended' ? 'danger' : 'primary', status });

  const actions = (o) => h('div', { class: 'actions' },
    o.status !== 'active' && setStatus(o, 'active', o.status === 'pending' ? 'Approve' : 'Reactivate'),
    o.status === 'active' && setStatus(o, 'suspended', 'Suspend'),
    h('button', { type: 'button', onclick: (e) => editOrg(e.target, o, ctx, status) }, 'Edit'));

  const quotaCell = (o) => {
    const q = o.quota && o.quota.monthly_tokens;
    return q === null || q === undefined
      ? h('span', { class: 'muted' }, defaultQuota == null ? 'Unlimited (default)' : `${fmt.int(defaultQuota)} (default)`)
      : fmt.int(q);
  };

  return [
    status,
    pending.length
      ? h('div', { class: 'notice' }, h('strong', {}, `${pending.length} waiting for approval: `),
        pending.map((o) => o.name).join(', '))
      : null,
    table([
      { label: 'Institution', cell: (o) => [h('div', { class: 'strong' }, o.name), h('div', { class: 'muted small' }, o.org_id)] },
      { label: 'Status', cell: (o) => STATUS_BADGE[o.status]?.() || o.status },
      { label: 'Plan', cell: (o) => o.plan || '—' },
      { label: 'Monthly quota (tokens)', cell: quotaCell, cls: 'num' },
      { label: 'Used this month', cell: (o) => fmt.int(used[o.org_id] || 0), cls: 'num' },
      { label: 'Requested by', cell: (o) => [o.created_by || '—', h('div', { class: 'muted small' }, fmt.date(o.created_at))] },
      { label: '', cell: actions },
    ], [...pending, ...orgs.filter((o) => o.status !== 'pending')], {
      empty: 'No institution has asked to join yet. An institution asks from its console home page.',
      rowAttrs: (o) => ({ 'data-org': o.org_id }),
    }),
  ];
}

function editOrg(button, o, ctx, status) {
  const row = button.closest('tr');
  if (row.nextElementSibling?.classList.contains('editor')) return row.nextElementSibling.querySelector('input')?.focus();
  const name = field('Name', { value: o.name, required: true });
  const plan = field('Plan', { value: o.plan || '' }, 'A label for billing, such as "default" or "pilot".');
  const quota = field('Monthly token quota', {
    type: 'number', min: 0, step: 1000, value: o.quota?.monthly_tokens ?? '',
  }, 'Leave empty to use the platform default.');
  const close = () => editor.remove();
  const editor = h('tr', { class: 'editor' }, h('td', { colspan: row.children.length },
    h('form', { class: 'grid-form', onsubmit: (e) => e.preventDefault() },
      name.el, plan.el, quota.el,
      h('div', { class: 'actions' },
        actionButton('Save', async () => {
          const q = quota.input.value.trim();
          await api(`/platform/orgs/${encodeURIComponent(o.org_id)}`, {
            method: 'PATCH',
            body: { name: name.input.value.trim(), plan: plan.input.value.trim() || 'default',
                    quota: { monthly_tokens: q === '' ? null : Number(q) } },
          });
          ctx.refresh(`${name.input.value.trim()}: saved.`);
        }, { kind: 'primary', status }),
        h('button', { type: 'button', onclick: close }, 'Cancel')))));
  row.after(editor);
  name.input.focus();
}

// ------------------------------------------------------------------ admins

async function adminsView(ctx) {
  const { admins } = await api('/platform/admins');
  const status = statusLine();
  const email = field('Email', { type: 'email', required: true, placeholder: 'name@example.org', autocomplete: 'off' });
  const grant = async () => {
    const e = email.input.value.trim();
    if (!email.input.checkValidity() || !e) throw new Error('Enter a valid e-mail address.');
    await api('/platform/admins', { method: 'POST', body: { email: e, grant: true } });
    ctx.refresh(`${e} is now a platform admin.`);
  };
  return [
    h('p', { class: 'muted' }, 'Platform admins run this AI-TA service: they approve institutions, connect LMSs and choose models.'),
    status,
    table([
      { label: 'Admin', cell: (a) => [h('div', { class: 'strong' }, a.name || a.email), a.name && h('div', { class: 'muted small' }, a.email)] },
      { label: 'How', cell: (a) => (a.source === 'deployment' ? 'Set in the deployment (ADMIN_EMAIL)' : 'Granted here') },
      { label: 'Last seen', cell: (a) => fmt.date(a.last_seen) },
      { label: '', cell: (a) => (a.source === 'granted' && a.email !== ctx.me.email
        ? actionButton('Remove', async () => {
          await api('/platform/admins', { method: 'POST', body: { email: a.email, grant: false } });
          ctx.refresh(`${a.email} is no longer a platform admin.`);
        }, { kind: 'danger', confirm: `Remove ${a.email}?`, status })
        : null) },
    ], admins),
    h('h2', {}, 'Add an admin'),
    h('form', { class: 'inline-form', onsubmit: (e) => { e.preventDefault(); e.target.querySelector('button').click(); } },
      email.el, actionButton('Add', grant, { kind: 'primary', status })),
  ];
}

// ------------------------------------------------------------------ LMS connections

async function ltiView(ctx) {
  const [{ registrations }, toolCfg, { orgs }] = await Promise.all([
    api('/platform/lti/registrations'), api('/lti/config'), api('/platform/orgs')]);
  const status = statusLine();
  const orgName = Object.fromEntries(orgs.map((o) => [o.org_id, o.name]));

  const check = (r) => actionButton('Check', async () => {
    const res = await api(`/platform/lti/registrations/${encodeURIComponent(r.reg_id)}/check`, { method: 'POST' });
    status.show(res.ok ? `${r.name || r.issuer}: the LMS's keys were fetched (${res.keys.length}).`
      : `${r.name || r.issuer}: ${res.error}`, res.ok ? 'ok' : 'error');
  }, { status, title: "Fetch the LMS's public keys" });

  const toggle = (r) => {
    const on = r.status !== 'disabled';
    return actionButton(on ? 'Disable' : 'Enable', async () => {
      await api(`/platform/lti/registrations/${encodeURIComponent(r.reg_id)}`,
        { method: 'PATCH', body: { status: on ? 'disabled' : 'active' } });
      ctx.refresh(`${r.name || r.issuer}: ${on ? 'disabled' : 'enabled'}.`);
    }, { kind: on ? 'danger' : 'primary', confirm: on ? 'Launches from this LMS will stop working. Disable?' : null, status });
  };

  const cfgRows = [
    ['Tool URL (target link)', toolCfg.target_link_uri], ['Login URL', toolCfg.initiate_login_uri],
    ['Redirect URL', toolCfg.redirect_uris.join(' ')], ['Public keyset URL', toolCfg.jwks_uri],
  ];

  return [
    status,
    h('details', { class: 'box' },
      h('summary', {}, 'Settings to enter in the LMS'),
      h('p', { class: 'muted' }, 'In Moodle: Site administration → Plugins → Activity modules → External tool → Manage tools → configure a tool manually. Use LTI 1.3, "Keyset URL" as the public key type, and turn on deep linking, grade sync (AGS) and names and roles (NRPS).'),
      h('dl', { class: 'kv' }, cfgRows.map(([k, v]) => [h('dt', {}, k), h('dd', {}, h('code', {}, v))]))),
    table([
      { label: 'LMS', cell: (r) => [h('div', { class: 'strong' }, r.name || r.issuer), h('div', { class: 'muted small' }, r.issuer)] },
      { label: 'Client ID', cell: (r) => h('code', {}, r.client_id) },
      { label: 'Institution', cell: (r) => (r.org_id ? orgName[r.org_id] || r.org_id : h('span', { class: 'muted' }, 'None')) },
      { label: 'Trusted e-mail domains', cell: (r) => (r.email_domains || []).join(', ') || h('span', { class: 'muted' }, 'None') },
      { label: 'Status', cell: (r) => STATUS_BADGE[r.status || 'active']() },
      { label: '', cell: (r) => h('div', { class: 'actions' }, check(r), toggle(r),
        h('button', { type: 'button', onclick: (e) => ltiForm(e.target.closest('tr'), r, orgs, ctx, status) }, 'Edit')) },
    ], registrations, { empty: 'No LMS is connected yet.' }),
    h('h2', {}, 'Connect an LMS'),
    ltiForm(null, null, orgs, ctx, status),
  ];
}

function ltiForm(row, r, orgs, ctx, status) {
  const editing = Boolean(r);
  const v = r || {};
  const f = {
    name: field('Name', { value: v.name || '', placeholder: 'IISc Moodle' }),
    issuer: field('Issuer (Platform ID)', { value: v.issuer || '', placeholder: 'https://moodle.example.edu', disabled: editing }),
    client_id: field('Client ID', { value: v.client_id || '', disabled: editing }),
    auth_login_url: field('Authentication request URL', { value: v.auth_login_url || '' }),
    auth_token_url: field('Access token URL', { value: v.auth_token_url || '' }),
    jwks_url: field('Public keyset URL', { value: v.jwks_url || '' }),
    deployment_ids: field('Deployment IDs', { value: (v.deployment_ids || []).join(', ') }, 'Separated by commas.'),
    org_id: field('Institution', { tag: 'select', value: v.org_id || '',
      options: [['', 'None'], ...orgs.map((o) => [o.org_id, o.name])] }, 'Courses created from LMS launches belong to it.'),
    email_domains: field('Trusted e-mail domains', { value: (v.email_domains || []).join(', '), placeholder: 'iisc.ac.in' },
      "LMS e-mails in these domains are trusted as the person's AI-TA identity."),
  };
  const moodle = h('button', { type: 'button', onclick: () => {
    const base = f.issuer.input.value.trim().replace(/\/+$/, '');
    if (!base) return f.issuer.input.focus();
    f.auth_login_url.input.value = `${base}/mod/lti/auth.php`;
    f.auth_token_url.input.value = `${base}/mod/lti/token.php`;
    f.jwks_url.input.value = `${base}/mod/lti/certs.php`;
  } }, 'Fill in Moodle URLs from the issuer');

  const save = async () => {
    const val = (k) => f[k].input.value.trim();
    const body = {
      name: val('name'), auth_login_url: val('auth_login_url'), auth_token_url: val('auth_token_url'),
      jwks_url: val('jwks_url'), deployment_ids: splitList(val('deployment_ids')),
      org_id: val('org_id') || null, email_domains: splitList(val('email_domains')),
    };
    if (editing) {
      await api(`/platform/lti/registrations/${encodeURIComponent(r.reg_id)}`, { method: 'PATCH', body });
      ctx.refresh(`${body.name || r.issuer}: saved.`);
    } else {
      await api('/platform/lti/registrations', { method: 'POST', body: { ...body, issuer: val('issuer'), client_id: val('client_id') } });
      ctx.refresh(`${body.name || val('issuer')}: connected. Use "Check" to test it.`);
    }
  };

  const form = h('form', { class: 'grid-form', onsubmit: (e) => e.preventDefault() },
    Object.values(f).map((x) => x.el),
    h('div', { class: 'actions' }, !editing && moodle,
      actionButton(editing ? 'Save' : 'Connect', save, { kind: 'primary', status }),
      editing && h('button', { type: 'button', onclick: () => form.closest('tr').remove() }, 'Cancel')));
  if (!row) return form;
  if (row.nextElementSibling?.classList.contains('editor')) return null;
  row.after(h('tr', { class: 'editor' }, h('td', { colspan: row.children.length }, form)));
  f.name.input.focus();
  return null;
}

// ------------------------------------------------------------------ models

const ROLE_HELP = {
  tutor: 'Answers students in the panels.',
  instructor: 'Helps instructors write and check assignments.',
  scoring: 'Grades submissions.',
  utility: 'Small jobs: summaries and checks.',
};

async function modelsView(ctx) {
  const { models } = await api('/platform/settings');
  const status = statusLine();
  const keys = [...models.roles, ...Object.keys(models.overrides).filter((k) => !models.roles.includes(k)).sort()];
  const rows = keys.map((k) => ({ key: k, input: field(k, {
    value: (models.effective[k] || []).join(', '),
    'aria-describedby': null,
  }, (ROLE_HELP[k] || 'An alias a course can name as its model.') + (models.defaults[k] ? ` Default: ${models.defaults[k].join(', ')}.` : '')) }));
  const probe = h('input', { type: 'checkbox', id: 'probe', checked: true });

  const save = async () => {
    const overrides = {};
    for (const { key, input } of rows) {
      const chain = splitList(input.input.value);
      if (!chain.length) throw new Error(`"${key}" needs at least one model.`);
      if (chain.join(',') !== (models.defaults[key] || []).join(',')) overrides[key] = chain;
    }
    try {
      await api('/platform/models', { method: 'PUT', body: { model_registry: overrides, probe: probe.checked } });
    } catch (err) {
      const bad = err.detail && err.detail.unavailable_models;
      if (bad) throw new Error(`${err.message} ${Object.entries(bad).map(([m, d]) => `${m}: ${d}`).join('; ')}`);
      throw err;
    }
    ctx.refresh('Model chains saved. Every instance uses them within a minute.');
  };

  const unhealthy = Object.entries(models.unhealthy || {});
  return [
    h('p', { class: 'muted' }, 'Each role tries its models in order and moves to the next when one is unavailable or over its limit. Separate model IDs with commas.'),
    status,
    h('form', { class: 'stack-form', onsubmit: (e) => e.preventDefault() },
      rows.map((r) => r.input.el),
      h('div', { class: 'field' }, h('label', { class: 'check' }, probe, ' Check that each model answers before saving')),
      h('div', { class: 'actions' },
        actionButton('Save', save, { kind: 'primary', status }),
        Object.keys(models.overrides).length
          ? actionButton('Restore the defaults', async () => {
            await api('/platform/models', { method: 'PUT', body: { model_registry: {} } });
            ctx.refresh('Restored the shipped model chains.');
          }, { confirm: 'Remove every change and use the shipped chains?', status })
          : null)),
    h('h2', {}, 'Models skipped right now'),
    unhealthy.length
      ? table([{ label: 'Model', cell: ([m]) => h('code', {}, m) },
        { label: 'Why', cell: ([, i]) => i.reason || '—' }], unhealthy)
      : h('p', { class: 'muted' }, 'None. (On this instance; each instance keeps its own list.)'),
  ];
}

// ------------------------------------------------------------------ limits

const MEDIA_FIELDS = [
  ['max_mb', 'Largest file (MB)'], ['max_seconds', 'Longest (seconds)'], ['max_points', 'Most points'],
  ['model_max_px', 'Image size sent to the model (px)'], ['model_fps', 'Frames per second sent to the model'],
];

async function limitsView(ctx) {
  const { default_quota: dq, media_limits: ml } = await api('/platform/settings');
  const status = statusLine();

  const quota = field('Default monthly token quota', { type: 'number', min: 0, step: 1000, value: dq.override ?? '' },
    `For institutions without their own quota. Leave empty for the shipped default (${dq.file_default == null ? 'unlimited' : fmt.int(dq.file_default)}).`);

  const inputs = {};
  const kindBlock = (kind) => {
    const eff = ml.effective[kind];
    const fields = MEDIA_FIELDS.filter(([k]) => eff[k] !== null && eff[k] !== undefined || ml.defaults[kind][k] != null)
      .map(([k, label]) => {
        const fl = field(label, { type: 'number', min: 0, step: 'any', value: eff[k] ?? '' },
          `Default ${ml.defaults[kind][k] ?? '—'}`);
        inputs[`${kind}.${k}`] = fl.input;
        return fl.el;
      });
    const title = { image: 'Image', video: 'Video', audio: 'Audio', lidar: 'LiDAR' }[kind] || kind;
    return h('fieldset', {}, h('legend', {}, title),
      h('div', { class: 'muted small' }, `Types: ${eff.types.join(', ')}`), fields);
  };
  const top = [['max_attachments_per_message', 'Attachments per message'], ['course_storage_gb', 'Storage per course (GB)']]
    .map(([k, label]) => {
      const fl = field(label, { type: 'number', min: 0, step: 'any', value: ml.effective[k] }, `Default ${ml.defaults[k]}`);
      inputs[k] = fl.input;
      return fl.el;
    });

  const saveMedia = async () => {
    const override = {};
    for (const [path, input] of Object.entries(inputs)) {
      const [a, b] = path.split('.');
      const def = b ? ml.defaults[a][b] : ml.defaults[a];
      const raw = input.value.trim();
      const val = raw === '' ? def : Number(raw);
      if (val === def) continue;
      if (b) (override[a] ||= {})[b] = val; else override[a] = val;
    }
    await api('/platform/media-limits', { method: 'PUT', body: { media_limits: Object.keys(override).length ? override : null } });
    ctx.refresh('Media limits saved.');
  };

  return [
    status,
    h('h2', {}, 'Token quota'),
    h('form', { class: 'inline-form', onsubmit: (e) => e.preventDefault() }, quota.el,
      actionButton('Save', async () => {
        const v = quota.input.value.trim();
        await api('/platform/default-quota', { method: 'PUT', body: { monthly_tokens: v === '' ? null : Number(v) } });
        ctx.refresh('Default quota saved.');
      }, { kind: 'primary', status })),
    h('h2', {}, 'Media in notebooks and messages'),
    h('p', { class: 'muted' }, 'Limits for every course, unless a course has its own. Values equal to the shipped defaults are not stored.'),
    h('form', { class: 'stack-form', onsubmit: (e) => e.preventDefault() },
      h('div', { class: 'grid-form' }, top),
      ['image', 'video', 'audio', 'lidar'].map(kindBlock),
      h('div', { class: 'actions' }, actionButton('Save media limits', saveMedia, { kind: 'primary', status }),
        ml.override ? actionButton('Restore the defaults', async () => {
          await api('/platform/media-limits', { method: 'PUT', body: { media_limits: null } });
          ctx.refresh('Media limits restored to the defaults.');
        }, { confirm: 'Use the shipped media limits?', status }) : null)),
  ];
}

// ------------------------------------------------------------------ usage

async function usageView(ctx) {
  const month = new URLSearchParams(location.search).get('month') || thisMonth();
  // The page uses the date picker's YYYY-MM; the API wants YYYYMM.
  const [usage, { orgs }, settings] = await Promise.all([
    api(`/platform/usage?month=${encodeURIComponent(month.replace('-', ''))}`), api('/platform/orgs'), api('/platform/settings')]);
  const byId = Object.fromEntries(orgs.map((o) => [o.org_id, o]));
  const defaultQuota = settings.default_quota.override ?? settings.default_quota.file_default;
  const picker = h('input', { type: 'month', value: month, 'aria-label': 'Month', onchange: (e) => {
    if (e.target.value) ctx.navigate(`/console/platform/usage?month=${e.target.value}`);
  } });
  const quotaOf = (r) => (r.org_id === '_unassigned' ? defaultQuota : byId[r.org_id]?.quota?.monthly_tokens ?? defaultQuota);
  const total = usage.orgs.reduce((s, r) => s + (r.total_tokens || 0), 0);

  return [
    h('div', { class: 'inline-form' }, h('label', {}, 'Month ', picker),
      h('span', { class: 'muted' }, `${fmt.int(total)} tokens in all`)),
    table([
      { label: 'Institution', cell: (r) => (r.org_id === '_unassigned' ? h('span', { class: 'muted' }, 'Courses without an institution (v1)') : byId[r.org_id]?.name || r.org_id) },
      { label: 'Model calls', cell: (r) => fmt.int(r.calls), cls: 'num' },
      { label: 'Input tokens', cell: (r) => fmt.int(r.input_tokens), cls: 'num' },
      { label: 'Output tokens', cell: (r) => fmt.int(r.output_tokens), cls: 'num' },
      { label: 'Total tokens', cell: (r) => fmt.int(r.total_tokens), cls: 'num' },
      { label: 'Of quota', cell: (r) => {
        const q = quotaOf(r);
        if (!q) return h('span', { class: 'muted' }, 'No limit');
        const pct = Math.round(100 * (r.total_tokens || 0) / q);
        return h('span', { class: pct >= 100 ? 'bad' : pct >= 80 ? 'warn' : '' }, `${pct}%`);
      }, cls: 'num' },
    ], usage.orgs, { empty: `No model calls in ${month}.` }),
  ];
}

const VIEWS = { orgs: orgsView, admins: adminsView, lti: ltiView, models: modelsView, limits: limitsView, usage: usageView };
