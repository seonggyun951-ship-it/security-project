// 체험 모드용 서버 함수 흉내 — callFunction(db.js)이 체험 중이면 여기로 온다.
//
// 진짜 함수는 AWS를 바꾸고(aws-request-apply), 계정을 만들고(admin-users), AI를 부른다(rag-*).
// 체험에서는 아무것도 밖으로 내보내지 않고 메모리의 예시 데이터만 바꾼다.
//
// AI 답(answers.json)은 미리 만들어 둔 것이다. 같은 모델 순서(_shared/chat.ts)로 예시 데이터를
// 넣고 실제로 생성한 답이라 화면에 나오는 모습은 진짜와 같다. 무료 호출 한도를 손님이 쓰지 않게
// 하려고 체험 중에는 AI를 부르지 않는다.
import { ready, demoTable, demoUsers } from './client'
import answers from './answers.json'
import { wafRuleName, materialize, mergeBaseline } from '../wafBaseline'

const wait = (ms) => new Promise((r) => setTimeout(r, ms))
const now = () => new Date().toISOString()
const rid = (prefix) => `${prefix}-${crypto.randomUUID().replace(/-/g, '').slice(0, 17)}`

export const DEMO_QUESTIONS = answers.ask.map((a) => a.question)

// IAM 사용자의 새 모습을 스냅샷에 덧붙인다 — IAM 관리 화면으로 돌아가면 바뀐 권한이 보인다.
const csv = (s) => String(s || '').split(',').map((x) => x.trim()).filter(Boolean)
function iamSnapshot(userName, change) {
  const snaps = demoTable('aws_resource_snapshots')
  const last = snaps.filter((s) => s.resource_type === 'iam_user' && s.resource_name === userName)
    .sort((a, b) => Date.parse(b.collected_at) - Date.parse(a.collected_at))[0]
  if (!last) return
  const next = structuredClone(last)
  next.id = crypto.randomUUID()
  next.collected_at = now()
  change(next.raw_data)
  snaps.unshift(next)
}

const HANDLERS = {
  'notify-discord': async () => ({ ok: true }),
  // 체험판은 디스코드에 아무것도 올리지 않는다 — 연결되지 않은 것으로 답해 콘솔 승인만으로 끝난다
  'discord-request': async () => ({ ok: true, enabled: false, sent: 0 }),

  'rag-ask': async ({ question }) => {
    await wait(900)
    const a = answers.ask.find((x) => x.question === question)
    if (!a) return { ok: false, error: '체험 모드에서는 준비된 질문만 답합니다. 위의 예시 질문을 눌러 보세요.' }
    return { ok: true, ...a }
  },

  'rag-explain': async (body) => {
    await wait(700)
    if (body.kind === 'finding' && answers.explain[body.subject_id]) {
      return { ok: true, ...answers.explain[body.subject_id] }
    }
    // 미리 만든 답만 보여 준다. 신청 설명은 화면에서 감췄으니(ExplainPanel) 여기 올 일이 없다
    return { ok: false, error: '체험 사이트에는 이 항목의 설명이 준비되어 있지 않습니다.' }
  },

  // 승인 = 적용. 체험 계정은 최고 관리자라 2단계 승인 대상도 바로 끝난다.
  'aws-request-apply': async ({ request_id }) => {
    await ready()
    await wait(1200)
    const r = demoTable('aws_requests').find((x) => x.id === request_id)
    if (!r || !['pending', 'awaiting_super'].includes(r.status)) return { ok: false, error: '이미 처리된 신청이거나 존재하지 않습니다' }
    const p = r.payload || {}
    // Terraform 대상은 '승인' 상태로만 둔다(진짜는 노트북의 에이전트가 집어 가 적용한다)
    if (['vpc', 'subnet', 'ec2_instance', 'internet_gateway', 'route_table'].includes(r.resource_type)) {
      Object.assign(r, { status: 'approved', reviewed_at: now() })
      return { ok: true, queued: true }
    }
    let result = {}
    if (r.action === 'create_sg') result = { created_id: rid('sg') }
    else if (r.action === 'create_readonly_user') result = { user_name: p.user_name, policy_arn: p.policy_arn }
    else if (r.action === 'delete_iam_user') {
      const snaps = demoTable('aws_resource_snapshots')
      for (let i = snaps.length - 1; i >= 0; i--) {
        if (snaps[i].resource_type === 'iam_user' && snaps[i].resource_name === p.user_name) snaps.splice(i, 1)
      }
      result = { deleted_user: p.user_name, detached_policies: 1, removed_access_keys: 0 }
    }
    else if (r.action === 'attach_iam_policies') {
      const add = (p.policies || []).map((x) => x.name)
      let current = []
      iamSnapshot(p.user_name, (x) => { current = [...new Set([...csv(x.AttachedPolicies), ...add])]; x.AttachedPolicies = current.join(', ') })
      result = { user_name: p.user_name, attached: add, current_policies: current }
    }
    else if (r.action === 'detach_iam_policies') {
      let current = []
      iamSnapshot(p.user_name, (x) => {
        current = csv(x.AttachedPolicies).filter((n) => !(p.policies || []).includes(n))
        x.AttachedPolicies = current.join(', ')
        x.InlinePolicies = csv(x.InlinePolicies).filter((n) => !(p.inline || []).includes(n)).join(', ')
      })
      result = { user_name: p.user_name, detached: p.policies || [], deleted_inline: p.inline || [], skipped: [], current_policies: current }
    }
    else if (r.action === 'grant_env_access' || r.action === 'revoke_env_access') {
      const u = demoTable('aws_resource_options').find((o) => o.resource_type === 'iam_user' && o.resource_name === p.user_name)
      const groups = new Set((u?.env_groups || '').split(',').map((s) => s.trim()).filter(Boolean))
      const g = `env-${p.environment}`
      if (r.action === 'grant_env_access') groups.add(g); else groups.delete(g)
      if (u) u.env_groups = [...groups].join(',')
      iamSnapshot(p.user_name, (x) => {
        const all = new Set(csv(x.Groups))
        if (r.action === 'grant_env_access') all.add(g); else all.delete(g)
        x.Groups = [...all].join(',')
        x.EnvGroups = [...all].filter((n) => n.startsWith('env-')).join(',')
      })
      result = { action: r.action === 'grant_env_access' ? 'granted' : 'revoked', user_name: p.user_name, group_name: g, environment: p.environment, current_env_groups: [...groups] }
    }
    else if (r.action === 'apply_waf_baseline') {
      // 진짜 함수와 같은 방식으로 규칙을 합쳐 Web ACL의 새 모습을 스냅샷에 덧붙인다 —
      // WAF 기본 룰 화면으로 돌아가면 '지켜짐'으로 바뀌어 있다.
      const snaps = demoTable('aws_resource_snapshots')
      const order = demoTable('waf_baseline_rules').filter((b) => b.enabled !== false).map(wafRuleName)
      const applied = []
      for (const t of p.targets || []) {
        const last = snaps.filter((s) => s.resource_id === t.web_acl_id)
          .sort((a, b) => Date.parse(b.collected_at) - Date.parse(a.collected_at))[0]
        if (!last) continue
        const names = [...(t.add || []), ...(t.fix || [])]
        const scope = t.scope === 'CLOUDFRONT' ? 'us-east-1:111122223333:global' : 'ap-northeast-2:111122223333:regional'
        const built = await Promise.all((p.rules || []).filter((rule) => names.includes(rule.Name)).map((rule) => materialize(rule, {
          makeIpSet: async (_addresses, name) => `arn:aws:wafv2:${scope}/ipset/${name}-ipset/${crypto.randomUUID()}`,
        })))
        const next = structuredClone(last)
        next.id = crypto.randomUUID()
        next.collected_at = now()
        next.raw_data.Rules = mergeBaseline(last.raw_data.Rules, built, order)
        snaps.unshift(next)
        applied.push({ web_acl_id: t.web_acl_id, web_acl_name: t.web_acl_name, added: (t.add || []).length, restored: (t.fix || []).length })
      }
      result = { applied }
    }
    else if (r.action === 'apply_fw_baseline') {
      // 걷어 낸 허용·넣은 거부를 반영한 새 모습을 스냅샷에 덧붙인다 — 화면으로 돌아가면 '지켜짐'으로 바뀌어 있다.
      const snaps = demoTable('aws_resource_snapshots')
      const applied = []
      for (const t of p.targets || []) {
        const last = snaps.filter((s) => s.resource_id === t.resource_id)
          .sort((a, b) => Date.parse(b.collected_at) - Date.parse(a.collected_at))[0]
        if (!last) continue
        const next = structuredClone(last)
        next.id = crypto.randomUUID()
        next.collected_at = now()
        for (const i of t.revoke || []) {
          const key = i.direction === 'egress' ? 'IpPermissionsEgress' : 'IpPermissions'
          for (const perm of next.raw_data[key] || []) {
            if (perm.IpProtocol !== i.protocol || (perm.FromPort ?? null) !== i.from || (perm.ToPort ?? null) !== i.to) continue
            if (i.v6) perm.Ipv6Ranges = (perm.Ipv6Ranges || []).filter((x) => x.CidrIpv6 !== i.cidr)
            else perm.IpRanges = (perm.IpRanges || []).filter((x) => x.CidrIp !== i.cidr)
          }
          next.raw_data[key] = (next.raw_data[key] || []).filter((perm) =>
            ['IpRanges', 'Ipv6Ranges', 'UserIdGroupPairs', 'PrefixListIds'].some((k) => (perm[k] || []).length))
        }
        for (const i of t.add || []) {
          next.raw_data.Entries.push({
            CidrBlock: i.cidr, Egress: i.direction === 'egress', Protocol: i.protocol, RuleAction: 'deny', RuleNumber: i.rule_no,
            ...(i.from === null ? {} : { PortRange: { From: i.from, To: i.to } }),
          })
        }
        snaps.unshift(next)
        applied.push({ resource_id: t.resource_id, resource_name: t.resource_name, revoked: (t.revoke || []).length, added: (t.add || []).length })
      }
      result = { applied }
    }
    Object.assign(r, { status: 'applied', reviewed_at: now(), applied_at: now(), result, error_message: null })
    return { ok: true, result }
  },

  'admin-users': async ({ action, email, user_id, make_admin }) => {
    await ready()
    await wait(500)
    const users = demoUsers()
    if (action === 'list') return { ok: true, users: users.map((u) => ({ ...u, is_self: u.email.startsWith('guest@') })) }
    if (action === 'create') {
      if (users.some((u) => u.email === email)) return { ok: false, error: '이미 있는 이메일입니다' }
      users.push({ id: crypto.randomUUID(), email, is_admin: !!make_admin, is_super: false, created_at: now(), last_sign_in_at: null })
      return { ok: true }
    }
    const u = users.find((x) => x.id === user_id)
    if (!u) return { ok: false, error: '계정을 찾지 못했습니다' }
    if (action === 'set_admin') { u.is_admin = !!make_admin; if (!make_admin) u.is_super = false; return { ok: true } }
    if (action === 'delete') { users.splice(users.indexOf(u), 1); return { ok: true } }
    if (action === 'reset_password') return { ok: true }
    return { ok: false, error: `알 수 없는 동작: ${action}` }
  },

  // 수집 — 새로 바뀐 것은 없고 '방금 수집했다'는 기록만 남긴다
  'aws-collect': async () => {
    await ready()
    await wait(1500)
    const runs = demoTable('collect_runs')
    const last = [...runs].sort((a, b) => Date.parse(b.started_at) - Date.parse(a.started_at))[0]
    const seen = last?.seen ?? 0
    runs.push({ id: Date.now(), started_at: new Date(Date.now() - 1500).toISOString(), finished_at: now(), seen, changed: 0, counts: last?.counts ?? {}, trigger: 'manual', error: null })
    for (const s of demoTable('aws_resource_seen')) s.last_seen_at = now()
    return { ok: true, seen, changed: 0 }
  },

  'aws-list-vpcs': async () => {
    await ready()
    const vpcs = demoTable('aws_resource_options').filter((o) => o.resource_type === 'vpc')
      .map((o) => ({ vpc_id: o.resource_id, name: o.resource_name, cidr: o.cidr }))
    return { ok: true, vpcs }
  },
}

export async function demoFunction(name, body) {
  const h = HANDLERS[name]
  if (!h) return { ok: false, error: `체험 모드에서 지원하지 않는 기능입니다 (${name})` }
  return h(body || {})
}
