// IAM 관리 — 수집해 둔 IAM 사용자를 화면용으로 풀고, 담은 변경을 신청으로 바꾼다.
//
// 계정이 가진 권한은 두 갈래다:
//   환경 권한   env-dev 같은 그룹 소속. 그 환경의 역할을 맡아 임시 키를 받는다
//   정책       계정에 바로 붙인 것(AWS 관리형 · 직접 만든 것)과 계정에 직접 써 넣은 것(인라인)
//
// 여기서는 위험 · 주의를 판정하지 않는다. 그건 보안 점검 한 곳에서만 한다.
import { ENVIRONMENTS, envMeta } from './rules'

export const IAM_TYPES = ['iam_user', 'iam_policy']
export const IAM_ACTIONS = ['grant_env_access', 'revoke_env_access', 'attach_iam_policies', 'detach_iam_policies', 'delete_iam_user']
// 콘솔이 AWS를 바꿀 때 쓰는 계정. 이 계정의 권한은 AWS 콘솔에서만 바꾼다 —
// IAM 관리와 환경 권한 신청의 고르는 칸에서 뺀다(자원 현황 · 보안 점검에는 그대로 보인다).
// 여기는 감추기만 한다. 막는 것은 서버(aws-request-apply의 CONSOLE_ACCOUNTS)다.
export const CONSOLE_ACCOUNTS = ['auto-project']
export const isConsoleAccount = (name) => CONSOLE_ACCOUNTS.includes(name)

export const KD = { aws: 'AWS 관리형', own: '직접 만든 정책', inline: '계정에 직접 쓴 정책' }
export const DAYS = [['1', '1일'], ['3', '3일'], ['7', '1주'], ['30', '1개월'], ['90', '3개월'], ['', '기한 없음']]

// 자주 쓰는 AWS 관리형 정책의 풀이. 없는 것은 이름만 보여 준다.
export const WHAT = {
  AdministratorAccess: '모든 서비스 전체 권한',
  PowerUserAccess: 'IAM을 뺀 모든 서비스 전체 권한',
  ReadOnlyAccess: '모든 서비스 조회',
  SecurityAudit: '보안 설정 조회',
  IAMReadOnlyAccess: 'IAM 조회',
  IAMFullAccess: 'IAM 전체 권한',
  IAMUserChangePassword: '자기 비밀번호 변경',
  AmazonS3ReadOnlyAccess: 'S3 조회',
  AmazonS3FullAccess: 'S3 전체 권한',
  AmazonEC2ReadOnlyAccess: 'EC2 조회',
  AmazonEC2FullAccess: 'EC2 전체 권한',
  AmazonVPCReadOnlyAccess: 'VPC 조회',
  AmazonVPCFullAccess: 'VPC 전체 권한',
  AmazonRDSReadOnlyAccess: 'RDS 조회',
  AmazonAthenaFullAccess: 'Athena 전체 권한',
  CloudWatchReadOnlyAccess: 'CloudWatch 조회',
  AWSLambda_ReadOnlyAccess: 'Lambda 조회',
}
export const whatOf = (p) => WHAT[p.n] || (p.k === 'inline' ? '내용은 AWS에서 확인' : p.k === 'own' ? '직접 정한 권한 묶음' : 'AWS가 정한 권한 묶음')

export const envLabel = (e) => envMeta(e)?.label || `env-${e}`
export const envCan = (e) => envMeta(e)?.can || '–'
// 표 머리처럼 좁은 자리에 쓰는 짧은 이름: '개발 (vpc-dev)' → '개발'
export const envShort = (e) => envLabel(e).replace(/\s*\(.*\)$/, '')
export const fmtDay = (iso) => { const d = new Date(iso); return Number.isNaN(d.getTime()) ? '' : `${d.getMonth() + 1}월 ${d.getDate()}일` }

const split = (s) => String(s || '').split(',').map((x) => x.trim()).filter(Boolean)

// 리소스마다 가장 최근 것. 마지막 수집에서 안 보인 것(AWS에서 지워진 것)은 뺀다.
function live(snapshots, seen, type) {
  const mine = (seen || []).filter((s) => s.resource_type === type)
  const runAt = Math.max(0, ...mine.map((s) => Date.parse(s.last_seen_at)))
  const seenAt = new Map(mine.map((s) => [s.resource_id, Date.parse(s.last_seen_at)]))
  const latest = new Map()
  for (const s of snapshots || []) {
    if (s.resource_type !== type) continue
    const cur = latest.get(s.resource_id)
    if (!cur || Date.parse(s.collected_at) > Date.parse(cur.collected_at)) latest.set(s.resource_id, s)
  }
  return [...latest.values()]
    .filter((s) => !runAt || !seenAt.has(s.resource_id) || seenAt.get(s.resource_id) >= runAt)
    .sort((a, b) => String(a.resource_name).localeCompare(String(b.resource_name)))
}

// 직접 만든 정책: 이름 → 주소(ARN)
export function ownPolicies(snapshots, seen) {
  return new Map(live(snapshots, seen, 'iam_policy').map((p) => [p.resource_name, p.raw_data?.Arn]).filter(([, arn]) => arn))
}

// 적용된 환경 권한 부여 가운데 아직 만료가 남은 것: '계정|환경' → 만료 시각
export function grantExpiry(requests) {
  const m = new Map()
  for (const r of requests || []) {
    const p = r.payload || {}
    if (r.action !== 'grant_env_access' || r.status !== 'applied' || r.expired_at || !p.expires_at) continue
    const k = `${p.user_name}|${p.environment}`
    if (!m.has(k) || p.expires_at > m.get(k)) m.set(k, p.expires_at)
  }
  return m
}

// 계정 하나: { name, id, arn, made, env[{ e, until }], groups[], pol[{ n, k }], at }
export function toUsers(snapshots, seen, own, expiry) {
  const seenAt = new Map((seen || []).map((s) => [s.resource_id, s.last_seen_at]))
  return live(snapshots, seen, 'iam_user').filter((s) => !isConsoleAccount(s.resource_name)).map((s) => {
    const x = s.raw_data || {}
    const groups = split(x.Groups)
    return {
      name: s.resource_name,
      id: s.resource_id,
      arn: x.Arn || '',
      made: x.CreateDate ? String(x.CreateDate).slice(0, 10) : '',
      env: groups.filter((g) => g.startsWith('env-')).map((g) => g.slice(4))
        .map((e) => ({ e, until: expiry.get(`${s.resource_name}|${e}`) || null })),
      groups: groups.filter((g) => !g.startsWith('env-')),
      pol: [
        ...split(x.AttachedPolicies).map((n) => ({ n, k: own.has(n) ? 'own' : 'aws' })),
        ...split(x.InlinePolicies).map((n) => ({ n, k: 'inline' })),
      ],
      at: seenAt.get(s.resource_id) || s.collected_at,
    }
  })
}

// 담아 둔 변경의 열쇠. kind = env(환경 권한) / pol(붙은 정책) / inl(직접 쓴 정책)
export const keyOf = (user, kind, name) => `${user}|${kind}|${name}`
export const kindOf = (p) => (p.k === 'inline' ? 'inl' : 'pol')

// 붙일 정책 고르기 목록: 직접 만든 정책 + 지금 쓰이는 AWS 관리형 + 자주 쓰는 것
export function policyChoices(users, own) {
  const names = new Set([...own.keys()])
  for (const u of users) for (const p of u.pol) if (p.k === 'aws') names.add(p.n)
  for (const n of Object.keys(WHAT)) names.add(n)
  return [...names].sort((a, b) => a.localeCompare(b))
}

const ARN = /^arn:aws:iam::(aws|\d{12}):policy\/[\w+=,.@/-]{1,512}$/
// 입력한 글자를 붙일 정책으로 푼다. 직접 만든 정책 이름이면 그 주소를, 아니면 AWS 관리형으로 본다.
export function resolvePolicy(text, own) {
  const t = String(text || '').trim()
  if (!t) return { error: '붙일 정책 이름을 넣어 주세요' }
  if (t.startsWith('arn:')) {
    if (!ARN.test(t)) return { error: '정책 주소(ARN) 형식이 아닙니다. 예: arn:aws:iam::aws:policy/ReadOnlyAccess' }
    return { name: t.split('/').pop(), arn: t, k: t.includes('::aws:') ? 'aws' : 'own' }
  }
  if (!/^[\w+=,.@-]{1,128}$/.test(t)) return { error: '정책 이름에 쓸 수 없는 글자가 있습니다' }
  const arn = own.get(t)
  return arn ? { name: t, arn, k: 'own' } : { name: t, arn: `arn:aws:iam::aws:policy/${t}`, k: 'aws' }
}

// 담은 변경을 신청으로 바꾼다. src = 이 신청이 접수되면 비울 것(삭제 열쇠 · 추가 · 계정).
//   계정 삭제                     delete_iam_user
//   환경 권한 회수 · 부여          revoke_env_access · grant_env_access (환경 하나에 신청 하나 — 기존 신청과 같다)
//   정책 떼기                     detach_iam_policies (붙은 정책끼리 한 신청, 직접 쓴 정책끼리 한 신청 — 되돌릴 수 있는 것과 없는 것을 따로 승인한다)
//   정책 붙이기                   attach_iam_policies
export function buildRequests(users, dels, adds, gone) {
  const out = []
  for (const u of users) {
    if (gone.includes(u.name)) {
      out.push({ user: u.name, resource_type: 'iam_user', action: 'delete_iam_user', title: u.name, target_id: null,
        payload: { user_name: u.name }, src: { dels: [], adds: [], gone: u.name } })
      continue
    }
    const mine = dels.map((k) => [k, k.split('|')]).filter(([, [name]]) => name === u.name)
    for (const [k, [, kind, e]] of mine) {
      if (kind !== 'env') continue
      out.push({ user: u.name, resource_type: 'env_access', action: 'revoke_env_access', title: `${u.name} — ${envLabel(e)}`, target_id: null,
        payload: { user_name: u.name, environment: e }, src: { dels: [k], adds: [], gone: null } })
    }
    for (const kind of ['pol', 'inl']) {
      const ks = mine.filter(([, [, x]]) => x === kind)
      if (!ks.length) continue
      const names = ks.map(([, [, , n]]) => n)
      out.push({ user: u.name, resource_type: 'iam_access', action: 'detach_iam_policies', title: u.name, target_id: null,
        payload: { user_name: u.name, policies: kind === 'pol' ? names : [], inline: kind === 'inl' ? names : [] },
        src: { dels: ks.map(([k]) => k), adds: [], gone: null } })
    }
    const myAdds = adds.filter((a) => a.user === u.name)
    for (const a of myAdds.filter((x) => x.kind === 'env')) {
      const expires = a.days ? new Date(Date.now() + Number(a.days) * 86400000).toISOString() : null
      out.push({ user: u.name, resource_type: 'env_access', action: 'grant_env_access', title: `${u.name} — ${envLabel(a.name)}`, target_id: null,
        payload: { user_name: u.name, environment: a.name, ...(expires ? { expires_at: expires } : {}) },
        src: { dels: [], adds: [a], gone: null } })
    }
    const pols = myAdds.filter((x) => x.kind === 'pol')
    if (pols.length) {
      out.push({ user: u.name, resource_type: 'iam_access', action: 'attach_iam_policies', title: u.name, target_id: null,
        payload: { user_name: u.name, policies: pols.map((a) => ({ name: a.name, arn: a.arn })) },
        src: { dels: [], adds: pols, gone: null } })
    }
  }
  return out
}

// 최고 관리자 승인까지 가는 신청인가 (화면 안내용 — 실제 강제는 서버가 한다)
export const policyNeedsSuper = (action) => action === 'attach_iam_policies' || action === 'detach_iam_policies'

// 승인을 기다리는 신청이 이미 잡고 있는 것. 계정 → { gone, revoke, grant[], detach, inl, attach[] }
export function pendingMarks(requests) {
  const m = new Map()
  const of = (name) => {
    if (!m.has(name)) m.set(name, { gone: false, revoke: new Set(), grant: [], detach: new Set(), inl: new Set(), attach: [] })
    return m.get(name)
  }
  for (const r of requests || []) {
    const p = r.payload || {}
    if (!p.user_name) continue
    const x = of(p.user_name)
    if (r.action === 'delete_iam_user') x.gone = true
    else if (r.action === 'revoke_env_access') x.revoke.add(p.environment)
    else if (r.action === 'grant_env_access') x.grant.push({ kind: 'env', name: p.environment, until: p.expires_at || null })
    else if (r.action === 'detach_iam_policies') {
      for (const n of p.policies || []) x.detach.add(n)
      for (const n of p.inline || []) x.inl.add(n)
    } else if (r.action === 'attach_iam_policies') {
      for (const pol of p.policies || []) x.attach.push({ kind: 'pol', name: pol.name, k: String(pol.arn || '').includes('::aws:') ? 'aws' : 'own' })
    }
  }
  return m
}

export { ENVIRONMENTS }
