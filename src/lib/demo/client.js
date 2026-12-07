// 체험 모드용 가짜 Supabase 클라이언트 — 화면들이 쓰는 만큼만 흉내 낸다.
//
// 화면 코드는 그대로 두고 supabase.js가 이걸 대신 내보낸다. 데이터는 메모리에만 있어
// 승인·신청·보류를 하면 화면 안에서는 진짜처럼 이어지고, 새로 고침하면 처음 예시로 돌아간다.
//
// 예시 데이터(data.json)는 실제 DB의 모양을 본떠 계정 번호·리소스 ID·이름·이메일·IP를
// 전부 가짜로 바꾼 것이다. 날짜는 불러올 때 '마지막 점검이 몇 시간 전'이 되도록 당긴다 —
// 그대로 두면 체험하는 날마다 '마지막 점검 한 달 전'처럼 낡아 보인다.
//
// 체험 중이 아닐 때는 이 파일도 data.json도 내려받지 않는다(supabase.js가 동적으로 부른다).

const ISO = /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}/
const db = {}
let guest = null
let users = []

function shiftDates(v, ms) {
  if (Array.isArray(v)) return v.map((x) => shiftDates(x, ms))
  if (v && typeof v === 'object') {
    const o = {}
    for (const [k, x] of Object.entries(v)) o[k] = shiftDates(x, ms)
    return o
  }
  if (typeof v === 'string' && ISO.test(v)) {
    const t = Date.parse(v)
    return Number.isNaN(t) ? v : new Date(t + ms).toISOString()
  }
  return v
}

// 처음 쓸 때 한 번만 내려받는다. 이 파일은 일반 사용자 번들에도 들어가므로(supabase.js가
// 고르기만 한다) 불러오는 순간 받으면 체험하지 않는 사람도 예시 데이터를 받게 된다.
let loading = null
export const ready = () => (loading ??= import('./data.json').then(({ default: data }) => {
  const latest = Math.max(...data.tables.scan_runs.map((r) => Date.parse(r.started_at)))
  const ms = (Date.now() - 3 * 3600e3) - latest   // 마지막 점검 = 3시간 전
  for (const [name, rows] of Object.entries(data.tables)) db[name] = shiftDates(rows, ms)
  users = shiftDates(data.users, ms)
  guest = users.find((u) => u.id === data.guest_id)
}))

export const demoUsers = () => users
export const demoTable = (name) => (db[name] ??= [])

// 값 비교 — 날짜는 시각으로, 나머지는 그대로. 시간대 표기가 섞여 있어도('+00:00'·'Z') 맞게 비교된다.
const cmp = (a, b) => {
  if (a == null && b == null) return 0
  if (a == null) return -1
  if (b == null) return 1
  if (typeof a === 'string' && typeof b === 'string' && ISO.test(a) && ISO.test(b)) return Date.parse(a) - Date.parse(b)
  return a < b ? -1 : a > b ? 1 : 0
}
const copy = (r) => structuredClone(r)

class Query {
  constructor(table) {
    this.table = table
    this.op = 'select'
    this.filters = []
    this.orders = []
    this.cols = '*'
    this.count = null
    this.head = false
    this.lim = null
    this.rng = null
    this.one = null       // 'single' | 'maybe'
    this.values = null
    this.returning = false
  }

  select(cols = '*', opts = {}) {
    if (this.op === 'select') {
      this.cols = cols
      this.count = opts.count || null
      this.head = !!opts.head
    } else {
      this.returning = true
    }
    return this
  }
  insert(values) { this.op = 'insert'; this.values = values; return this }
  update(values) { this.op = 'update'; this.values = values; return this }
  delete() { this.op = 'delete'; return this }

  eq(c, v) { this.filters.push((r) => cmp(r[c], v) === 0); return this }
  neq(c, v) { this.filters.push((r) => cmp(r[c], v) !== 0); return this }
  gt(c, v) { this.filters.push((r) => r[c] != null && cmp(r[c], v) > 0); return this }
  gte(c, v) { this.filters.push((r) => r[c] != null && cmp(r[c], v) >= 0); return this }
  lt(c, v) { this.filters.push((r) => r[c] != null && cmp(r[c], v) < 0); return this }
  lte(c, v) { this.filters.push((r) => r[c] != null && cmp(r[c], v) <= 0); return this }
  in(c, arr) { this.filters.push((r) => arr.some((v) => cmp(r[c], v) === 0)); return this }
  is(c, v) { this.filters.push((r) => (v === null ? r[c] == null : r[c] === v)); return this }
  not(c, op, v) {
    const q = new Query(this.table)
    q[op](c, v)
    const f = q.filters[0]
    this.filters.push((r) => !f(r))
    return this
  }
  match(obj) { for (const [c, v] of Object.entries(obj)) this.eq(c, v); return this }

  order(c, { ascending = true, nullsFirst } = {}) {
    // Postgres 기본: 오름차순이면 null이 뒤, 내림차순이면 null이 앞
    const nf = nullsFirst ?? !ascending
    this.orders.push({ c, ascending, nf })
    return this
  }
  limit(n) { this.lim = n; return this }
  range(a, b) { this.rng = [a, b]; return this }
  single() { this.one = 'single'; return this }
  maybeSingle() { this.one = 'maybe'; return this }

  then(ok, fail) { return this.run().then(ok, fail) }

  async run() {
    await ready()
    const rows = demoTable(this.table)
    const hit = (r) => this.filters.every((f) => f(r))

    if (this.op === 'insert') {
      const list = (Array.isArray(this.values) ? this.values : [this.values]).map((v) => ({
        id: crypto.randomUUID(), payload: {}, status: 'pending', requested_at: new Date().toISOString(), ...copy(v),
      }))
      rows.unshift(...list)
      return this.finish(list)
    }
    if (this.op === 'update') {
      const changed = rows.filter(hit)
      for (const r of changed) Object.assign(r, copy(this.values))
      return this.finish(changed)
    }
    if (this.op === 'delete') {
      const gone = rows.filter(hit)
      db[this.table] = rows.filter((r) => !hit(r))
      return this.finish(gone)
    }

    let out = rows.filter(hit)
    for (const { c, ascending, nf } of [...this.orders].reverse()) {
      out = [...out].sort((a, b) => {
        if (a[c] == null || b[c] == null) {
          if (a[c] == null && b[c] == null) return 0
          return (a[c] == null) === nf ? -1 : 1
        }
        return ascending ? cmp(a[c], b[c]) : cmp(b[c], a[c])
      })
    }
    const total = out.length
    if (this.rng) out = out.slice(this.rng[0], this.rng[1] + 1)
    if (this.lim != null) out = out.slice(0, this.lim)
    if (this.head) return { data: null, error: null, count: total }
    return this.finish(out, total)
  }

  finish(list, total = list.length) {
    let data = list.map((r) => this.project(r))
    if (this.op !== 'select' && !this.returning) data = null
    if (this.one) {
      if (data.length > 1 || (this.one === 'single' && data.length === 0)) {
        return { data: null, error: { message: '행이 하나가 아닙니다' }, count: null }
      }
      data = data[0] ?? null
    }
    return { data, error: null, count: this.count ? total : null }
  }

  project(r) {
    if (this.cols === '*' || !this.cols) return copy(r)
    const o = {}
    for (const c of this.cols.split(',').map((s) => s.trim()).filter(Boolean)) o[c] = copy(r[c] ?? null)
    return o
  }
}

// 데이터베이스 함수(rpc) — 화면이 부르는 넷만
const RPC = {
  // 승인 이력 달력: 날짜(한국 시각)별 처리 건수
  aws_request_day_counts() {
    const days = new Map()
    for (const r of demoTable('aws_requests')) {
      if (!['applied', 'rejected', 'failed', 'cancelled'].includes(r.status)) continue
      const day = new Date(Date.parse(r.requested_at) + 9 * 3600e3).toISOString().slice(0, 10)
      const d = days.get(day) || { day, n: 0, bad: 0, applied: 0, rejected: 0, failed: 0, cancelled: 0, actions: {} }
      d.n++
      d[r.status]++
      if (r.status === 'failed' || r.status === 'rejected') d.bad++
      d.actions[r.action] = (d.actions[r.action] || 0) + 1
      days.set(day, d)
    }
    return [...days.values()]
  },
  hold_finding({ finding_id, kind, days, reason }) {
    if (!reason?.trim()) throw new Error('사유가 필요합니다')
    const max = kind === 'defer' ? 92 : 365
    if (!days || days < 1 || days > max) throw new Error(`기간은 1일에서 ${max}일 사이여야 합니다`)
    const f = demoTable('scan_findings').find((x) => x.id === finding_id)
    if (!f) return false
    Object.assign(f, { hold_kind: kind, hold_until: new Date(Date.now() + days * 864e5).toISOString(),
      hold_reason: reason.trim(), hold_by: guest?.email, hold_at: new Date().toISOString() })
    return true
  },
  release_finding({ finding_id }) {
    const f = demoTable('scan_findings').find((x) => x.id === finding_id)
    if (!f) return false
    Object.assign(f, { hold_kind: null, hold_until: null, hold_reason: null, hold_by: null, hold_at: null })
    return true
  },
  // 취약점 스캔(숨김 화면)의 KEV 조회 — 체험에는 지식 베이스가 없다
  lookup_knowledge() { return [] },
}

const session = () => (guest ? { access_token: 'demo', user: { id: guest.id, email: guest.email } } : null)

export function createDemoClient() {
  return {
    from: (table) => new Query(table),
    rpc: async (name, args = {}) => {
      await ready()
      try {
        return { data: RPC[name] ? RPC[name](args) : null, error: RPC[name] ? null : { message: `${name} 없음` } }
      } catch (e) {
        return { data: null, error: { message: e.message } }
      }
    },
    auth: {
      getSession: async () => { await ready(); return { data: { session: session() }, error: null } },
      getUser: async () => { await ready(); return { data: { user: session()?.user ?? null }, error: null } },
      onAuthStateChange: () => ({ data: { subscription: { unsubscribe() {} } } }),
      // 체험 중에는 로그인 화면이 안 뜨지만, 혹시 불리면 체험 계정 그대로
      signInWithPassword: async () => ({ data: { session: session() }, error: null }),
      signOut: async () => ({ error: null }),
    },
  }
}
