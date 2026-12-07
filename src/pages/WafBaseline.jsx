import { useState, useEffect, useMemo, useRef, Fragment } from 'react'
import { Link } from 'react-router-dom'
import { supabase } from '../lib/supabase'
import { fetchRows, runWrite } from '../lib/db'
import { requireUser } from '../lib/auth'
import { notify } from '../lib/discord'
import { pendingChanged } from '../lib/pending'
import { elapsedLabel } from '../lib/date'
import {
  BASELINE_KINDS, BASELINE_SCOPES, BASELINE_ACTIONS, MANAGED_GROUPS, FIELDS, POSITIONS, SIZE_OPS,
  liveWebAcls, appliesTo, ruleState, driftTargets, wafRuleName, aclScope,
  ruleKind, actionLabel, describeCondition, describeRule, groupLabel,
  emptyForm, emptyCondition, formError, formToRule, ruleToForm, parseRuleJson,
} from '../lib/wafBaseline'
import ErrorBanner from '../components/ErrorBanner'

// WAF 기본 룰 — 정해 둔 Web ACL에 반드시 있어야 하는 규칙을 한곳에서 정한다.
//
// 신청 화면은 Web ACL 하나에 규칙을 넣는다. 그렇게만 두면 Web ACL이 늘 때마다 누가 무엇을
// 빠뜨렸는지 알 수 없다. 여기서는 반대로 규칙을 먼저 정하고, 그것이 없는 Web ACL을 찾아 채운다.
//
// 규칙은 AWS WAF 규칙 JSON 그대로 담는다. 양식은 그 JSON을 만드는 도구이고, 양식으로 못 만드는
// 규칙은 JSON 탭에서 직접 넣는다(AWS 콘솔의 규칙 JSON 편집기와 같은 형식).
//
// 이 화면은 위험을 판정하지 않는다. '있다/없다/다르다'만 보여 주고, 위반은 보안 점검 결과에 올라간다
// (점검 에이전트가 같은 판정 함수 wafBaseline.js를 쓴다).

const PER_PAGE = 25
const STATE_META = {
  ok:    { label: '적용됨', cls: 'ok' },
  drift: { label: '미적용', cls: 'bad' },
  off:   { label: '사용 안 함', cls: 'off' },
  none:  { label: '대상 없음', cls: 'off' },
}
const ACL_STATE = {
  ok:      { label: '있음', cls: 'ok' },
  missing: { label: '빠짐', cls: 'bad' },
  changed: { label: '다름', cls: 'warn' },
}
const COND_KINDS = [
  { key: 'string', label: '문자열' },
  { key: 'regex', label: '정규식' },
  { key: 'ip', label: 'IP 대역' },
  { key: 'geo', label: '국가' },
  { key: 'sqli', label: 'SQL 인젝션 탐지' },
  { key: 'xss', label: 'XSS 탐지' },
  { key: 'size', label: '크기 제한' },
]
const usesField = (kind) => ['string', 'regex', 'sqli', 'xss', 'size'].includes(kind)
const toggleIn = (arr, set, v) => set(arr.includes(v) ? arr.filter((x) => x !== v) : [...arr, v])
const pretty = (rule) => JSON.stringify(rule, null, 2)
// 표에 보이는 이름. 관리형 묶음은 AWS 이름(AWSManagedRules…)보다 우리말 이름이 먼저 읽힌다.
const titleOf = (b) => (ruleKind(b.rule) === 'managed' ? groupLabel(b.rule.Statement.ManagedRuleGroupStatement.Name) : wafRuleName(b))
const briefOf = (b) => (ruleKind(b.rule) === 'managed' ? wafRuleName(b) : describeCondition(b.rule))

// 휴대폰 폭인지. 칸을 CSS로 감추면 종류 구분줄(colSpan)과 칸 수가 어긋나 빈 칸이 생긴다 — 아예 그리지 않는다.
function useNarrow() {
  const [narrow, setNarrow] = useState(() => window.matchMedia('(max-width: 860px)').matches)
  useEffect(() => {
    const mq = window.matchMedia('(max-width: 860px)')
    const on = () => setNarrow(mq.matches)
    mq.addEventListener('change', on)
    return () => mq.removeEventListener('change', on)
  }, [])
  return narrow
}

export default function WafBaseline() {
  const narrow = useNarrow()
  const [rules, setRules] = useState([])
  const [snapshots, setSnapshots] = useState([])
  const [seen, setSeen] = useState([])
  const [pending, setPending] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)

  const [states, setStates] = useState([])
  const [kinds, setKinds] = useState([])
  const [scopes, setScopes] = useState([])
  const [detects, setDetects] = useState([])
  const [q, setQ] = useState('')
  const [page, setPage] = useState(0)
  const [selected, setSelected] = useState(null)
  const [editing, setEditing] = useState(null)   // null | {} (새로) | 기본 룰(수정)
  const [applying, setApplying] = useState(false)
  const [busy, setBusy] = useState(false)

  const fetchAll = async () => {
    setLoading(true)
    const [r, s, n, p] = await Promise.all([
      fetchRows(supabase.from('waf_baseline_rules').select('*').order('created_at', { ascending: true }), 'WAF 기본 룰'),
      fetchRows(supabase.from('aws_resource_snapshots').select('*').eq('resource_type', 'waf_web_acl')
        .order('collected_at', { ascending: false }), 'Web ACL 목록'),
      fetchRows(supabase.from('aws_resource_seen').select('*').eq('resource_type', 'waf_web_acl'), '리소스 확인 기록'),
      fetchRows(supabase.from('aws_requests').select('*').eq('action', 'apply_waf_baseline')
        .in('status', ['pending', 'awaiting_super']), '일괄 적용 신청'),
    ])
    setRules(r.rows); setSnapshots(s.rows); setSeen(n.rows); setPending(p.rows)
    setError(r.error || s.error || n.error || p.error)
    setLoading(false)
  }
  useEffect(() => { fetchAll() }, [])

  const acls = useMemo(() => liveWebAcls(snapshots, seen), [snapshots, seen])
  // 스냅샷은 값이 바뀔 때만 쌓인다 — '언제 읽어 왔나'는 확인 기록의 시각이다
  const collectedAt = seen.map((x) => x.last_seen_at).sort().at(-1)

  // 기본 룰마다 — 해당하는 Web ACL과 거기서의 상태
  const rows = useMemo(() => rules.map((rule) => {
    const on = acls.filter((a) => appliesTo(rule, a)).map((acl) => ({ acl, ...ruleState(rule, acl) }))
    const ok = on.filter((x) => x.state === 'ok').length
    const state = rule.enabled === false ? 'off' : on.length === 0 ? 'none' : ok === on.length ? 'ok' : 'drift'
    return { rule, on, ok, state, kind: ruleKind(rule.rule) }
  }), [rules, acls])

  const targets = useMemo(() => driftTargets(acls, rules), [acls, rules])
  const addCount = targets.reduce((n, t) => n + t.add.length, 0)
  const fixCount = targets.reduce((n, t) => n + t.fix.length, 0)

  const qq = q.trim().toLowerCase()
  const visible = rows.filter(({ rule, state, kind }) => {
    if (states.length && !states.includes(state === 'none' ? 'ok' : state)) return false
    if (kinds.length && !kinds.includes(kind)) return false
    if (scopes.length && !scopes.includes(rule.scope || 'ALL')) return false
    if (detects.length && !detects.includes(rule.detect === false ? 'off' : 'on')) return false
    if (qq && !`${titleOf(rule)} ${wafRuleName(rule)} ${describeRule(rule.rule)} ${rule.note || ''}`.toLowerCase().includes(qq)) return false
    return true
  })
  const pageCount = Math.max(1, Math.ceil(visible.length / PER_PAGE))
  const shown = visible.slice(page * PER_PAGE, (page + 1) * PER_PAGE)
  useEffect(() => { setPage(0) }, [states, kinds, scopes, detects, q])

  // 종류 구분줄 — 관리형 묶음은 AWS가 내용을 정하고, 직접 만든 규칙은 우리가 정한다
  const sections = [
    { key: 'managed', label: 'AWS 관리형 묶음', items: shown.filter((x) => x.kind === 'managed') },
    { key: 'custom', label: '직접 만든 규칙', items: shown.filter((x) => x.kind !== 'managed') },
  ].filter((s) => s.items.length > 0)

  const count = (f) => rows.filter(f).length
  const sel = rows.find((x) => x.rule.id === selected) || null
  // 오른쪽 패널이 열리면 표가 좁아진다. 종류·대상은 패싯과 패널에도 있으니 먼저 접고, 휴대폰에서는 동작도 접는다.
  const showWide = !sel && !narrow
  const showAction = !narrow
  const cols = 3 + (showWide ? 2 : 0) + (showAction ? 1 : 0)

  const chips = [
    ...states.map((s) => ({ k: `s:${s}`, label: `상태 : ${STATE_META[s].label}`, off: () => toggleIn(states, setStates, s) })),
    ...kinds.map((t) => ({ k: `t:${t}`, label: `종류 : ${BASELINE_KINDS[t].label}`, off: () => toggleIn(kinds, setKinds, t) })),
    ...scopes.map((s) => ({ k: `c:${s}`, label: `대상 : ${BASELINE_SCOPES[s].short}`, off: () => toggleIn(scopes, setScopes, s) })),
    ...detects.map((s) => ({ k: `d:${s}`, label: `이탈 감지 : ${s === 'on' ? '켬' : '끔'}`, off: () => toggleIn(detects, setDetects, s) })),
  ]
  const clearAll = () => { setStates([]); setKinds([]); setScopes([]); setDetects([]) }

  const saveRule = async (draft) => {
    setBusy(true)
    let me
    try { me = await requireUser() } catch (e) { setBusy(false); alert(e.message); return }
    const row = { name: draft.rule.Name, rule: draft.rule, scope: draft.scope, acl_ids: draft.acl_ids, detect: draft.detect, note: draft.note || null }
    const res = draft.id
      ? await runWrite(supabase.from('waf_baseline_rules')
        .update({ ...row, updated_at: new Date().toISOString(), updated_by_email: me.email }).eq('id', draft.id).select(), '기본 룰 수정')
      : await runWrite(supabase.from('waf_baseline_rules')
        .insert({ ...row, enabled: true, created_by: me.id, created_by_email: me.email, created_at: new Date().toISOString() }).select(), '기본 룰 추가')
    setBusy(false)
    if (!res.ok) { alert(res.error); return }
    setEditing(null)
    await fetchAll()
  }

  const setEnabled = async (rule, enabled) => {
    if (!enabled && !confirm(`'${titleOf(rule)}'을(를) 기본 룰에서 뺍니다.\n이미 Web ACL에 들어가 있는 규칙은 그대로 남고, 빠져도 더는 점검에서 잡지 않습니다.`)) return
    setBusy(true)
    const me = await requireUser().catch(() => null)
    const res = await runWrite(supabase.from('waf_baseline_rules')
      .update({ enabled, updated_at: new Date().toISOString(), updated_by_email: me?.email || null }).eq('id', rule.id).select(), '기본 룰 변경')
    setBusy(false)
    if (!res.ok) { alert(res.error); return }
    await fetchAll()
  }

  // chosen — 신청 창에서 고른 것만 남긴 대상
  // 이탈 감지만 켜고 끈다. 규칙 자체와 Web ACL은 그대로다.
  const setDetect = async (rule, detect) => {
    setBusy(true)
    const me = await requireUser().catch(() => null)
    const res = await runWrite(supabase.from('waf_baseline_rules')
      .update({ detect, updated_at: new Date().toISOString(), updated_by_email: me?.email || null }).eq('id', rule.id).select(), '이탈 감지 변경')
    setBusy(false)
    if (!res.ok) { alert(res.error); return }
    await fetchAll()
  }

  const submitApply = async (reason, chosen) => {
    setBusy(true)
    let me
    try { me = await requireUser() } catch (e) { setBusy(false); alert(e.message); return }
    // 신청 시점의 규칙을 그대로 담는다 — 승인한 내용과 적용되는 내용이 같아야 한다.
    const need = new Set(chosen.flatMap((t) => [...t.add, ...t.fix]))
    const payload = {
      targets: chosen,
      rules: rules.filter((r) => r.enabled !== false && need.has(wafRuleName(r))).map((r) => r.rule),
    }
    const adds = chosen.reduce((n, t) => n + t.add.length, 0)
    const fixes = chosen.reduce((n, t) => n + t.fix.length, 0)
    const { error: err } = await supabase.from('aws_requests').insert({
      resource_type: 'waf_web_acl', action: 'apply_waf_baseline',
      title: `Web ACL ${chosen.length}개`, payload, reason,
      requester_id: me.id, requester_email: me.email,
    })
    setBusy(false)
    if (err) { alert('신청 실패: ' + err.message); return }
    notify(`📋 **새 신청 접수**\nWAF 기본 룰 일괄 적용: Web ACL ${chosen.length}개\n신청자: ${me.email}\n내용: 추가 ${adds}개 · 되돌림 ${fixes}개\n사유: ${reason}`)
    pendingChanged()
    setApplying(false)
    await fetchAll()
  }

  return (
    <div className="ap-page">
      {editing && (
        <RuleDialog base={editing} acls={acls} taken={rules.filter((r) => r.id !== editing.id).map(wafRuleName)}
          busy={busy} onCancel={() => setEditing(null)} onSave={saveRule} />
      )}
      {applying && (
        <ApplyDialog targets={targets} busy={busy} onCancel={() => setApplying(false)} onSubmit={submitApply} />
      )}

      <div className="sf">
        <div className="ap-head">
          <div className="ap-h1">WAF 기본 룰</div>
          <div className="ap-h2">정해 둔 Web ACL에 반드시 있어야 하는 규칙</div>
        </div>

        <div className="ac-sum">
          <div className="ac-sum-c">
            <div className="k">기본 룰</div>
            <div className="v">{count((x) => x.state !== 'off')}</div>
            <div className="sub">사용 안 함 {count((x) => x.state === 'off')}</div>
          </div>
          <div className="ac-sum-c">
            <div className="k">Web ACL</div>
            <div className="v">{acls.length}</div>
            <div className="sub">
              리전 {acls.filter((a) => aclScope(a) === 'REGIONAL').length}
              {' · '}글로벌 {acls.filter((a) => aclScope(a) === 'CLOUDFRONT').length}
            </div>
          </div>
          <div className="ac-sum-c">
            <div className="k">미적용 Web ACL</div>
            <div className="v">{targets.length}</div>
            <div className="sub">빠짐 {addCount} · 다름 {fixCount}</div>
          </div>
          <div className="ac-sum-c">
            <div className="k">마지막 수집</div>
            <div className="v sm">{collectedAt ? `${elapsedLabel(collectedAt)} 전` : '기록 없음'}</div>
            <div className="sub">Web ACL을 읽어 온 시각</div>
          </div>
          <div className="ac-sum-c ac-sum-act">
            {pending.length > 0
              ? <Link className="ac-btn" to="/cloud-automation">승인 대기 {pending.length}건 보기</Link>
              : <button className="ac-btn" disabled={targets.length === 0} onClick={() => setApplying(true)}>
                  {targets.length === 0 ? '모두 적용되어 있습니다' : '빠진 곳에 일괄 적용 신청'}
                </button>}
          </div>
        </div>

        <ErrorBanner message={error} onRetry={fetchAll} />

        <div className={`ac-shell ${sel ? 'has-side' : ''}`}>
          <aside className="ac-facets">
            <div className="ac-fg">
              <div className="ac-fg-t">상태</div>
              {['ok', 'drift', 'off'].map((k) => (
                <button key={k} className={`ac-fi ${states.includes(k) ? 'on' : ''}`} onClick={() => toggleIn(states, setStates, k)}>
                  <span className="box">{states.includes(k) ? '✓' : ''}</span>
                  <span className={`ac-sw wb-sw-${STATE_META[k].cls}`} />
                  <span className="l">{STATE_META[k].label}</span>
                  <span className="c">{count((x) => (x.state === 'none' ? 'ok' : x.state) === k)}</span>
                </button>
              ))}
            </div>
            <div className="ac-fg">
              <div className="ac-fg-t">종류</div>
              {/* 아홉 가지를 다 늘어놓으면 0이 줄줄이 달린다 — 지금 있는 종류만 보여 준다 */}
              {Object.entries(BASELINE_KINDS).filter(([k]) => count((x) => x.kind === k) > 0 || kinds.includes(k)).map(([k, m]) => (
                <button key={k} className={`ac-fi ${kinds.includes(k) ? 'on' : ''}`} onClick={() => toggleIn(kinds, setKinds, k)}>
                  <span className="box">{kinds.includes(k) ? '✓' : ''}</span>
                  <span className="l">{m.label}</span>
                  <span className="c">{count((x) => x.kind === k)}</span>
                </button>
              ))}
            </div>
            <div className="ac-fg">
              <div className="ac-fg-t">이탈 감지</div>
              {[['on', '켬'], ['off', '끔']].map(([k, label]) => (
                <button key={k} className={`ac-fi ${detects.includes(k) ? 'on' : ''}`} onClick={() => toggleIn(detects, setDetects, k)}>
                  <span className="box">{detects.includes(k) ? '✓' : ''}</span>
                  <span className="l">{label}</span>
                  <span className="c">{count((x) => (x.rule.detect === false ? 'off' : 'on') === k)}</span>
                </button>
              ))}
            </div>
            <div className="ac-fg">
              <div className="ac-fg-t">적용 대상</div>
              {Object.entries(BASELINE_SCOPES).map(([k, m]) => (
                <button key={k} className={`ac-fi ${scopes.includes(k) ? 'on' : ''}`} onClick={() => toggleIn(scopes, setScopes, k)}>
                  <span className="box">{scopes.includes(k) ? '✓' : ''}</span>
                  <span className="l">{m.short}</span>
                  <span className="c">{count((x) => (x.rule.scope || 'ALL') === k)}</span>
                </button>
              ))}
            </div>
          </aside>

          <div className="ac-main">
            <div className="ac-tb">
              <input className="ac-tb-s" placeholder="규칙 이름 또는 내용으로 검색" value={q} onChange={(e) => setQ(e.target.value)} />
              <button className="ac-btn wb-add" onClick={() => setEditing({})}>기본 룰 추가</button>
            </div>

            <div className="ac-chips">
              <span className="lead">기본 룰 {rows.length}개 중 <b>{visible.length}개</b></span>
              {chips.map((c) => (
                <button key={c.k} className="ac-chip" onClick={c.off}>{c.label}<span className="x">×</span></button>
              ))}
              {chips.length > 0 && <button className="ac-clr" onClick={clearAll}>모두 해제</button>}
            </div>

            <div className="ac-tw">
              {loading && <div className="ac-empty">불러오는 중…</div>}
              {!loading && visible.length === 0 && (
                <div className="ac-empty">
                  {chips.length > 0 || qq
                    ? <>조건에 맞는 기본 룰이 없습니다. <button className="ac-clr" onClick={() => { clearAll(); setQ('') }}>모두 해제</button></>
                    : '아직 기본 룰이 없습니다. Web ACL에 꼭 있어야 하는 규칙을 추가해 주세요.'}
                </div>
              )}

              {!loading && visible.length > 0 && (
                <table className="ac-tbl wb-tbl">
                  <thead>
                    <tr>
                      <th className="c-st">상태</th><th>기본 룰</th>
                      {showWide && <th className="c-type">종류</th>}
                      {showAction && <th className="c-act">동작</th>}
                      {showWide && <th className="c-scope">대상</th>}
                      <th className="num c-on">적용 현황</th>
                    </tr>
                  </thead>
                  <tbody>
                    {sections.map((sec) => (
                      <Fragment key={sec.key}>
                        <tr className="ac-grp"><td colSpan={cols}>{sec.label}<span className="cnt">{sec.items.length}개</span></td></tr>
                        {sec.items.map(({ rule, on, ok, state, kind }) => (
                          <tr key={rule.id} className={`${selected === rule.id ? 'sel' : ''} ${state === 'off' ? 'wb-off' : ''}`}
                            onClick={() => setSelected(selected === rule.id ? null : rule.id)}>
                            <td><span className={`wb-st wb-${STATE_META[state].cls}`}><i />{STATE_META[state].label}</span></td>
                            <td className="name">
                              {titleOf(rule)}
                              {rule.detect === false && state !== 'off' && <span className="wb-mute">감지 끔</span>}
                              <div className="wb-brief">{briefOf(rule)}</div>
                            </td>
                            {showWide && <td>{BASELINE_KINDS[kind].label}</td>}
                            {showAction && <td>{actionLabel(rule.rule).replace('묶음 규칙대로 ', '')}</td>}
                            {showWide && <td>{BASELINE_SCOPES[rule.scope || 'ALL']?.short}{rule.scope === 'SELECTED' ? ` ${(rule.acl_ids || []).length}` : ''}</td>}
                            <td className={`num ${state === 'drift' ? 'old' : ''}`}>
                              {state === 'off' ? '–' : `${ok} / ${on.length}`}
                            </td>
                          </tr>
                        ))}
                      </Fragment>
                    ))}
                  </tbody>
                </table>
              )}
            </div>

            {visible.length > 0 && (
              <div className="ac-foot">
                <span>{visible.length}개 중 {page * PER_PAGE + 1}–{Math.min((page + 1) * PER_PAGE, visible.length)}개</span>
                <span className="pg">
                  <span>{page + 1} / {pageCount}</span>
                  <button className="pgb" disabled={page === 0} onClick={() => setPage((p) => p - 1)}>‹</button>
                  <button className="pgb" disabled={page + 1 >= pageCount} onClick={() => setPage((p) => p + 1)}>›</button>
                </span>
              </div>
            )}
          </div>

          {sel && (
            <RulePanel row={sel} acls={acls} busy={busy} onClose={() => setSelected(null)}
              onEdit={() => setEditing(sel.rule)} onEnable={(v) => setEnabled(sel.rule, v)} onDetect={(v) => setDetect(sel.rule, v)} />
          )}
        </div>
      </div>
    </div>
  )
}

// 오른쪽 상세 패널 — 내용(무엇을 어떻게 하나) · 적용 현황(어느 Web ACL에 있나) · JSON(AWS에 들어가는 그대로).
function RulePanel({ row, acls, busy, onClose, onEdit, onEnable, onDetect }) {
  const { rule, on, state, kind } = row
  const [pane, setPane] = useState('what')
  const ref = useRef(null)
  useEffect(() => {
    setPane(state === 'drift' ? 'where' : 'what')
    ref.current?.scrollIntoView({ block: 'nearest', behavior: 'smooth' })
  }, [rule.id])

  const picked = rule.scope === 'SELECTED'
    ? (rule.acl_ids || []).map((id) => acls.find((a) => a.resource_id === id)?.resource_name || `${id.slice(0, 8)}… (지금은 없음)`).join(', ')
    : null
  const lines = [
    ['조건', describeCondition(rule.rule)],
    ['동작', actionLabel(rule.rule)],
    ['종류', BASELINE_KINDS[kind].label],
    ['적용 대상', picked ? `선택한 Web ACL — ${picked}` : BASELINE_SCOPES[rule.scope || 'ALL']?.label],
    ['이탈 감지', rule.detect === false ? '끔 — 빠지거나 달라져도 보안 점검 결과에 올리지 않음' : '켬 — 빠지거나 달라지면 보안 점검 결과에 올림'],
    ['Web ACL 안의 이름', wafRuleName(rule)],
  ]

  return (
    <aside className="ac-side" ref={ref}>
      <div className="ac-side-h">
        <div className="ac-side-t">{titleOf(rule)}</div>
        <div className="ac-side-s">{briefOf(rule)}</div>
        <div className="ac-side-badges">
          <span className={`wb-st wb-${STATE_META[state].cls}`}><i />{STATE_META[state].label}</span>
        </div>
        <button className="ac-side-x" onClick={onClose} aria-label="닫기">×</button>
      </div>

      <div className="ac-side-tabs">
        <button className={`ac-side-tab ${pane === 'what' ? 'on' : ''}`} onClick={() => setPane('what')}>내용</button>
        <button className={`ac-side-tab ${pane === 'where' ? 'on' : ''}`} onClick={() => setPane('where')}>
          적용 현황 <span className="n">{on.length}</span>
        </button>
        <button className={`ac-side-tab ${pane === 'json' ? 'on' : ''}`} onClick={() => setPane('json')}>JSON</button>
      </div>

      <div className="ac-side-b">
        {pane === 'what' && (
          <>
            {rule.note && <div className="sf-why">{rule.note}</div>}
            {lines.map(([k, v]) => (
              <div key={k} className="sf-ref"><span className="t wb-k">{k}</span><span className="wb-v">{v}</span></div>
            ))}
            <div className="sf-item-meta wb-by">
              <span>{rule.created_by_email || '만든 사람 모름'} · {new Date(rule.created_at).toLocaleDateString('ko-KR')} 추가</span>
              {rule.updated_at && <span>{rule.updated_by_email} · {new Date(rule.updated_at).toLocaleDateString('ko-KR')} 수정</span>}
            </div>
            <div className="sf-item-acts">
              <button className="sf-act" disabled={busy} onClick={onEdit}>수정</button>
              {rule.enabled !== false && (
                <button className="sf-act" disabled={busy} onClick={() => onDetect(rule.detect === false)}>
                  {rule.detect === false ? '이탈 감지 켜기' : '이탈 감지 끄기'}
                </button>
              )}
              {rule.enabled === false
                ? <button className="sf-act sf-act-fix" disabled={busy} onClick={() => onEnable(true)}>다시 사용</button>
                : <button className="sf-act" disabled={busy} onClick={() => onEnable(false)}>기본 룰에서 빼기</button>}
            </div>
          </>
        )}

        {pane === 'where' && (
          on.length === 0
            ? <div className="ac-side-none-b">
                {rule.enabled === false ? '사용하지 않는 기본 룰이라 어느 Web ACL에도 요구하지 않습니다.' : '적용 대상에 해당하는 Web ACL이 없습니다.'}
              </div>
            : <div className="sf-items">
                {on.map(({ acl, state: st, why }) => (
                  <div key={acl.resource_id} className="sf-item">
                    <div className="sf-item-top">
                      <span className="sf-item-id" title={acl.resource_id}>{acl.resource_name}</span>
                      <span className={`wb-st wb-${ACL_STATE[st].cls}`}><i />{ACL_STATE[st].label}</span>
                    </div>
                    <div className="sf-item-meta">
                      <span>{BASELINE_SCOPES[aclScope(acl)].short}</span>
                      <span>규칙 {(acl.raw_data?.Rules || []).length}개</span>
                      {why && st !== 'ok' && <span>{why}</span>}
                    </div>
                  </div>
                ))}
              </div>
        )}

        {pane === 'json' && <pre className="wb-json">{pretty(rule.rule)}</pre>}
      </div>
    </aside>
  )
}

// 기본 룰 추가·수정. 양식과 JSON은 같은 규칙의 두 모습이다 — 탭을 오갈 때 서로 옮겨 적는다.
function RuleDialog({ base, acls, taken, busy, onCancel, onSave }) {
  const isEdit = !!base.id
  const initForm = isEdit ? ruleToForm(base.rule) : emptyForm()
  // 양식이 담지 못하는 규칙(JSON으로 넣은 복잡한 조건)은 JSON으로만 고친다
  const [mode, setMode] = useState(initForm ? 'form' : 'json')
  const [f, setF] = useState(initForm || emptyForm())
  const [text, setText] = useState(isEdit ? pretty(base.rule) : '')
  const [scope, setScope] = useState(base.scope || 'ALL')
  const [aclIds, setAclIds] = useState(base.acl_ids || [])
  const [note, setNote] = useState(base.note || '')
  const [detect, setDetect] = useState(base.detect !== false)
  const set = (patch) => setF((p) => ({ ...p, ...patch }))
  const setCond = (i, patch) => setF((p) => ({ ...p, conditions: p.conditions.map((c, n) => (n === i ? { ...c, ...patch } : c)) }))

  // 지금 입력으로 만들어지는 규칙. 아래 '풀이'와 저장이 같은 값을 쓴다.
  const current = () => {
    if (mode === 'json') return parseRuleJson(text)
    const err = formError(f)
    return err ? { error: err } : { rule: formToRule(f) }
  }
  const now = current()

  const toJson = () => { setText(pretty(formToRule(f))); setMode('json') }
  const toForm = () => {
    if (!text.trim()) { setMode('form'); return }
    const p = parseRuleJson(text)
    if (p.error) return alert(p.error)
    const back = ruleToForm(p.rule)
    if (!back) return alert('이 규칙은 양식으로 표현할 수 없습니다. JSON에서 고쳐 주세요.\n(묶음 안의 묶음, 양식에 없는 조건·동작이 들어 있습니다)')
    setF(back); setMode('form')
  }

  const submit = () => {
    if (now.error) return alert(now.error)
    const name = now.rule.Name
    if (isEdit && name !== wafRuleName(base)) return alert('규칙 이름은 바꿀 수 없습니다. Web ACL에 이미 그 이름으로 들어가 있습니다.')
    if (taken.includes(name)) return alert('같은 이름의 규칙이 이미 기본 룰에 있습니다')
    if (scope === 'SELECTED' && aclIds.length === 0) return alert('적용할 Web ACL을 하나 이상 골라 주세요')
    onSave({ id: base.id, rule: now.rule, scope, acl_ids: scope === 'SELECTED' ? aclIds : [], detect, note: note.trim() })
  }

  return (
    <div className="ac-datepop-backdrop" onClick={onCancel}>
      <div className="ac-datepop hd wb-dlg wb-dlg-wide" onClick={(e) => e.stopPropagation()}>
        <div className="hd-title">{isEdit ? '기본 룰 수정' : '기본 룰 추가'}</div>
        <p className="hd-desc">
          저장만으로는 AWS가 바뀌지 않습니다. '일괄 적용 신청'이 승인되어야 Web ACL에 들어갑니다.
        </p>

        <div className="wb-modes">
          <button className={`hd-opt ${mode === 'form' ? 'on' : ''}`} onClick={() => mode !== 'form' && toForm()}>양식으로 만들기</button>
          <button className={`hd-opt ${mode === 'json' ? 'on' : ''}`} onClick={() => mode !== 'json' && toJson()}>JSON 직접 입력</button>
        </div>

        {mode === 'form' && (
          <>
            <div className="ac-form-row">
              <div className="ac-field">
                <label className="ac-label">규칙의 종류</label>
                <div className="hd-opts">
                  <button className={`hd-opt ${!f.managed ? 'on' : ''}`} disabled={isEdit} onClick={() => set({ managed: false })}>직접 만드는 규칙</button>
                  <button className={`hd-opt ${f.managed ? 'on' : ''}`} disabled={isEdit} onClick={() => set({ managed: true, action: 'block' })}>AWS 관리형 묶음</button>
                </div>
              </div>
            </div>

            {f.managed ? (
              <div className="ac-form-row">
                <div className="ac-field">
                  <label className="ac-label">규칙 묶음</label>
                  <select className="ac-input" value={f.group} disabled={isEdit} onChange={(e) => set({ group: e.target.value })}>
                    {MANAGED_GROUPS.map((g) => <option key={g.name} value={g.name}>{g.label}</option>)}
                  </select>
                </div>
                <div className="ac-field">
                  <label className="ac-label">동작</label>
                  <select className="ac-input" value={f.action} onChange={(e) => set({ action: e.target.value })}>
                    <option value="block">묶음 규칙대로 차단</option>
                    <option value="count">집계만 (막지 않음)</option>
                  </select>
                </div>
              </div>
            ) : (
              <>
                <div className="ac-form-row">
                  <div className="ac-field">
                    <label className="ac-label">규칙 이름</label>
                    <input className="ac-input" placeholder="예: base-block-admin-path" value={f.name} disabled={isEdit}
                      onChange={(e) => set({ name: e.target.value })} />
                  </div>
                </div>

                <label className="ac-label">조건</label>
                {f.conditions.length > 1 && (
                  <div className="hd-opts wb-match">
                    <button className={`hd-opt ${f.match === 'all' ? 'on' : ''}`} onClick={() => set({ match: 'all' })}>모두 만족할 때</button>
                    <button className={`hd-opt ${f.match === 'any' ? 'on' : ''}`} onClick={() => set({ match: 'any' })}>하나라도 만족할 때</button>
                  </div>
                )}
                <div className="wb-conds">
                  {f.conditions.map((c, i) => (
                    <div key={i} className="wb-cond">
                      <div className="wb-cond-h">
                        <select className="ac-input" value={c.kind} onChange={(e) => setCond(i, { kind: e.target.value })}>
                          {COND_KINDS.map((k) => <option key={k.key} value={k.key}>{k.label}</option>)}
                        </select>
                        <label className="wb-not" title="이 조건에 해당하지 않는 요청을 고릅니다">
                          <input type="checkbox" checked={c.not} onChange={(e) => setCond(i, { not: e.target.checked })} />
                          아닌 경우
                        </label>
                        <button className="sf-act" onClick={() => set({ conditions: f.conditions.filter((_, n) => n !== i) })}>삭제</button>
                      </div>
                      <div className="ac-form-row wb-cond-b">
                        {usesField(c.kind) && (
                          <div className="ac-field">
                            <label className="ac-label">검사 대상</label>
                            <select className="ac-input" value={c.field} onChange={(e) => setCond(i, { field: e.target.value })}>
                              {FIELDS.map((x) => <option key={x.key} value={x.key}>{x.label}</option>)}
                            </select>
                          </div>
                        )}
                        {usesField(c.kind) && c.field === 'header' && (
                          <div className="ac-field">
                            <label className="ac-label">헤더 이름</label>
                            <input className="ac-input" placeholder="예: User-Agent" value={c.header_name} onChange={(e) => setCond(i, { header_name: e.target.value })} />
                          </div>
                        )}
                        {c.kind === 'string' && (
                          <div className="ac-field">
                            <label className="ac-label">위치</label>
                            <select className="ac-input" value={c.position} onChange={(e) => setCond(i, { position: e.target.value })}>
                              {POSITIONS.map((x) => <option key={x.key} value={x.key}>{x.label}</option>)}
                            </select>
                          </div>
                        )}
                        {(c.kind === 'string' || c.kind === 'regex') && (
                          <div className="ac-field wb-grow">
                            <label className="ac-label">{c.kind === 'regex' ? '정규식' : '찾을 문자열'}</label>
                            <input className="ac-input" placeholder={c.kind === 'regex' ? '예: (?i)(union|select).*from' : '예: /admin'}
                              value={c.pattern} onChange={(e) => setCond(i, { pattern: e.target.value })} />
                          </div>
                        )}
                        {c.kind === 'ip' && (
                          <div className="ac-field wb-grow">
                            <label className="ac-label">IP 대역 (쉼표로 구분)</label>
                            <input className="ac-input" placeholder="198.51.100.0/24, 203.0.113.7" value={c.cidrs} onChange={(e) => setCond(i, { cidrs: e.target.value })} />
                          </div>
                        )}
                        {c.kind === 'geo' && (
                          <div className="ac-field wb-grow">
                            <label className="ac-label">나라 코드 (두 글자, 쉼표로 구분)</label>
                            <input className="ac-input" placeholder="KR, US, JP" value={c.countries} onChange={(e) => setCond(i, { countries: e.target.value })} />
                          </div>
                        )}
                        {c.kind === 'size' && (
                          <>
                            <div className="ac-field">
                              <label className="ac-label">크기 (바이트)</label>
                              <input className="ac-input" type="number" value={c.size} onChange={(e) => setCond(i, { size: e.target.value })} />
                            </div>
                            <div className="ac-field">
                              <label className="ac-label">비교</label>
                              <select className="ac-input" value={c.op} onChange={(e) => setCond(i, { op: e.target.value })}>
                                {SIZE_OPS.map((x) => <option key={x.key} value={x.key}>{x.label}</option>)}
                              </select>
                            </div>
                          </>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
                <button className="sf-act wb-addcond" onClick={() => set({ conditions: [...f.conditions, emptyCondition()] })}>+ 조건 추가</button>

                <div className="ac-form-row wb-rate">
                  <label className="wb-not">
                    <input type="checkbox" checked={f.rate} onChange={(e) => set({ rate: e.target.checked })} />
                    속도 제한 — {f.conditions.length ? '위 조건의 요청이' : '모든 요청이'} 한 IP에서 5분에
                  </label>
                  <input className="ac-input wb-limit" type="number" disabled={!f.rate} value={f.limit} onChange={(e) => set({ limit: e.target.value })} />
                  <span className="wb-not">건을 넘을 때만</span>
                </div>

                <div className="ac-form-row">
                  <div className="ac-field">
                    <label className="ac-label">동작</label>
                    <div className="hd-opts">
                      {Object.entries(BASELINE_ACTIONS).map(([k, m]) => (
                        <button key={k} className={`hd-opt ${f.action === k ? 'on' : ''}`} onClick={() => set({ action: k })}>{m.label}</button>
                      ))}
                    </div>
                  </div>
                </div>
              </>
            )}
          </>
        )}

        {mode === 'json' && (
          <div className="ac-form-row">
            <div className="ac-field">
              <label className="ac-label">규칙 JSON — AWS 콘솔의 규칙 JSON 편집기와 같은 형식</label>
              <textarea className="ac-input wb-jsonin" spellCheck={false} value={text} onChange={(e) => setText(e.target.value)}
                placeholder={'{\n  "Name": "base-block-outside-kr",\n  "Statement": { "NotStatement": { "Statement": { "GeoMatchStatement": { "CountryCodes": ["KR"] } } } },\n  "Action": { "Block": {} }\n}'} />
              <p className="ac-sub wb-hint">
                순서(Priority)는 적용할 때 매기므로 적지 않아도 됩니다. IP 대역은
                {' '}<code>{'{ "IPSetReferenceStatement": { "ARN": "@ipset", "Addresses": ["198.51.100.0/24"] } }'}</code> 로 적으면
                적용할 때 Web ACL마다 IP 세트를 만들어 줍니다.
              </p>
            </div>
          </div>
        )}

        {/* 지금 입력이 어떤 규칙이 되는지. 양식이든 JSON이든 같은 풀이를 거친다 */}
        <div className={`wb-read ${now.error ? 'is-err' : ''}`}>
          <b>{now.error ? '아직 저장할 수 없습니다' : '이 규칙은'}</b>
          <span>{now.error || describeRule(now.rule)}</span>
        </div>

        <div className="ac-form-row">
          <div className="ac-field">
            <label className="ac-label">적용 대상</label>
            <select className="ac-input" value={scope} onChange={(e) => setScope(e.target.value)}>
              {Object.entries(BASELINE_SCOPES).map(([k, m]) => <option key={k} value={k}>{m.label}</option>)}
            </select>
          </div>
          <div className="ac-field wb-grow">
            <label className="ac-label">왜 필요한가 (선택)</label>
            <input className="ac-input" placeholder="예: 관리자 경로는 사내망에서만 열어야 함" value={note} onChange={(e) => setNote(e.target.value)} />
          </div>
        </div>
        {scope === 'SELECTED' && (
          <div className="wb-pick">
            {acls.length === 0 && <span className="ac-sub">수집된 Web ACL이 없습니다.</span>}
            {acls.map((a) => (
              <label key={a.resource_id} className="wb-not">
                <input type="checkbox" checked={aclIds.includes(a.resource_id)} onChange={() => toggleIn(aclIds, setAclIds, a.resource_id)} />
                {a.resource_name} <span className="wb-scope">{BASELINE_SCOPES[aclScope(a)].short}</span>
              </label>
            ))}
          </div>
        )}

        <label className="wb-not wb-detect">
          <input type="checkbox" checked={detect} onChange={(e) => setDetect(e.target.checked)} />
          이탈 감지 — 이 규칙이 빠지거나 달라지면 보안 점검 결과에 올리고 알립니다
        </label>

        <div className="ac-datepop-actions">
          <button className="ac-btn" disabled={busy} onClick={submit}>{busy ? '저장 중...' : isEdit ? '수정' : '추가'}</button>
          <button className="ac-btn ac-btn-secondary" disabled={busy} onClick={onCancel}>취소</button>
        </div>
      </div>
    </div>
  )
}

// 일괄 적용 신청 — 어느 Web ACL에 무엇이 들어가는지 보여 주고 사유를 받는다.
// 여러 Web ACL에 한꺼번에 걸리는 변경이라 최고 관리자 승인까지 거친다(aws-request-apply가 강제).
//
// 전부 한꺼번에 넣지 않아도 된다. 서비스마다 사정이 달라 "이 Web ACL은 이번에 빼자", "이 규칙은 다음에"가 생긴다 —
// 고른 것만 신청에 담고, 안 고른 것은 어긋난 채로 남아 다음에 다시 신청할 수 있다.
function ApplyDialog({ targets, busy, onCancel, onSubmit }) {
  const [reason, setReason] = useState('')
  const keyOf = (t, name) => `${t.web_acl_id}::${name}`
  const namesOf = (t) => [...t.add, ...t.fix]
  const [picked, setPicked] = useState(() => targets.flatMap((t) => namesOf(t).map((n) => keyOf(t, n))))
  const has = (t, n) => picked.includes(keyOf(t, n))
  const toggleAcl = (t) => {
    const keys = namesOf(t).map((n) => keyOf(t, n))
    const all = keys.every((k) => picked.includes(k))
    setPicked(all ? picked.filter((k) => !keys.includes(k)) : [...new Set([...picked, ...keys])])
  }
  const chosen = targets
    .map((t) => ({ ...t, add: t.add.filter((n) => has(t, n)), fix: t.fix.filter((n) => has(t, n)) }))
    .filter((t) => t.add.length || t.fix.length)
  const addCount = chosen.reduce((n, t) => n + t.add.length, 0)
  const fixCount = chosen.reduce((n, t) => n + t.fix.length, 0)

  const submit = () => {
    if (chosen.length === 0) return alert('적용할 것을 하나 이상 골라 주세요')
    if (!reason.trim()) return alert('사유는 필수입니다')
    onSubmit(reason.trim(), chosen)
  }
  return (
    <div className="ac-datepop-backdrop" onClick={onCancel}>
      <div className="ac-datepop hd wb-dlg" onClick={(e) => e.stopPropagation()}>
        <div className="hd-title">빠진 곳에 일괄 적용 신청</div>
        <p className="hd-desc">
          고른 것만 신청합니다 — Web ACL {chosen.length}개에 규칙 {addCount}개를 넣고 {fixCount}개를 정해 둔 대로 되돌립니다.
          기본 룰은 맨 앞 순서에 들어가고 기존 규칙은 그대로 둡니다. 최고 관리자 승인 후 적용됩니다.
        </p>

        <div className="wb-targets">
          {targets.map((t) => (
            <div key={t.web_acl_id} className="hd-target">
              <label className="wb-not hd-target-check">
                <input type="checkbox" checked={namesOf(t).every((n) => has(t, n))} onChange={() => toggleAcl(t)} />
                {t.web_acl_name} <span className="wb-scope">{BASELINE_SCOPES[t.scope].short}</span>
              </label>
              <div className="wb-tpick">
                {[...t.add.map((n) => [n, '추가']), ...t.fix.map((n) => [n, '되돌림'])].map(([n, what]) => (
                  <label key={n} className="wb-not">
                    <input type="checkbox" checked={has(t, n)} onChange={() => toggleIn(picked, setPicked, keyOf(t, n))} />
                    <span className="hd-target-res">{n}</span><span className="wb-scope">{what}</span>
                  </label>
                ))}
              </div>
            </div>
          ))}
        </div>

        {addCount > 0 && (
          <p className="ac-sub wb-cost">
            요금: 규칙 1개당 월 $1씩, 모두 월 ${addCount}가 늘어납니다. 2027년 2월 1일부터는 규칙 수 요금이 없어집니다.
          </p>
        )}

        <div className="ac-form-row">
          <div className="ac-field">
            <label className="ac-label">사유</label>
            <input className="ac-input" autoFocus placeholder="예: 신규 Web ACL에 공통 규칙 누락" value={reason}
              onChange={(e) => setReason(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && submit()} />
          </div>
        </div>

        <div className="ac-datepop-actions">
          <button className="ac-btn" disabled={busy} onClick={submit}>{busy ? '신청 중...' : '신청'}</button>
          <button className="ac-btn ac-btn-secondary" disabled={busy} onClick={onCancel}>취소</button>
        </div>
      </div>
    </div>
  )
}
