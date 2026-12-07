import { useState, useEffect, useMemo, useRef, Fragment } from 'react'
import { Link } from 'react-router-dom'
import { supabase } from '../lib/supabase'
import { fetchRows, runWrite } from '../lib/db'
import { requireUser } from '../lib/auth'
import { notify } from '../lib/discord'
import { pendingChanged } from '../lib/pending'
import { elapsedLabel } from '../lib/date'
import {
  FW_TARGETS, FW_SCOPES, FW_DIRECTIONS, FW_PROTOCOLS,
  liveResources, appliesTo, fwState, fwTargets, describeFw, resLabel,
  emptySpec, specError, splitList,
} from '../lib/fwBaseline'
import ErrorBanner from '../components/ErrorBanner'

// 방화벽 기본 룰 — 보안 그룹과 네트워크 ACL이 지켜야 하는 기준을 한곳에서 정한다.
//
// WAF 기본 룰과 같은 틀이고 방향만 다르다. 보안 그룹은 '있으면 안 되는 허용'(금지)을,
// 네트워크 ACL은 '꼭 막혀 있어야 하는 것'(필수)을 정한다. 어긋난 곳은 골라서 한 번에 조치를 신청한다.
//
// 이 화면은 위험을 판정하지 않는다. '지켜짐/어긋남'만 보여 주고, 위반은 보안 점검 결과에 올라간다.

const PER_PAGE = 25
const STATE_META = {
  ok:    { label: '지켜짐', cls: 'ok' },
  drift: { label: '어긋남', cls: 'bad' },
  off:   { label: '사용 안 함', cls: 'off' },
  none:  { label: '대상 없음', cls: 'off' },
}
const SECTION = {
  security_group: '보안 그룹 — 있으면 안 되는 허용 규칙',
  network_acl: '네트워크 ACL — 꼭 막혀 있어야 하는 것',
}
const toggleIn = (arr, set, v) => set(arr.includes(v) ? arr.filter((x) => x !== v) : [...arr, v])

// 휴대폰 폭인지. 칸을 CSS로 감추면 구분줄(colSpan)과 칸 수가 어긋난다 — 아예 그리지 않는다.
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

export default function FwBaseline() {
  const narrow = useNarrow()
  const [rules, setRules] = useState([])
  const [snapshots, setSnapshots] = useState([])
  const [seen, setSeen] = useState([])
  const [pending, setPending] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)

  const [states, setStates] = useState([])
  const [kinds, setKinds] = useState([])
  const [detects, setDetects] = useState([])
  const [q, setQ] = useState('')
  const [page, setPage] = useState(0)
  const [selected, setSelected] = useState(null)
  const [editing, setEditing] = useState(null)   // null | {} (새로) | 기본 룰(수정)
  const [applying, setApplying] = useState(false)
  const [busy, setBusy] = useState(false)

  const fetchAll = async () => {
    setLoading(true)
    const types = Object.keys(FW_TARGETS)
    const [r, s, n, p] = await Promise.all([
      fetchRows(supabase.from('fw_baseline_rules').select('*').order('created_at', { ascending: true }), '방화벽 기본 룰'),
      fetchRows(supabase.from('aws_resource_snapshots').select('*').in('resource_type', types)
        .order('collected_at', { ascending: false }), '보안 그룹 · NACL 목록'),
      fetchRows(supabase.from('aws_resource_seen').select('*').in('resource_type', types), '리소스 확인 기록'),
      fetchRows(supabase.from('aws_requests').select('*').eq('action', 'apply_fw_baseline')
        .in('status', ['pending', 'awaiting_super']), '일괄 조치 신청'),
    ])
    setRules(r.rows); setSnapshots(s.rows); setSeen(n.rows); setPending(p.rows)
    setError(r.error || s.error || n.error || p.error)
    setLoading(false)
  }
  useEffect(() => { fetchAll() }, [])

  const resources = useMemo(() => liveResources(snapshots, seen), [snapshots, seen])
  const collectedAt = seen.map((x) => x.last_seen_at).sort().at(-1)
  const countOf = (type) => resources.filter((r) => r.resource_type === type).length

  // 기본 룰마다 — 해당하는 리소스와 거기서의 상태
  const rows = useMemo(() => rules.map((rule) => {
    const on = resources.filter((r) => appliesTo(rule, r)).map((res) => ({ res, ...fwState(rule, res) }))
    const ok = on.filter((x) => x.state === 'ok').length
    const state = rule.enabled === false ? 'off' : on.length === 0 ? 'none' : ok === on.length ? 'ok' : 'drift'
    return { rule, on, ok, state }
  }), [rules, resources])

  const targets = useMemo(() => fwTargets(resources, rules), [resources, rules])
  const revokeCount = targets.reduce((n, t) => n + t.revoke.length, 0)
  const addCount = targets.reduce((n, t) => n + t.add.length, 0)

  const qq = q.trim().toLowerCase()
  const visible = rows.filter(({ rule, state }) => {
    if (states.length && !states.includes(state === 'none' ? 'ok' : state)) return false
    if (kinds.length && !kinds.includes(rule.target)) return false
    if (detects.length && !detects.includes(rule.detect === false ? 'off' : 'on')) return false
    if (qq && !`${rule.name} ${describeFw(rule)} ${rule.note || ''}`.toLowerCase().includes(qq)) return false
    return true
  })
  const pageCount = Math.max(1, Math.ceil(visible.length / PER_PAGE))
  const shown = visible.slice(page * PER_PAGE, (page + 1) * PER_PAGE)
  useEffect(() => { setPage(0) }, [states, kinds, detects, q])

  const sections = Object.keys(FW_TARGETS)
    .map((key) => ({ key, label: SECTION[key], items: shown.filter((x) => x.rule.target === key) }))
    .filter((s) => s.items.length > 0)

  const count = (f) => rows.filter(f).length
  const sel = rows.find((x) => x.rule.id === selected) || null
  const showWide = !sel && !narrow
  const cols = 3 + (showWide ? 2 : 0)

  const chips = [
    ...states.map((s) => ({ k: `s:${s}`, label: `상태 : ${STATE_META[s].label}`, off: () => toggleIn(states, setStates, s) })),
    ...kinds.map((t) => ({ k: `t:${t}`, label: `대상 : ${FW_TARGETS[t].label}`, off: () => toggleIn(kinds, setKinds, t) })),
    ...detects.map((s) => ({ k: `d:${s}`, label: `이탈 감지 : ${s === 'on' ? '켬' : '끔'}`, off: () => toggleIn(detects, setDetects, s) })),
  ]
  const clearAll = () => { setStates([]); setKinds([]); setDetects([]) }

  const update = async (rule, patch, label) => {
    setBusy(true)
    const me = await requireUser().catch(() => null)
    const res = await runWrite(supabase.from('fw_baseline_rules')
      .update({ ...patch, updated_at: new Date().toISOString(), updated_by_email: me?.email || null }).eq('id', rule.id).select(), label)
    setBusy(false)
    if (!res.ok) { alert(res.error); return }
    await fetchAll()
  }

  const saveRule = async (draft) => {
    setBusy(true)
    let me
    try { me = await requireUser() } catch (e) { setBusy(false); alert(e.message); return }
    const { id, ...row } = draft
    const res = id
      ? await runWrite(supabase.from('fw_baseline_rules')
        .update({ ...row, updated_at: new Date().toISOString(), updated_by_email: me.email }).eq('id', id).select(), '기본 룰 수정')
      : await runWrite(supabase.from('fw_baseline_rules')
        .insert({ ...row, enabled: true, created_by: me.id, created_by_email: me.email, created_at: new Date().toISOString() }).select(), '기본 룰 추가')
    setBusy(false)
    if (!res.ok) { alert(res.error); return }
    setEditing(null)
    await fetchAll()
  }

  const setEnabled = (rule, enabled) => {
    if (!enabled && !confirm(`'${rule.name}'을(를) 기본 룰에서 뺍니다.\n보안 그룹·NACL은 그대로 두고, 어긋나도 더는 점검에서 잡지 않습니다.`)) return
    return update(rule, { enabled }, '기본 룰 변경')
  }

  // chosen — 신청 창에서 고른 것만 남긴 대상
  const submitApply = async (reason, chosen) => {
    setBusy(true)
    let me
    try { me = await requireUser() } catch (e) { setBusy(false); alert(e.message); return }
    const revokes = chosen.reduce((n, t) => n + t.revoke.length, 0)
    const adds = chosen.reduce((n, t) => n + t.add.length, 0)
    const { error: err } = await supabase.from('aws_requests').insert({
      resource_type: 'firewall_baseline', action: 'apply_fw_baseline',
      title: `보안 그룹 · NACL ${chosen.length}개`, payload: { targets: chosen }, reason,
      requester_id: me.id, requester_email: me.email,
    })
    setBusy(false)
    if (err) { alert('신청 실패: ' + err.message); return }
    notify(`📋 **새 신청 접수**\n방화벽 기본 룰 일괄 조치: ${chosen.length}개\n신청자: ${me.email}\n내용: 허용 제거 ${revokes}개 · 거부 추가 ${adds}개\n사유: ${reason}`)
    pendingChanged()
    setApplying(false)
    await fetchAll()
  }

  return (
    <div className="ap-page">
      {editing && (
        <RuleDialog base={editing} resources={resources} taken={rules.filter((r) => r.id !== editing.id).map((r) => r.name)}
          busy={busy} onCancel={() => setEditing(null)} onSave={saveRule} />
      )}
      {applying && (
        <ApplyDialog targets={targets} busy={busy} onCancel={() => setApplying(false)} onSubmit={submitApply} />
      )}

      <div className="sf">
        <div className="ap-head">
          <div className="ap-h1">방화벽 기본 룰</div>
          <div className="ap-h2">보안 그룹과 네트워크 ACL이 지켜야 하는 기준</div>
        </div>

        <div className="ac-sum">
          <div className="ac-sum-c">
            <div className="k">기본 룰</div>
            <div className="v">{count((x) => x.state !== 'off')}</div>
            <div className="sub">사용 안 함 {count((x) => x.state === 'off')}</div>
          </div>
          <div className="ac-sum-c">
            <div className="k">대상</div>
            <div className="v">{resources.length}</div>
            <div className="sub">보안 그룹 {countOf('security_group')} · NACL {countOf('network_acl')}</div>
          </div>
          <div className="ac-sum-c">
            <div className="k">어긋난 곳</div>
            <div className="v">{targets.length}</div>
            <div className="sub">걷어 낼 허용 {revokeCount} · 넣을 거부 {addCount}</div>
          </div>
          <div className="ac-sum-c">
            <div className="k">마지막 수집</div>
            <div className="v sm">{collectedAt ? `${elapsedLabel(collectedAt)} 전` : '기록 없음'}</div>
            <div className="sub">보안 그룹 · NACL을 읽어 온 시각</div>
          </div>
          <div className="ac-sum-c ac-sum-act">
            {pending.length > 0
              ? <Link className="ac-btn" to="/cloud-automation">승인 대기 {pending.length}건 보기</Link>
              : <button className="ac-btn" disabled={targets.length === 0} onClick={() => setApplying(true)}>
                  {targets.length === 0 ? '모두 지켜지고 있습니다' : '어긋난 곳 일괄 조치 신청'}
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
              <div className="ac-fg-t">대상</div>
              {Object.entries(FW_TARGETS).map(([k, m]) => (
                <button key={k} className={`ac-fi ${kinds.includes(k) ? 'on' : ''}`} onClick={() => toggleIn(kinds, setKinds, k)}>
                  <span className="box">{kinds.includes(k) ? '✓' : ''}</span>
                  <span className="l">{m.label} ({m.kind})</span>
                  <span className="c">{count((x) => x.rule.target === k)}</span>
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
                    : '아직 기본 룰이 없습니다. 보안 그룹·NACL이 지켜야 하는 기준을 추가해 주세요.'}
                </div>
              )}

              {!loading && visible.length > 0 && (
                <table className="ac-tbl wb-tbl">
                  <thead>
                    <tr>
                      <th className="c-st">상태</th><th>기본 룰</th>
                      {showWide && <th className="c-type">종류</th>}
                      {showWide && <th className="c-scope">대상</th>}
                      <th className="num c-on">지켜짐</th>
                    </tr>
                  </thead>
                  <tbody>
                    {sections.map((sec) => (
                      <Fragment key={sec.key}>
                        <tr className="ac-grp"><td colSpan={cols}>{sec.label}<span className="cnt">{sec.items.length}개</span></td></tr>
                        {sec.items.map(({ rule, on, ok, state }) => (
                          <tr key={rule.id} className={`${selected === rule.id ? 'sel' : ''} ${state === 'off' ? 'wb-off' : ''}`}
                            onClick={() => setSelected(selected === rule.id ? null : rule.id)}>
                            <td><span className={`wb-st wb-${STATE_META[state].cls}`}><i />{STATE_META[state].label}</span></td>
                            <td className="name">
                              {rule.name}
                              {rule.detect === false && state !== 'off' && <span className="wb-mute">감지 끔</span>}
                              <div className="wb-brief">{describeFw(rule)}</div>
                            </td>
                            {showWide && <td>{FW_TARGETS[rule.target].kind}</td>}
                            {showWide && (
                              <td>
                                {FW_SCOPES[rule.scope || 'ALL'].short}
                                {rule.scope === 'SELECTED' ? ` ${(rule.resource_ids || []).length}` : (rule.except_ids || []).length ? ` (예외 ${rule.except_ids.length})` : ''}
                              </td>
                            )}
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
            <RulePanel row={sel} resources={resources} busy={busy} onClose={() => setSelected(null)}
              onEdit={() => setEditing(sel.rule)} onEnable={(v) => setEnabled(sel.rule, v)}
              onDetect={(v) => update(sel.rule, { detect: v }, '이탈 감지 변경')} />
          )}
        </div>
      </div>
    </div>
  )
}

// 오른쪽 상세 패널 — 내용(무엇을 금지·요구하나) · 적용 현황(어디가 어긋났나)
function RulePanel({ row, resources, busy, onClose, onEdit, onEnable, onDetect }) {
  const { rule, on, state } = row
  const [pane, setPane] = useState('what')
  const ref = useRef(null)
  useEffect(() => {
    setPane(state === 'drift' ? 'where' : 'what')
    ref.current?.scrollIntoView({ block: 'nearest', behavior: 'smooth' })
  }, [rule.id])

  const nameOf = (id) => {
    const r = resources.find((x) => x.resource_id === id)
    return r ? resLabel(r) : `${id} (지금은 없음)`
  }
  const unit = FW_TARGETS[rule.target].unit
  const scopeLine = rule.scope === 'SELECTED'
    ? `선택한 ${unit} — ${(rule.resource_ids || []).map(nameOf).join(', ')}`
    : `모든 ${unit}${(rule.except_ids || []).length ? ` — 예외: ${rule.except_ids.map(nameOf).join(', ')}` : ''}`
  const lines = [
    ['기준', describeFw(rule)],
    ['종류', `${FW_TARGETS[rule.target].label} · ${FW_TARGETS[rule.target].kind}`],
    ['어긋나면', rule.target === 'network_acl' ? '거부 규칙을 넣도록 신청' : '걸리는 허용 규칙을 걷어 내도록 신청'],
    ['적용 대상', scopeLine],
    ['이탈 감지', rule.detect === false ? '끔 — 어긋나도 보안 점검 결과에 올리지 않음' : '켬 — 어긋나면 보안 점검 결과에 올림'],
  ]
  // 어긋난 곳이 먼저 보이게
  const sorted = [...on].sort((a, b) => (a.state === b.state ? 0 : a.state === 'bad' ? -1 : 1))

  return (
    <aside className="ac-side" ref={ref}>
      <div className="ac-side-h">
        <div className="ac-side-t">{rule.name}</div>
        <div className="ac-side-s">{describeFw(rule)}</div>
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
                {rule.enabled === false ? '사용하지 않는 기본 룰이라 아무 데도 요구하지 않습니다.' : `적용 대상에 해당하는 ${unit}이(가) 없습니다.`}
              </div>
            : <div className="sf-items">
                {sorted.map(({ res, state: st, items }) => (
                  <div key={res.resource_id} className="sf-item">
                    <div className="sf-item-top">
                      <span className="sf-item-id" title={res.resource_id}>{res.resource_name}</span>
                      <span className={`wb-st wb-${st === 'ok' ? 'ok' : 'bad'}`}><i />{st === 'ok' ? '지켜짐' : '어긋남'}</span>
                    </div>
                    <div className="sf-item-meta">
                      <span>{res.resource_id}</span>
                    </div>
                    {items.map((it) => (
                      <div key={it.label} className="sf-item-meta"><span className="hd-target-res">{it.label}</span></div>
                    ))}
                  </div>
                ))}
              </div>
        )}
      </div>
    </aside>
  )
}

// 기본 룰 추가·수정
function RuleDialog({ base, resources, taken, busy, onCancel, onSave }) {
  const isEdit = !!base.id
  const [name, setName] = useState(base.name || '')
  const [target, setTarget] = useState(base.target || 'security_group')
  const [spec, setSpec] = useState(() => (base.spec ? { ...base.spec } : emptySpec('security_group')))
  const [cidrText, setCidrText] = useState((base.spec?.cidrs || []).join(', '))
  const [scope, setScope] = useState(base.scope || 'ALL')
  const [ids, setIds] = useState(base.resource_ids || [])
  const [except, setExcept] = useState(base.except_ids || [])
  const [note, setNote] = useState(base.note || '')
  const [detect, setDetect] = useState(base.detect !== false)
  const set = (patch) => setSpec((p) => ({ ...p, ...patch }))
  const pickTarget = (t) => { setTarget(t); setSpec(emptySpec(t)); setCidrText(''); setIds([]); setExcept([]) }

  const full = target === 'security_group' ? { ...spec, cidrs: spec.source === 'outside' ? splitList(cidrText) : [] } : spec
  const err = specError(name, target, full)
  const mine = resources.filter((r) => r.resource_type === target)
  const unit = FW_TARGETS[target].unit
  const isSg = target === 'security_group'

  const submit = () => {
    if (err) return alert(err)
    if (taken.includes(name)) return alert('같은 이름의 기본 룰이 이미 있습니다')
    if (scope === 'SELECTED' && ids.length === 0) return alert(`적용할 ${unit}을(를) 하나 이상 골라 주세요`)
    onSave({
      id: base.id, name, target, spec: full, scope,
      resource_ids: scope === 'SELECTED' ? ids : [], except_ids: scope === 'ALL' ? except : [],
      detect, note: note.trim() || null,
    })
  }

  return (
    <div className="ac-datepop-backdrop" onClick={onCancel}>
      <div className="ac-datepop hd wb-dlg wb-dlg-wide" onClick={(e) => e.stopPropagation()}>
        <div className="hd-title">{isEdit ? '기본 룰 수정' : '기본 룰 추가'}</div>
        <p className="hd-desc">
          저장만으로는 AWS가 바뀌지 않습니다. '일괄 조치 신청'이 승인되어야 보안 그룹·NACL이 바뀝니다.
        </p>

        <div className="ac-form-row">
          <div className="ac-field">
            <label className="ac-label">무엇에 대한 기준인가</label>
            <div className="hd-opts">
              <button className={`hd-opt ${isSg ? 'on' : ''}`} disabled={isEdit} onClick={() => !isSg && pickTarget('security_group')}>보안 그룹 — 금지할 허용</button>
              <button className={`hd-opt ${!isSg ? 'on' : ''}`} disabled={isEdit} onClick={() => isSg && pickTarget('network_acl')}>네트워크 ACL — 꼭 막을 것</button>
            </div>
          </div>
        </div>

        <div className="ac-form-row">
          <div className="ac-field wb-grow">
            <label className="ac-label">이름</label>
            <input className="ac-input" placeholder={isSg ? '예: sg-no-open-ssh' : '예: nacl-deny-db-ports'} value={name} disabled={isEdit}
              onChange={(e) => setName(e.target.value)} />
          </div>
          <div className="ac-field">
            <label className="ac-label">방향</label>
            <select className="ac-input" value={spec.direction} onChange={(e) => set({ direction: e.target.value })}>
              {Object.entries(FW_DIRECTIONS).map(([k, l]) => <option key={k} value={k}>{l}</option>)}
            </select>
          </div>
          <div className="ac-field">
            <label className="ac-label">프로토콜</label>
            <select className="ac-input" value={spec.protocol} onChange={(e) => set({ protocol: e.target.value })}>
              {Object.entries(FW_PROTOCOLS).map(([k, l]) => <option key={k} value={k}>{l}</option>)}
            </select>
          </div>
        </div>

        <div className="ac-form-row">
          <div className="ac-field wb-grow">
            <label className="ac-label">포트 (쉼표로 구분{isSg ? ', 비우면 모든 포트' : ''})</label>
            <input className="ac-input" placeholder="22, 3389, 8000-8100" value={spec.ports} disabled={spec.protocol === 'all'}
              onChange={(e) => set({ ports: e.target.value })} />
          </div>
          {!isSg && (
            <div className="ac-field wb-grow">
              <label className="ac-label">{spec.direction === 'egress' ? '목적지' : '출발지'} 대역</label>
              <input className="ac-input" placeholder="0.0.0.0/0" value={spec.cidr} onChange={(e) => set({ cidr: e.target.value })} />
            </div>
          )}
        </div>

        {isSg && (
          <>
            <div className="ac-form-row">
              <div className="ac-field">
                <label className="ac-label">어디에 연 것을 금지하나</label>
                <div className="hd-opts">
                  <button className={`hd-opt ${spec.source === 'any' ? 'on' : ''}`} onClick={() => set({ source: 'any' })}>인터넷 전체 (0.0.0.0/0)</button>
                  <button className={`hd-opt ${spec.source === 'outside' ? 'on' : ''}`} onClick={() => set({ source: 'outside' })}>허용 대역 밖 전부</button>
                </div>
              </div>
            </div>
            {spec.source === 'outside' && (
              <div className="ac-form-row">
                <div className="ac-field">
                  <label className="ac-label">허용 대역 (쉼표로 구분) — 이 안에만 연 것은 괜찮습니다</label>
                  <input className="ac-input" placeholder="10.0.0.0/8, 198.51.100.0/24" value={cidrText} onChange={(e) => setCidrText(e.target.value)} />
                </div>
              </div>
            )}
          </>
        )}

        <div className={`wb-read ${err ? 'is-err' : ''}`}>
          <b>{err ? '아직 저장할 수 없습니다' : '이 기준은'}</b>
          <span>{err || describeFw({ target, spec: full })}</span>
        </div>

        <div className="ac-form-row">
          <div className="ac-field">
            <label className="ac-label">적용 대상</label>
            <select className="ac-input" value={scope} onChange={(e) => setScope(e.target.value)}>
              <option value="ALL">모든 {unit}</option>
              <option value="SELECTED">선택한 {unit}만</option>
            </select>
          </div>
          <div className="ac-field wb-grow">
            <label className="ac-label">왜 필요한가 (선택)</label>
            <input className="ac-input" placeholder="예: SSH는 사내망에서만 붙는다" value={note} onChange={(e) => setNote(e.target.value)} />
          </div>
        </div>

        <label className="ac-label">{scope === 'SELECTED' ? `적용할 ${unit}` : `예외로 둘 ${unit} (선택) — 고른 곳은 이 기준을 보지 않습니다`}</label>
        <div className="wb-pick fb-pick">
          {mine.length === 0 && <span className="ac-sub">수집된 {unit}이(가) 없습니다.</span>}
          {mine.map((r) => {
            const list = scope === 'SELECTED' ? ids : except
            const setList = scope === 'SELECTED' ? setIds : setExcept
            return (
              <label key={r.resource_id} className="wb-not">
                <input type="checkbox" checked={list.includes(r.resource_id)} onChange={() => toggleIn(list, setList, r.resource_id)} />
                {r.resource_name} <span className="wb-scope">{String(r.resource_id).slice(-6)}</span>
              </label>
            )
          })}
        </div>

        <label className="wb-not wb-detect">
          <input type="checkbox" checked={detect} onChange={(e) => setDetect(e.target.checked)} />
          이탈 감지 — 이 기준에 어긋나면 보안 점검 결과에 올리고 알립니다
        </label>

        <div className="ac-datepop-actions">
          <button className="ac-btn" disabled={busy} onClick={submit}>{busy ? '저장 중...' : isEdit ? '수정' : '추가'}</button>
          <button className="ac-btn ac-btn-secondary" disabled={busy} onClick={onCancel}>취소</button>
        </div>
      </div>
    </div>
  )
}

// 일괄 조치 신청 — 어디서 무엇을 걷어 내고 무엇을 넣는지 보여 주고 사유를 받는다.
// 허용을 걷어 내면 접속이 끊길 수 있다. 고른 것만 신청하고, 안 고른 것은 어긋난 채로 남는다.
function ApplyDialog({ targets, busy, onCancel, onSubmit }) {
  const [reason, setReason] = useState('')
  const itemsOf = (t) => [...t.revoke.map((i) => ['revoke', i]), ...t.add.filter((i) => i.rule_no).map((i) => ['add', i])]
  const keyOf = (t, i) => `${t.resource_id}::${i.label}`
  const [picked, setPicked] = useState(() => targets.flatMap((t) => itemsOf(t).map(([, i]) => keyOf(t, i))))
  const has = (t, i) => picked.includes(keyOf(t, i))
  const toggleRes = (t) => {
    const keys = itemsOf(t).map(([, i]) => keyOf(t, i))
    const all = keys.every((k) => picked.includes(k))
    setPicked(all ? picked.filter((k) => !keys.includes(k)) : [...new Set([...picked, ...keys])])
  }
  const chosen = targets
    .map((t) => ({ ...t, revoke: t.revoke.filter((i) => has(t, i)), add: t.add.filter((i) => i.rule_no && has(t, i)) }))
    .filter((t) => t.revoke.length || t.add.length)
  const revokeCount = chosen.reduce((n, t) => n + t.revoke.length, 0)
  const addCount = chosen.reduce((n, t) => n + t.add.length, 0)

  const submit = () => {
    if (chosen.length === 0) return alert('조치할 것을 하나 이상 골라 주세요')
    if (!reason.trim()) return alert('사유는 필수입니다')
    onSubmit(reason.trim(), chosen)
  }
  return (
    <div className="ac-datepop-backdrop" onClick={onCancel}>
      <div className="ac-datepop hd wb-dlg" onClick={(e) => e.stopPropagation()}>
        <div className="hd-title">어긋난 곳 일괄 조치 신청</div>
        <p className="hd-desc">
          고른 것만 신청합니다 — {chosen.length}곳에서 허용 규칙 {revokeCount}개를 걷어 내고 거부 규칙 {addCount}개를 넣습니다.
          허용을 걷어 내면 그 경로의 접속이 바로 끊깁니다. 최고 관리자 승인 후 적용됩니다.
        </p>

        <div className="wb-targets">
          {targets.map((t) => (
            <div key={t.resource_id} className="hd-target">
              <label className="wb-not hd-target-check">
                <input type="checkbox" checked={itemsOf(t).length > 0 && itemsOf(t).every(([, i]) => has(t, i))} onChange={() => toggleRes(t)} />
                {t.resource_name} <span className="wb-scope">{FW_TARGETS[t.resource_type].unit}</span>
              </label>
              <div className="wb-tpick">
                {itemsOf(t).map(([what, i]) => (
                  <label key={i.label} className="wb-not">
                    <input type="checkbox" checked={has(t, i)} onChange={() => toggleIn(picked, setPicked, keyOf(t, i))} />
                    <span className="hd-target-res">{i.label}</span>
                    <span className="wb-scope">{what === 'revoke' ? '제거' : '추가'} · {i.rules.join(', ')}</span>
                  </label>
                ))}
                {t.add.filter((i) => !i.rule_no).map((i) => (
                  <span key={i.label} className="ac-sub">{i.label} — 직접 번호를 정해 신청해 주세요</span>
                ))}
              </div>
            </div>
          ))}
        </div>

        <div className="ac-form-row">
          <div className="ac-field">
            <label className="ac-label">사유</label>
            <input className="ac-input" autoFocus placeholder="예: 인터넷에 열린 SSH 정리" value={reason}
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
