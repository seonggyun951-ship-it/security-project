import { useEffect, useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { supabase } from '../lib/supabase'
import { fetchRows } from '../lib/db'
import { requireUser } from '../lib/auth'
import { pendingChanged } from '../lib/pending'
import { notify, summarizePayload } from '../lib/discord'
import { ACTION_LABEL } from '../lib/aws'
import { checkRequest } from '../lib/rules'
import ErrorBanner from '../components/ErrorBanner'
import Icon from '../components/Icon'
import {
  FW_TYPES, KIND, DIR, SVC, peerKind, peerHint, toGroups, ruleText, sigOf,
  buildRule, buildRequests, pendingMarks,
} from '../lib/firewall'

// 방화벽 관리 — 보안 그룹과 네트워크 ACL을 한곳에서 본다.
//
// 같은 데이터를 네 가지 방식으로 본다: 목록 + 상세 / 전체 규칙 한 표 / VPC 보드 / 포트 표.
// 어느 화면에서 고치든 고친 것(삭제 예정 · 추가 예정)은 한데 모이고, 아래 바에서 한 번에 신청한다.
// 신청은 기존 네 가지(규칙 추가 · 삭제)로 나가서 승인 화면과 적용은 그대로다.
//
// 여기서는 위험 · 주의를 판정하지 않는다. 그건 보안 점검 한 곳에서만 한다.
// 포트 표의 '모든 주소'는 판정이 아니라 규칙에 적힌 대역을 그대로 읽어 준 것이다.

const VIEWS = [['split', '목록 + 상세', 'split'], ['all', '전체 규칙', 'list'], ['board', 'VPC 보드', 'board'], ['matrix', '포트 표', 'grid']]
const ICON = { sg: 'shield', nacl: 'grid' }
const VIEW_KEY = 'fm_view'
const PAGE = 25 // 목록은 한 번에 25개씩 그린다
const WAITING = ['pending', 'awaiting_super']
const RULE_ACTIONS = ['add_rules', 'delete_sg_rules', 'add_nacl_rules', 'delete_nacl_rules']
const key = (gid, d, i) => `${gid}|${d}|${i}`

function ago(ts) {
  const m = Math.max(0, Math.round((Date.now() - Date.parse(ts)) / 60000))
  if (!Number.isFinite(m)) return ''
  if (m < 1) return '방금'
  if (m < 60) return `${m}분 전`
  const h = Math.round(m / 60)
  return h < 48 ? `${h}시간 전` : `${Math.round(h / 24)}일 전`
}

// ── 규칙 한 줄. wide = 방향 · 번호 · 동작 칸까지 있는 넓은 표(전체 규칙) ──

function Lead({ g, r, wide }) {
  if (g.t === 'nacl') {
    return (
      <>
        <td className="fm-num fm-mono">{r.fixed ? '끝' : r.no}</td>
        <td><span className={`fm-act ${r.act === '허용' ? 'allow' : 'deny'}`}>{r.act}</span></td>
      </>
    )
  }
  if (!wide) return null
  return (
    <>
      <td className="fm-num fm-dim">–</td>
      <td><span className="fm-act allow">허용</span></td>
    </>
  )
}

function Cells({ r }) {
  return (
    <>
      <td><span className="fm-pb">{r.proto}</span></td>
      <td><span className="fm-port">{r.ports}</span>{SVC[r.ports] && <span className="fm-hint">{SVC[r.ports]}</span>}</td>
    </>
  )
}

function DelBtn({ c, k, gone }) {
  return gone
    ? <button className="fm-xb u" onClick={() => c.on.undo(k)} aria-label="삭제 취소" title="삭제 취소"><Icon name="undo" /></button>
    : <button className="fm-xb" onClick={() => c.on.del(k)} aria-label="이 규칙 삭제" title="이 규칙 삭제"><Icon name="trash" /></button>
}

// 승인을 기다리는 삭제 신청에 이미 걸려 있는 규칙인가
const isWaiting = (c, g, r) => !!r.raw && !!c.marks.del.get(g.id)?.has(sigOf(g.t, r.raw))

function Row({ c, g, d, r, i, wide }) {
  const k = key(g.id, d, i)
  const gone = c.dels.has(k)
  const waiting = isWaiting(c, g, r)
  return (
    <tr className={`fm-r ${gone ? 'gone' : ''}`}>
      {wide && <td><span className="fm-dirc"><Icon name={d} />{DIR[d]}</span></td>}
      <Lead g={g} r={r} wide={wide} />
      <Cells r={r} />
      <td>
        <span className="fm-peer fm-mono">{r.peer}</span><span className="fm-hint">{peerHint(r.peer)}</span>
        {gone && <span className="fm-tag del">삭제 예정</span>}
        {waiting && <span className="fm-tag wait">삭제 승인 대기</span>}
        {r.locked && <span className="fm-hint">{r.locked}</span>}
      </td>
      <td className="fm-x">{r.raw && !waiting && <DelBtn c={c} k={k} gone={gone} />}</td>
    </tr>
  )
}

// 내가 방금 담은 추가(n = 담은 순번)와, 이미 신청해 승인을 기다리는 추가(n 없음)
function NewRow({ c, g, dir, r, n, wide }) {
  const mine = n !== undefined
  return (
    <tr className={`fm-r ${mine ? 'fresh' : 'pend'}`}>
      {wide && <td><span className="fm-dirc"><Icon name={dir} />{DIR[dir]}</span></td>}
      <Lead g={g} r={r} wide={wide} />
      <Cells r={r} />
      <td>
        <span className="fm-peer fm-mono">{r.peer}</span><span className="fm-hint">{peerHint(r.peer)}</span>
        <span className={`fm-tag ${mine ? 'new' : 'wait'}`}>{mine ? '추가 예정' : '추가 승인 대기'}</span>
      </td>
      <td className="fm-x">
        {mine && <button className="fm-xb u" onClick={() => c.on.unadd(n)} aria-label="추가 취소" title="추가 취소"><Icon name="undo" /></button>}
      </td>
    </tr>
  )
}

const addsOf = (c, g, d) => c.adds.map((a, n) => [a, n]).filter(([a]) => a.gid === g.id && (!d || a.dir === d))
const pendOf = (c, g, d) => (c.marks.add.get(g.id) || []).filter((p) => !d || p.dir === d)
const changed = (c, g) => [...c.dels].some((k) => k.startsWith(g.id + '|')) || c.adds.some((a) => a.gid === g.id)
const formOn = (c, g, d) => !!c.form && c.form.gid === g.id && c.form.dir === d

function RuleForm({ c, g, d }) {
  const nacl = g.t === 'nacl'
  const [f, setF] = useState({ proto: 'tcp', port: '', peer: '', no: '', act: 'allow' })
  const [err, setErr] = useState('')
  const set = (patch) => { setF((v) => ({ ...v, ...patch })); setErr('') }
  const save = () => {
    const res = buildRule(g, d, f)
    if (res.error) return setErr(res.error)
    if (nacl && c.adds.some((a) => a.gid === g.id && a.dir === d && a.rule.no === res.rule.no)) return setErr(`${res.rule.no}번은 방금 담은 규칙이 쓰고 있습니다`)
    c.on.add(g.id, d, res.rule)
  }
  const onKey = (e) => { if (e.key === 'Enter') save() }
  return (
    <div className="fm-form">
      {nacl && (
        <>
          <label>번호<input className="w-s" inputMode="numeric" placeholder="95" autoFocus value={f.no} onChange={(e) => set({ no: e.target.value })} onKeyDown={onKey} /></label>
          <label>동작
            <select className="w-s" value={f.act} onChange={(e) => set({ act: e.target.value })}>
              <option value="allow">허용</option><option value="deny">거부</option>
            </select>
          </label>
        </>
      )}
      <label>프로토콜
        <select className="w-s" value={f.proto} onChange={(e) => set({ proto: e.target.value })}>
          <option value="tcp">TCP</option><option value="udp">UDP</option><option value="-1">전체</option>
        </select>
      </label>
      <label>포트
        <input className="w-s" placeholder="443" autoFocus={!nacl} disabled={f.proto === '-1'}
          value={f.proto === '-1' ? '' : f.port} onChange={(e) => set({ port: e.target.value })} onKeyDown={onKey} />
      </label>
      <label>{d === 'in' ? '출발지' : '목적지'} 대역
        <input placeholder="10.45.0.0/16" value={f.peer} onChange={(e) => set({ peer: e.target.value })} onKeyDown={onKey} />
      </label>
      <button className="fm-btn pri sm" onClick={save}>담기</button>
      <button className="fm-btn sm" onClick={c.on.cancel}>취소</button>
      {err && <div className="err">{err}</div>}
    </div>
  )
}

function More({ c }) {
  const left = c.total - c.list.length
  return left > 0 ? <button className="fm-more" onClick={c.on.more}>더 보기 · {left}개 남음</button> : null
}

// ── 1 목록 + 상세 ──

function Section({ c, g, d }) {
  const nacl = g.t === 'nacl'
  const mine = addsOf(c, g, d), pend = pendOf(c, g, d)
  const empty = g[d].length + mine.length + pend.length === 0
  return (
    <div className="fm-sec">
      <div className="fm-sh">
        <h3><Icon name={d} />{DIR[d]} <span className="n">{g[d].length}</span></h3>
        <p>{d === 'in' ? '밖에서 들어오는 통신' : '안에서 나가는 통신'}</p>
      </div>
      <div className="fm-rules">
        <div className="fm-rw">
          <table>
            <thead>
              <tr>
                {nacl && <><th className="fm-num">번호</th><th>동작</th></>}
                <th>프로토콜</th><th>포트</th><th>{d === 'in' ? '출발지' : '목적지'}</th><th></th>
              </tr>
            </thead>
            <tbody>
              {g[d].map((r, i) => <Row key={i} c={c} g={g} d={d} r={r} i={i} />)}
              {pend.map((r, i) => <NewRow key={`p${i}`} c={c} g={g} dir={d} r={r} />)}
              {mine.map(([a, n]) => <NewRow key={`n${n}`} c={c} g={g} dir={d} r={a.rule} n={n} />)}
              {empty && <tr><td colSpan={6} className="fm-nil">규칙이 없습니다</td></tr>}
            </tbody>
          </table>
        </div>
        {formOn(c, g, d)
          ? <RuleForm c={c} g={g} d={d} />
          : <button className="fm-addrow" onClick={() => c.on.form(g.id, d)}><Icon name="plus" />규칙 추가</button>}
      </div>
    </div>
  )
}

function Split({ c }) {
  const g = c.groups.find((x) => x.id === c.sel)
  return (
    <>
      <section className="fm-card">
        <div className="fm-lb">
          {c.list.map((x) => (
            <button key={x.id} className={`fm-it ${x.id === c.sel ? 'on' : ''}`} onClick={() => c.on.open(x.id)}>
              <span className="fm-tile"><Icon name={ICON[x.t]} /></span>
              <span className="fm-tx"><span className="fm-nm">{x.name}</span><span className="fm-sb">{x.vpc} · {KIND[x.t]}</span></span>
              {changed(c, x) && <span className="fm-dot" title="신청 안 한 변경이 있습니다" />}
              <span className="fm-cnt"><Icon name="in" /><b>{x.in.length}</b><Icon name="out" /><b>{x.out.length}</b></span>
            </button>
          ))}
          {c.total === 0 && <div className="fm-nil">조건에 맞는 방화벽이 없습니다</div>}
          <More c={c} />
        </div>
        <div className="fm-lf">{c.groups.length}개 중 {c.total}개</div>
      </section>
      <section className="fm-card">
        <div className="fm-scroll">
          {g ? (
            <>
              <button className="fm-btn sm fm-back" onClick={c.on.back}><Icon name="back" />목록</button>
              <div className="fm-dh">
                <span className="fm-tile"><Icon name={ICON[g.t]} /></span>
                <div style={{ minWidth: 0 }}>
                  <h2>{g.name}</h2>
                  <div className="fm-idline">
                    <span className="fm-mono">{g.id}</span>
                    <button onClick={() => c.on.copy(g.id)} aria-label="ID 복사" title="ID 복사"><Icon name="copy" /></button>
                  </div>
                  <div className="fm-chips">
                    <span className="fm-chip"><b>종류</b>{KIND[g.t]}</span>
                    <span className="fm-chip"><b>VPC</b>{g.vpc}</span>
                    {g.use && <span className="fm-chip"><b>쓰는 곳</b>{g.use}</span>}
                  </div>
                  {g.desc && <p className="fm-desc">{g.desc}</p>}
                </div>
              </div>
              <Section c={c} g={g} d="in" />
              <Section c={c} g={g} d="out" />
              <div className="fm-pad-b" />
            </>
          ) : <div className="fm-nil">왼쪽에서 방화벽을 고르세요</div>}
        </div>
      </section>
    </>
  )
}

// ── 2 전체 규칙 한 표: 그룹을 누르지 않아도 규칙이 다 펼쳐져 있다. 찾으면 걸리는 규칙만 남는다 ──

function All({ c }) {
  const q = c.q.toLowerCase()
  return (
    <section className="fm-card">
      <div className="fm-scroll">
        <table className="fm-all">
          <thead>
            <tr><th>방향</th><th className="fm-num">번호</th><th>동작</th><th>프로토콜</th><th>포트</th><th>출발지 · 목적지</th><th></th></tr>
          </thead>
          {c.list.map((g) => {
            const whole = !q || c.meta(g).includes(q)
            const f = ['in', 'out'].find((d) => formOn(c, g, d))
            return (
              <tbody key={g.id}>
                <tr className="fm-gh">
                  <td colSpan={7}>
                    <div className="in">
                      <span className="fm-tile s"><Icon name={ICON[g.t]} /></span>
                      <button className="nmb" onClick={() => c.on.open(g.id)}>{g.name}</button>
                      <span className="sbt">{KIND[g.t]} · {g.vpc}</span>
                      {changed(c, g) && <span className="fm-dot" />}
                      <span className="fm-sp" />
                      <button className="fm-btn lnk sm" onClick={() => c.on.form(g.id, 'in')}><Icon name="plus" />인바운드</button>
                      <button className="fm-btn lnk sm" onClick={() => c.on.form(g.id, 'out')}><Icon name="plus" />아웃바운드</button>
                    </div>
                  </td>
                </tr>
                {f && <tr><td colSpan={7} className="fm-form-td"><RuleForm c={c} g={g} d={f} /></td></tr>}
                {['in', 'out'].flatMap((d) => g[d].map((r, i) => (
                  whole || ruleText(r).toLowerCase().includes(q) ? <Row key={`${d}${i}`} c={c} g={g} d={d} r={r} i={i} wide /> : null)))}
                {pendOf(c, g).map((r, i) => <NewRow key={`p${i}`} c={c} g={g} dir={r.dir} r={r} wide />)}
                {addsOf(c, g).map(([a, n]) => <NewRow key={`n${n}`} c={c} g={g} dir={a.dir} r={a.rule} n={n} wide />)}
              </tbody>
            )
          })}
          {c.total === 0 && <tbody><tr><td colSpan={7} className="fm-nil">조건에 맞는 규칙이 없습니다</td></tr></tbody>}
        </table>
        <More c={c} />
        <div className="fm-pad-b" />
      </div>
    </section>
  )
}

// ── 3 VPC 보드: VPC마다 세로줄, 방화벽은 카드. 카드 안에 인바운드 규칙이 바로 보인다 ──

function Board({ c }) {
  const vpcs = [...new Set(c.list.map((g) => g.vpc))].sort()
  return (
    <div className="fm-board">
      {vpcs.map((v) => {
        const items = c.list.filter((g) => g.vpc === v)
        return (
          <div className="fm-col" key={v}>
            <div className="fm-colh"><Icon name="net" />{v}<span>{items.length}</span></div>
            {items.map((g) => (
              <div className="fm-gc" key={g.id}>
                <div className="fm-gch">
                  <span className="fm-tile"><Icon name={ICON[g.t]} /></span>
                  <span className="fm-tx"><span className="fm-nm">{g.name}</span><span className="fm-sb">{KIND[g.t]}</span></span>
                  {changed(c, g) && <span className="fm-dot" />}
                </div>
                {g.in.map((r, i) => {
                  const k = key(g.id, 'in', i), gone = c.dels.has(k), waiting = isWaiting(c, g, r)
                  return (
                    <div className={`fm-ln ${gone ? 'gone' : ''}`} key={i}>
                      {g.t === 'nacl' && <span className={`fm-act ${r.act === '허용' ? 'allow' : 'deny'}`}>{r.act}</span>}
                      <span className="fm-port">{r.ports}</span>
                      <span className="fm-peer fm-mono" title={r.peer}>{r.peer}</span>
                      {waiting && <span className="fm-tag wait">승인 대기</span>}
                      {r.raw && !waiting && <DelBtn c={c} k={k} gone={gone} />}
                    </div>
                  )
                })}
                {pendOf(c, g, 'in').map((r, i) => (
                  <div className="fm-ln pend" key={`p${i}`}>
                    <span className="fm-port">{r.ports}</span><span className="fm-peer fm-mono">{r.peer}</span>
                    <span className="fm-tag wait">추가 승인 대기</span>
                  </div>
                ))}
                {addsOf(c, g, 'in').map(([a, n]) => (
                  <div className="fm-ln fresh" key={`n${n}`}>
                    <span className="fm-port">{a.rule.ports}</span><span className="fm-peer fm-mono">{a.rule.peer}</span>
                    <span className="fm-tag new">추가 예정</span>
                    <button className="fm-xb u" onClick={() => c.on.unadd(n)} aria-label="추가 취소"><Icon name="undo" /></button>
                  </div>
                ))}
                {formOn(c, g, 'in') && <RuleForm c={c} g={g} d="in" />}
                <div className="fm-gcf">
                  <span>아웃바운드 {g.out.length}</span><span className="fm-sp" />
                  <button className="fm-btn lnk sm" onClick={() => c.on.form(g.id, 'in')}><Icon name="plus" />추가</button>
                  <button className="fm-btn lnk sm" onClick={() => c.on.open(g.id)}>열기<Icon name="arrow" /></button>
                </div>
              </div>
            ))}
          </div>
        )
      })}
      {c.total === 0 && <div className="fm-nil" style={{ flex: 1 }}>조건에 맞는 방화벽이 없습니다</div>}
      {c.total > c.list.length && <div className="fm-col"><More c={c} /></div>}
    </div>
  )
}

// ── 4 포트 표: 가로는 포트, 세로는 방화벽. 그 포트로 들어오는 통신을 어디에 열어 두었는지 ──

function Matrix({ c }) {
  const ports = useMemo(() => {
    const freq = {}
    for (const g of c.groups) for (const r of g.in) if (/^\d+$/.test(r.ports)) freq[r.ports] = (freq[r.ports] || 0) + 1
    // 많이 쓰는 포트 순으로 고르되, 원격 접속 포트(22)는 드물어도 늘 보이게 둔다
    return [...new Set([...Object.keys(freq).sort((a, b) => freq[b] - freq[a]).slice(0, 10), ...(freq[22] ? ['22'] : [])])].sort((a, b) => a - b)
  }, [c.groups])
  // '전체 포트' 규칙은 칸마다 되풀이하지 않고 이름 옆에 한 번만 적는다(보안 그룹).
  // NACL은 먼저 걸리는 규칙을 봐야 해서 그대로 센다.
  const hit = (r, p, nacl) => r.ports === p || (nacl && r.ports === '전체')
    || (/^\d+-\d+$/.test(r.ports) && +r.ports.split('-')[0] <= +p && +p <= +r.ports.split('-')[1])
  const cell = (g, p) => {
    const rs = g.in.filter((r) => hit(r, p, g.t === 'nacl'))
    if (!rs.length) return <span className="fm-empty">·</span>
    const title = rs.map(ruleText).join('\n')
    if (g.t === 'nacl') {
      const first = [...rs].sort((a, b) => a.no - b.no)[0]
      return <button className={`fm-cell ${first.act === '허용' ? 'ca' : 'cd'}`} onClick={() => c.on.open(g.id)} title={title}>{first.act}</button>
    }
    const kinds = rs.map((r) => peerKind(r.peer))
    const n = (k) => kinds.filter((x) => x === k).length
    const [cls, label] = kinds.includes('any') ? ['c1', '모든 주소'] : kinds.includes('public') ? ['c2', `공인 ${n('public')}`]
      : kinds.includes('private') ? ['c3', `사설 ${n('private')}`] : ['c3', '그룹']
    return <button className={`fm-cell ${cls}`} onClick={() => c.on.open(g.id)} title={title}>{label}</button>
  }
  const sec = (t) => {
    const items = c.list.filter((g) => g.t === t)
    if (!items.length) return null
    return (
      <>
        <tr className="gl"><td colSpan={ports.length + 1}>{KIND[t]} {items.length}</td></tr>
        {items.map((g) => {
          const wide = g.t === 'sg' && g.in.find((x) => x.ports === '전체')
          return (
            <tr className="fm-r" key={g.id}>
              <td>
                <button className="gn" onClick={() => c.on.open(g.id)}>
                  <span className="fm-tile s"><Icon name={ICON[g.t]} /></span>
                  <span className="fm-tx">
                    <span className="fm-nm">{g.name}</span>
                    <span className="fm-sb">{g.vpc}{wide && <span className="fm-chip">전체 포트 · {peerHint(wide.peer)}</span>}</span>
                  </span>
                  {changed(c, g) && <span className="fm-dot" />}
                </button>
              </td>
              {ports.map((p) => <td key={p}>{cell(g, p)}</td>)}
            </tr>
          )
        })}
      </>
    )
  }
  return (
    <section className="fm-card">
      <div className="fm-legend">
        <b>보안 그룹</b>
        <span><i className="fm-cell c1">모든 주소</i>0.0.0.0/0에 엶</span>
        <span><i className="fm-cell c2">공인 n</i>공인 대역 n곳</span>
        <span><i className="fm-cell c3">사설 n</i>사설 대역 n곳</span>
        <b>NACL</b>
        <span><i className="fm-cell ca">허용</i><i className="fm-cell cd">거부</i>먼저 걸리는 규칙</span>
        <span className="fm-sp" /><span>칸을 누르면 그 방화벽이 열립니다</span>
      </div>
      <div className="fm-scroll">
        <table className="fm-mx">
          <thead><tr><th>인바운드로 연 포트</th>{ports.map((p) => <th key={p}><b>{p}</b>{SVC[p] || ''}</th>)}</tr></thead>
          <tbody>
            {sec('sg')}{sec('nacl')}
            {c.total === 0 && <tr><td colSpan={ports.length + 1} className="fm-nil">조건에 맞는 방화벽이 없습니다</td></tr>}
          </tbody>
        </table>
        <More c={c} />
        <div className="fm-pad-b" />
      </div>
    </section>
  )
}

// ── 신청 확인 창 ──

function Review({ items, total, hasDelete, busy, onClose, onSubmit }) {
  const [reason, setReason] = useState('')
  const blocked = items.some((x) => x.reqs.some((r) => r.check?.verdict === 'reject'))
  const go = () => { if (reason.trim() && !blocked && !busy) onSubmit(reason.trim()) }
  return (
    <div className="fm-mask" onClick={(e) => { if (e.target === e.currentTarget && !busy) onClose() }}>
      <div className="fm-dlg" role="dialog" aria-label="변경 신청">
        <h3>변경 신청</h3>
        <p>
          방화벽 {items.length}곳의 규칙 {total}건을 한 번에 신청합니다.
          {hasDelete && ' 삭제는 최고 관리자 승인이 필요하고, 적용되면 그 경로의 통신이 바로 끊깁니다.'}
        </p>
        {items.map(({ g, dels, adds, reqs }) => (
          <div className="fm-cg" key={g.id}>
            <h4>{g.name} <span>{KIND[g.t]}</span></h4>
            {dels.map(([d, r], i) => <div key={`d${i}`}><span className="fm-tag del">삭제</span>{DIR[d]} <span className="fm-mono">{ruleText(r)}</span></div>)}
            {adds.map((a, i) => <div key={`a${i}`}><span className="fm-tag new">추가</span>{DIR[a.dir]} <span className="fm-mono">{ruleText(a.rule)}</span></div>)}
            {reqs.flatMap((r) => r.check?.findings || []).filter((f) => f.severity !== 'ok').map((f, i) => {
              const hard = f.severity === 'high' || f.severity === 'critical'
              return (
                <div key={`f${i}`} className={`fm-find ${hard ? 'bad' : 'warn'}`}>
                  <b>{hard ? '이대로는 접수되지 않습니다' : '사유와 함께 승인자에게 넘어갑니다'}</b>
                  <span>{f.title}{f.why ? ` — ${f.why}` : ''}</span>
                </div>
              )
            })}
          </div>
        ))}
        <label htmlFor="fm-why">사유</label>
        <input id="fm-why" autoFocus placeholder="예: 쓰지 않는 점검용 포트 정리" value={reason}
          onChange={(e) => setReason(e.target.value)} onKeyDown={(e) => { if (e.key === 'Enter') go() }} />
        {blocked && <div className="fm-blocked">접수되지 않는 규칙이 있습니다. 돌아가서 그 규칙을 빼거나 고쳐 주세요.</div>}
        <div className="ft">
          <button className="fm-btn" onClick={onClose} disabled={busy}>돌아가기</button>
          <button className="fm-btn pri" onClick={go} disabled={busy || blocked || !reason.trim()}>{busy ? '신청 중...' : '신청'}</button>
        </div>
      </div>
    </div>
  )
}

export default function Firewall() {
  const nav = useNavigate()
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)
  const [groups, setGroups] = useState([])
  const [marks, setMarks] = useState({ del: new Map(), add: new Map() })
  const [view, setView] = useState(() => {
    try { const v = localStorage.getItem(VIEW_KEY); return VIEWS.some(([k]) => k === v) ? v : 'split' } catch { return 'split' }
  })
  const [seg, setSeg] = useState('all')
  const [vpc, setVpc] = useState('')
  const [q, setQ] = useState('')
  const [sel, setSel] = useState(null)
  const [detail, setDetail] = useState(false) // 좁은 화면에서 목록 대신 상세를 보여 주는 중
  const [form, setForm] = useState(null)      // 추가 양식이 열린 자리 { gid, dir }
  const [dels, setDels] = useState([])        // 삭제 예정 — 'gid|dir|i'
  const [adds, setAdds] = useState([])        // 추가 예정 — { gid, dir, rule }
  const [limit, setLimit] = useState(PAGE)
  const [reviewing, setReviewing] = useState(false)
  const [busy, setBusy] = useState(false)
  const [toast, setToast] = useState('')

  const fetchAll = async () => {
    setLoading(true)
    const [s, n, v, p] = await Promise.all([
      fetchRows(supabase.from('aws_resource_snapshots').select('*').in('resource_type', FW_TYPES)
        .order('collected_at', { ascending: false }), '보안 그룹 · NACL 목록'),
      fetchRows(supabase.from('aws_resource_seen').select('*').in('resource_type', FW_TYPES), '리소스 확인 기록'),
      fetchRows(supabase.from('aws_resource_options').select('resource_id, resource_name, resource_type, cidr')
        .eq('resource_type', 'vpc').limit(500), 'VPC 목록'),
      fetchRows(supabase.from('aws_requests').select('id, action, resource_type, target_id, payload, status')
        .in('action', RULE_ACTIONS).in('status', WAITING).limit(500), '승인 대기 신청'),
    ])
    setGroups(toGroups(s.rows, n.rows, v.rows))
    setMarks(pendingMarks(p.rows))
    setError(s.error || n.error || v.error || p.error)
    setLoading(false)
  }
  useEffect(() => { fetchAll() }, [])

  useEffect(() => {
    if (!toast) return undefined
    const t = setTimeout(() => setToast(''), 2600)
    return () => clearTimeout(t)
  }, [toast])

  const meta = (g) => `${g.name} ${g.id} ${g.vpc}`.toLowerCase()
  const list = useMemo(() => {
    const k = q.trim().toLowerCase()
    const hay = (g) => `${meta(g)} ${[...g.in, ...g.out].map(ruleText).join(' ')}`.toLowerCase()
    return groups.filter((g) => (seg === 'all' || g.t === seg) && (!vpc || g.vpc === vpc) && (!k || hay(g).includes(k)))
  }, [groups, seg, vpc, q])
  // 거르는 조건이 바뀌면 처음 25개부터 다시 그린다
  useEffect(() => { setLimit(PAGE) }, [seg, vpc, q, view])

  // 고른 것이 걸러져 사라졌으면 맨 위 것을 연다(좁은 화면에서 상세를 보는 중에는 그대로 둔다)
  const cur = list.some((g) => g.id === sel) || detail ? sel : list[0]?.id ?? null

  const pickView = (v) => {
    setView(v); setForm(null)
    try { localStorage.setItem(VIEW_KEY, v) } catch { /* 저장이 안 돼도 이번 화면에서는 바뀐다 */ }
  }

  const c = {
    groups, list: list.slice(0, limit), total: list.length, q: q.trim(), sel: cur, form, marks, meta,
    dels: new Set(dels), adds,
    on: {
      open: (id) => { setSel(id); setForm(null); setDetail(true); if (view !== 'split') pickView('split') },
      back: () => setDetail(false),
      del: (k) => setDels((v) => [...v, k]),
      undo: (k) => setDels((v) => v.filter((x) => x !== k)),
      unadd: (n) => setAdds((v) => v.filter((_, i) => i !== n)),
      form: (gid, dir) => setForm({ gid, dir }),
      cancel: () => setForm(null),
      add: (gid, dir, rule) => { setAdds((v) => [...v, { gid, dir, rule }]); setForm(null) },
      more: () => setLimit((v) => v + PAGE),
      copy: (id) => { navigator.clipboard?.writeText(id).catch(() => {}); setToast('ID를 복사했습니다') },
    },
  }

  // 신청 확인 창에 보여 줄 묶음 — 방화벽마다 삭제 · 추가와, 그 신청의 접수 전 점검 결과
  const items = useMemo(() => {
    const delObjs = dels.map((k) => { const [gid, dir, i] = k.split('|'); return { gid, dir, i: Number(i) } })
    return groups.filter((g) => delObjs.some((d) => d.gid === g.id) || adds.some((a) => a.gid === g.id)).map((g) => ({
      g,
      dels: delObjs.filter((d) => d.gid === g.id).map((d) => [d.dir, g[d.dir][d.i]]).filter(([, r]) => r),
      adds: adds.filter((a) => a.gid === g.id),
      reqs: buildRequests([g], delObjs, adds, null).map((r) => ({ ...r, check: checkRequest(r.action, r.payload) })),
    }))
  }, [groups, dels, adds])

  const submit = async (reason) => {
    setBusy(true)
    let me
    try {
      me = await requireUser()
    } catch (e) {
      setBusy(false); alert(e.message); return
    }
    const failed = []
    const doneAdd = new Set(), doneDel = new Set()
    for (const { g, reqs } of items) {
      for (const r of reqs) {
        // 주의 항목은 payload에 실어 보낸다. 승인 화면이 이걸 그대로 보여 준다(AwsRequest와 같은 방식).
        const warnings = (r.check?.findings || []).filter((f) => f.severity === 'medium')
        const payload = warnings.length
          ? { ...r.payload, check: warnings.map((f) => ({ severity: f.severity, kind: f.kind || null, title: f.title, why: f.why })) }
          : r.payload
        const { error: err } = await supabase.from('aws_requests').insert({
          resource_type: r.resource_type, action: r.action, title: r.title, target_id: r.target_id,
          payload, reason, status: 'pending', requester_id: me.id, requester_email: me.email,
        })
        if (err) { failed.push(`${g.name} (${ACTION_LABEL[r.action] || r.action}): ${err.message}`); continue }
        const isDel = r.action.startsWith('delete_')
        ;(isDel ? doneDel : doneAdd).add(g.id)
        const detailText = summarizePayload(r.action, r.payload)
        notify(`📋 **새 신청 접수**\n${ACTION_LABEL[r.action] || r.action}: ${g.name} (${g.id})\n신청자: ${me.email}${detailText ? `\n내용: ${detailText}` : ''}\n사유: ${reason}`)
      }
    }
    // 접수된 것만 비운다. 실패한 것은 그대로 남겨 다시 신청할 수 있게 한다.
    setDels((v) => v.filter((k) => !doneDel.has(k.split('|')[0])))
    setAdds((v) => v.filter((a) => !doneAdd.has(a.gid)))
    setBusy(false)
    setReviewing(false)
    pendingChanged()
    await fetchAll()
    if (failed.length) alert(`신청하지 못한 것이 있습니다.\n\n${failed.join('\n')}`)
    else setToast('신청했습니다 — 승인되면 적용됩니다')
  }

  const count = (t) => groups.filter((g) => t === 'all' || g.t === t).length
  const vpcs = [...new Set(groups.map((g) => g.vpc))].sort()
  const latest = groups.reduce((m, g) => (g.at && (!m || g.at > m) ? g.at : m), null)
  const changes = dels.length + adds.length
  const ViewOf = { split: Split, all: All, board: Board, matrix: Matrix }[view]

  return (
    <div className={`fm ${detail ? 'is-detail' : ''}`}>
      <header className="fm-top">
        <h1>방화벽 관리</h1>
        {latest && <p><Icon name="clock" />{ago(latest)}에 AWS에서 읽어 옴</p>}
        <span className="fm-sp" />
        <button className="fm-btn pri" onClick={() => nav('/request/sg')}><Icon name="plus" />새 보안 그룹</button>
      </header>

      <ErrorBanner message={error} onRetry={fetchAll} />

      <div className="fm-bar">
        <div className="fm-seg">
          {[['all', '전체'], ['sg', '보안 그룹'], ['nacl', 'NACL']].map(([k, l]) => (
            <button key={k} className={seg === k ? 'on' : ''} onClick={() => setSeg(k)}>{l}<span>{count(k)}</span></button>
          ))}
        </div>
        <label className="fm-inp">
          <Icon name="search" />
          <input placeholder="이름, 포트, 대역으로 찾기" aria-label="찾기" value={q} onChange={(e) => setQ(e.target.value)} />
        </label>
        <select className="fm-sel" aria-label="VPC로 거르기" value={vpc} onChange={(e) => setVpc(e.target.value)}>
          <option value="">모든 VPC</option>
          {vpcs.map((v) => <option key={v}>{v}</option>)}
        </select>
        <span className="fm-sp" />
        <div className="fm-seg fm-views" role="group" aria-label="보는 방식">
          {VIEWS.map(([k, l, i]) => (
            <button key={k} className={view === k ? 'on' : ''} title={l} onClick={() => pickView(k)}><Icon name={i} /><b>{l}</b></button>
          ))}
        </div>
      </div>

      <div className={`fm-work v-${view}`}>
        {loading && groups.length === 0
          ? <section className="fm-card"><div className="fm-nil">불러오는 중...</div></section>
          : <ViewOf c={c} />}
      </div>

      {changes > 0 && !reviewing && (
        <div className="fm-tray">
          <b>변경 {changes}건</b><span>추가 {adds.length} · 삭제 {dels.length}</span>
          <button className="no" onClick={() => { setDels([]); setAdds([]) }}>모두 취소</button>
          <button className="go" onClick={() => setReviewing(true)}>내용 확인하고 신청</button>
        </div>
      )}
      {reviewing && (
        <Review items={items} total={changes} hasDelete={dels.length > 0} busy={busy}
          onClose={() => setReviewing(false)} onSubmit={submit} />
      )}
      {toast && <div className="fm-toast" role="status">{toast}</div>}
    </div>
  )
}
