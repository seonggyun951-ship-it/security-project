import { serve } from "https://deno.land/std@0.168.0/http/server.ts"
import { createClient } from 'https://esm.sh/@supabase/supabase-js@2'
// 점검 이름표·ISMS-P 대응표는 화면과 같은 파일을 쓴다. 복사해 두면 한쪽만 고쳐져 갈라진다.
import { checkLabel, ismspFor } from '../../../src/lib/scan.js'
import { chatWithFallback } from '../_shared/chat.ts'

// 자유 질의 — 지식 베이스 전체에 대해 물으면 근거를 인용해 답한다.
//
// rag-explain과 나눈 이유:
//   rag-explain은 '신청 하나를 설명'하는 데 최적화돼 있다. 판정 사유를 받아
//   그걸 풀어 쓰고, 검색 출처도 신청 검토에 필요한 것만(정책·기준·공격기법) 본다.
//   자유 질문("우리 개인정보 DB는 어떻게 접근해?")을 거기 넣으면 두 가지가 어긋난다:
//     1. virtual_infra(우리 설계) 같은 출처가 검색 대상에 없어 우리 얘기가 안 나온다.
//     2. "제출된 자료에서 위반이 발견되지 않았습니다" 같은 신청-검토 말투로 답한다.
//   그래서 검색 범위와 프롬프트만 질의용으로 바꾼 함수를 따로 둔다. 생성 뼈대는 같다.

const NIM_EMBED = 'https://integrate.api.nvidia.com/v1/embeddings'
// 답변 모델은 _shared/chat.ts의 순서대로 쓴다. 고른 근거는 rag-explain 머리 주석에 있다.
const EMBED_MODEL = 'nvidia/nemotron-3.5-embed-1b'

// 자유 질의는 어느 출처가 답일지 미리 알 수 없다. 섞어서 상위 N개를 뽑되,
// 우리 설계(virtual_infra)와 정책(policy)은 '우리 회사'를 묻는 질문에서 묻히기 쉬워
// (KEV·MITRE 같은 큰 사전이 상위를 차지한다) 최소 몇 건은 따로 확보한다.
//   floor: 이 출처에서 최소 이만큼은 본다(관련도가 낮아도)
const PRIORITY = [
  { source: 'virtual_infra', floor: 3, min: 0.20 },
  { source: 'policy',        floor: 2, min: 0.20 },
]
const MIX_COUNT = 8   // 나머지는 전 출처 섞어서 상위 이만큼
const MIX_MIN = 0.30

// 우리 계정의 지금 점검 결과(Prowler). 지식 베이스에 넣지 않고 물을 때마다 읽는다 —
// 매일 바뀌어서, 넣어 두면 이미 고친 것도 계속 남는다.
const SEV_ORDER = ['critical', 'high', 'medium', 'low']
const SEV_LABEL: Record<string, string> = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low' }
const RES_SHOWN = 8   // 점검 하나에 리소스가 많으면 이만큼만 적고 나머지는 개수로

const cors = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
}
const json = (b: unknown, status = 200) =>
  new Response(JSON.stringify(b), { headers: { ...cors, 'Content-Type': 'application/json' }, status })

serve(async (req) => {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: cors })
  const startedAt = Date.now()   // 함수 제한(150초)은 여기서부터 — 답변 모델 기한을 이걸로 잰다

  try {
    const url = Deno.env.get('SUPABASE_URL')!
    const authHeader = req.headers.get('Authorization') || ''
    const token = authHeader.replace('Bearer ', '')
    if (!token) return json({ ok: false, error: '로그인이 필요합니다' }, 401)

    // 검색은 로그인만 하면 된다. 담긴 자료가 공개 보안 문서와 우리 설계라 계정별로 가릴 게 없다.
    const db = createClient(url, Deno.env.get('SUPABASE_ANON_KEY')!, {
      global: { headers: { Authorization: authHeader } },
    })
    // 실제로 로그인한 사람만. 공개 키(anon)도 '키'라서 토큰 유무만 보면 통과한다 —
    // 그러면 아무나 우리 NIM 키로 임베딩·답변 모델을 돌릴 수 있다.
    const { data: { user } } = await db.auth.getUser(token)
    if (!user) return json({ ok: false, error: '로그인이 필요합니다' }, 401)
    const client = db

    const key = Deno.env.get('NIM_API_KEY')
    if (!key) return json({ ok: false, error: 'NIM_API_KEY가 설정되지 않았습니다' }, 500)

    // model: 시험할 때만 콕 집는다. 비우면 정해 둔 순서대로.
    const { question, model = null } = await req.json()
    if (!question || !String(question).trim()) {
      return json({ ok: false, error: 'question이 필요합니다' }, 400)
    }

    // 1) 질문을 임베딩
    const embedRes = await fetch(NIM_EMBED, {
      method: 'POST',
      headers: { Authorization: `Bearer ${key}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        model: EMBED_MODEL, input: [question], input_type: 'query',
        encoding_format: 'float', truncate: 'END',
      }),
    })
    if (!embedRes.ok) {
      const d = await embedRes.text().catch(() => '')
      throw new Error(`임베딩 실패 (${embedRes.status}): ${d.slice(0, 200)}`)
    }
    const embedding = JSON.stringify((await embedRes.json()).data[0].embedding)

    // 2) 검색 — 우선 출처는 따로 확보하고, 나머지는 전 출처 섞어서 상위.
    const seen = new Set<string>()   // 같은 문서가 두 번 안 들어가게 (source|ref)
    const collected: Array<Record<string, unknown>> = []

    const take = (rows: Array<Record<string, unknown>> | null) => {
      for (const d of rows ?? []) {
        const k = `${d.source}|${d.ref}`
        if (seen.has(k)) continue
        seen.add(k)
        collected.push(d)
      }
    }

    // 우선 출처
    for (const p of PRIORITY) {
      const { data, error } = await client.rpc('match_knowledge', {
        query_embedding: embedding,
        match_count: p.floor,
        filter_sources: [p.source],
        min_similarity: p.min,
      })
      if (error) throw error
      take(data)
    }
    // 전 출처 섞어서
    const { data: mixed, error: mixErr } = await client.rpc('match_knowledge', {
      query_embedding: embedding,
      match_count: MIX_COUNT,
      filter_sources: null,
      min_similarity: MIX_MIN,
    })
    if (mixErr) throw mixErr
    take(mixed)

    // 3) 점검 결과 — 질문한 사람의 권한(RLS)으로 읽는다. 관리자는 전체, 신청자는 자기
    //    리소스만 보인다. 점검 결과 화면과 같은 규칙이다. 해결된 건 빼고 미해결만.
    const { data: findings, error: fErr } = await client.from('scan_findings')
      .select('check_id, resource_id, severity, environment, hold_kind, hold_until, last_seen_at')
      .is('resolved_at', null)
      .limit(500)
    if (fErr) throw fErr
    const now = Date.now()
    // 보류·예외는 기한 안에서만 유효하다(영구 예외 없음). 기한이 지나면 다시 미해결로 본다.
    const heldOf = (f) => f.hold_until && Date.parse(f.hold_until) > now
      ? `${f.hold_kind === 'exception' ? '예외' : '보류'} ~${String(f.hold_until).slice(0, 10)}` : null
    const groups = new Map<string, { check_id: string; severity: string; items: Array<Record<string, unknown>> }>()
    let lastSeen = ''
    for (const f of findings ?? []) {
      if (!groups.has(f.check_id)) groups.set(f.check_id, { check_id: f.check_id, severity: f.severity, items: [] })
      groups.get(f.check_id)!.items.push(f)
      if (f.last_seen_at > lastSeen) lastSeen = f.last_seen_at
    }
    const scanGroups = [...groups.values()].sort((a, b) =>
      (SEV_ORDER.indexOf(a.severity) - SEV_ORDER.indexOf(b.severity)) || (b.items.length - a.items.length))
    const scanText = scanGroups.map((g) => {
      const res = g.items.slice(0, RES_SHOWN).map((f) => {
        const held = heldOf(f)
        return `${f.resource_id}${f.environment ? `(${f.environment})` : ''}${held ? ` [${held}]` : ''}`
      }).join(', ') + (g.items.length > RES_SHOWN ? ` 외 ${g.items.length - RES_SHOWN}개` : '')
      const isms = ismspFor(g.check_id).map((x) => `${x.no} ${x.title}`).join(', ')
      return `- ${SEV_LABEL[g.severity] || g.severity} · ${checkLabel(g.check_id)} (점검 ID ${g.check_id})`
        + ` · 리소스 ${g.items.length}개: ${res}${isms ? ` · ISMS-P ${isms}` : ''}`
    }).join('\n')

    if (collected.length === 0 && scanGroups.length === 0) {
      return json({
        ok: true,
        answer: '관련된 자료를 찾지 못했습니다. 질문을 조금 더 구체적으로 적어 주세요.',
        sources: [],
      })
    }

    // 4) 프롬프트 — 자유 질의용. 근거에 없으면 지어내지 말 것.
    const EXCERPT = 600
    const context = collected
      .map((d) => `[${d.source} · ${d.ref}] ${String(d.content).slice(0, EXCERPT)}`)
      .join('\n\n')

    const system = [
      '당신은 이 회사의 클라우드 보안·인프라에 대해 답하는 조수입니다.',
      '읽는 사람은 이 분야를 잘 모를 수 있습니다. 인증기준 번호를 늘어놓지 말고,',
      '우리가 실제로 무엇을 어떻게 하는지가 먼저 이해되게 쓰세요.',
      '',
      '지켜야 할 것:',
      '1. 아래 "참고 자료"에 있는 내용만으로 답하세요. 자료에 없으면 지어내지 말고',
      '   "자료에 없습니다"라고 쓰세요.',
      '2. 우리 회사 질문이면 우리 설계(virtual_infra)·정책(policy)에 있는 "우리가 하는 것"을',
      '   먼저, 구체적으로 씁니다(예: vpc-pii 10.99에 격리, PrivateLink+DB SAFER로만 접근,',
      '   접속기록 2년 보관). 그게 왜 그런지는 뒤에 자연스럽게 한 문장으로 엮으세요.',
      '3. 인증기준(ISMS-P 등)은 근거로만 쓰되, "2.6.4에 따라 ~해야 한다"처럼 조항을 주어로',
      '   삼지 마세요. 조항 번호를 여러 개 나열하지 마세요. 우리 조치를 설명하고, 필요하면',
      '   "이는 개인정보처리시스템의 접근통제·기록 요구를 충족한다" 정도로만 언급합니다.',
      '4. 한국어로, 핵심부터 3~5문장. 목록·제목·굵은 글씨 없이 문장으로만.',
      '5. 문장 끝이나 본문 어디에도 [출처]·[ismsp 2.6.4] 같은 대괄호 인용을 붙이지 마세요.',
      '   근거 출처는 화면이 답변 아래에 따로 보여줍니다. 본문은 인용 없이 깔끔하게 쓰세요.',
      '6. "우리 계정 점검 결과"는 지금 실제 AWS 계정을 자동 점검해 나온 미해결 항목입니다.',
      '   현재 상태·점검 결과·취약점·급한 것을 물으면 여기서 답하고, 심각도(Critical/High/Medium/Low)와',
      '   리소스 이름을 그대로 쓰세요. 급한 순서는 Critical → High → Medium → Low입니다.',
      '   [예외 ~날짜]·[보류 ~날짜]가 붙은 리소스는 관리자가 기한을 정해 미뤄 둔 것이라 급한 것에서 빼고,',
      '   물으면 미뤄 둔 상태라고 설명하세요. 점검 결과와 상관없는 질문에는 꺼내지 마세요.',
    ].join('\n')

    const userPrompt = [
      `질문: ${question}`,
      '',
      '참고 자료:',
      context || '(없음)',
      '',
      scanGroups.length
        ? `우리 계정 점검 결과 (미해결 ${findings!.length}건, 마지막 점검 ${lastSeen.slice(0, 16).replace('T', ' ')} UTC):\n${scanText}`
        : '우리 계정 점검 결과: 볼 수 있는 미해결 항목이 없습니다.',
    ].join('\n')

    // 프롬프트로 막았지만 모델이 습관적으로 붙이는 대괄호 인용을 한 번 더 걷어낸다.
    // [ismsp · 2.6.4 …], [virtual_infra · vinfra-…] 처럼 출처를 가리키는 것만 지운다.
    const clean = (s: string) => s.trim()
      // 출처를 가리키는 대괄호 인용
      .replace(/\s*\[(?:ismsp|virtual_infra|policy|rule_engine|aws_baseline|gcp_baseline|mitre|owasp|mitigation|kev|concept)\b[^\]]*\]/gi, '')
      // **굵은 제목** 같은 마크다운 — 화면이 평문으로 그리므로 별표만 남는다
      .replace(/^\s*#{1,6}\s*/gm, '')
      .replace(/\*\*([^*]+)\*\*/g, '$1')
      // 답을 다 해놓고 습관적으로 끝에 붙이는 '출처'/'자료에 없습니다' 블록.
      // 근거는 아래 배지가 담당하므로 본문 끝의 이런 꼬리는 지운다.
      .replace(/\n+\s*(출처|근거|참고\s*자료|자료에 없습니다)[:\s].*$/is, '')
      .replace(/\n+\s*(출처|근거|참고\s*자료|자료에 없습니다)\s*$/i, '')
      .replace(/[ \t]{2,}/g, ' ')
      .replace(/[ \t]+\n/g, '\n')
      .replace(/\n{3,}/g, '\n\n')
      .trim()

    // 모델 순서대로 — 앞 모델이 시간 안에 답을 못 하면 다음으로 넘어간다(_shared/chat.ts).
    const { content: answer, model: answeredBy, tried } = await chatWithFallback(key, {
      messages: [
        { role: 'system', content: system },
        { role: 'user', content: userPrompt },
      ],
      temperature: 0.2,
      // 추론형이라 본문 전에 생각을 먼저 쓴다. glm은 생각만 3,600자를 쓰고 1,400에서 잘린 적이 있다.
      max_tokens: 2000,
      model,
      clean,
      startedAt,
    })

    // 5) 출처 목록 — 화면이 근거로 보여준다
    // 점검 결과는 답에 실제로 나온 것만 근거로 단다. 늘 다 달면 점검과 상관없는 질문에도
    // 배지가 수십 개 붙는다. 리소스 이름만으로 가리면 안 된다 — soso1 하나가 점검 4종에
    // 걸려 있어 "soso1의 Critical"만 말해도 넷 다 붙었다. 그 점검의 심각도도 답에 있어야 단다.
    const scanSources = scanGroups
      .filter((g) => answer.includes(g.check_id)
        || (answer.includes(SEV_LABEL[g.severity] || g.severity) && g.items.some((f) => answer.includes(String(f.resource_id)))))
      .map((g) => ({
        source: 'scan',
        ref: g.check_id,
        similarity: null,
        title: `${SEV_LABEL[g.severity] || g.severity} · ${g.items.map((f) => f.resource_id).join(', ')}`.slice(0, 120),
      }))
    const sources = [...scanSources, ...collected.map((d) => {
      const first = String(d.content || '').split('\n').map((s) => s.trim()).filter(Boolean)[0] || ''
      return {
        source: d.source,
        ref: d.ref,
        similarity: d.similarity ?? null,
        title: first.slice(0, 80),
      }
    })]

    // tried: 어느 모델이 몇 초 걸려 실패했는지. 느려진 모델을 다시 잴 때 근거가 된다.
    return json({ ok: true, question, answer, model: answeredBy, tried, sources })
  } catch (e) {
    console.error('rag-ask error:', e)
    return json({ ok: false, error: String(e instanceof Error ? e.message : e) }, 500)
  }
})
