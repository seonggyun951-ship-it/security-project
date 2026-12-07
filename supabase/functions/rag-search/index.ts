import { serve } from "https://deno.land/std@0.168.0/http/server.ts"
import { createClient } from 'https://esm.sh/@supabase/supabase-js@2'
import { readStream, streamBody, chatWithFallback } from '../_shared/chat.ts'

// 질문과 비슷한 자료를 지식 베이스에서 찾아온다.
//
// 검색어는 input_type 'query', 문서는 'passage'로 임베딩한다.
// nemotron-3.5는 이 파라미터가 없으면 400을 낸다(이전 nemotron-3는 'query: ' 접두사를 글 앞에 붙였다).

const NIM_EMBED = 'https://integrate.api.nvidia.com/v1/embeddings'
const MODEL = 'nvidia/nemotron-3.5-embed-1b'
const DIMENSIONS = 2048

const cors = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
}
const json = (body, status = 200) => new Response(JSON.stringify(body), {
  headers: { ...cors, 'Content-Type': 'application/json' }, status,
})

serve(async (req) => {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: cors })

  try {
    const url = Deno.env.get('SUPABASE_URL')!
    const authHeader = req.headers.get('Authorization') || ''
    const token = authHeader.replace('Bearer ', '')
    if (!token) return json({ ok: false, error: '로그인이 필요합니다' }, 401)

    // 검색은 로그인만 하면 된다. 담긴 자료가 공개 보안 문서와 우리 규칙 엔진의 판정이라
    // 계정별로 가릴 내용이 없다. 받은 키로 클라이언트를 만들어 권한 판단을 맡긴다 —
    // match_knowledge는 authenticated에게만 실행 권한이 있다.
    const db = createClient(url, Deno.env.get('SUPABASE_ANON_KEY')!, {
      global: { headers: { Authorization: authHeader } },
    })
    // 실제로 로그인한 사람만. 공개 키(anon)도 '키'라서 토큰 유무만 보면 통과한다 —
    // 그러면 아무나 우리 NIM 키로 임베딩을 돌릴 수 있다.
    // service_role 키는 사람이 아니라 점검·배치 스크립트다(rag-index와 같은 길). 모델이 예고 없이
    // 종료될 때 로그인 없이 바로 probe_* 로 확인할 수 있어야 한다.
    // 키 문자열을 비교하지 않고(함수 환경의 키와 형식이 다를 수 있다) 받은 키로 관리 API를 불러 본다 —
    // 사용자 목록은 service_role만 읽힌다.
    const { data: { user } } = await db.auth.getUser(token)
    const isService = !user &&
      !(await createClient(url, token).auth.admin.listUsers({ page: 1, perPage: 1 })).error
    if (!user && !isService) return json({ ok: false, error: '로그인이 필요합니다' }, 401)
    const client = isService ? createClient(url, token) : db

    const key = Deno.env.get('NIM_API_KEY')
    if (!key) return json({ ok: false, error: 'NIM_API_KEY가 설정되지 않았습니다' }, 500)

    const {
      query, limit = 5, sources = null, min_similarity = 0,
      probe_model = null, probe_dimensions = null, probe_list = false, probe_chat = null,
      probe_rerank = null, probe_chain = null, probe_input = null, probe_input_type = null,
    } = await req.json()

    // 아래 probe_* 는 우리 NIM 키로 아무 모델에나 아무 질문을 시킬 수 있다.
    // 공개 키(anon)만으로 부르면 누구나 무료 한도를 써 버릴 수 있으니 관리자만 쓰게 한다.
    // admins는 본인 행만 읽히므로 받은 키 그대로 확인하면 된다.
    if (!isService && (probe_model || probe_list || probe_chat || probe_rerank || probe_chain)) {
      const { data: me, error: meErr } = await db.from('admins').select('user_id').eq('user_id', user.id).maybeSingle()
      if (meErr) throw meErr
      if (!me) return json({ ok: false, error: '관리자만 사용할 수 있습니다' }, 403)
    }

    // 모델 점검용 경로. 모델 이름과 차원을 받아 임베딩만 한 번 해보고 결과를 돌려준다.
    // NVIDIA가 모델을 종료하거나 이름을 바꿨을 때 어느 이름이 살아 있고 차원이 몇으로
    // 나오는지는 문서로 갈라내기 어렵다. 실제로 불러보는 게 유일하게 확실하다.
    // DB는 건드리지 않는다.
    // 모델 목록. 문서 페이지는 종료된 모델도 그대로 남아 있어 믿을 수 없다.
    if (probe_list) {
      const r = await fetch('https://integrate.api.nvidia.com/v1/models', {
        headers: { Authorization: `Bearer ${key}` },
      })
      const text = await r.text()
      if (!r.ok) return json({ ok: false, status: r.status, error: text.slice(0, 300) })
      const ids = (JSON.parse(text).data || []).map((m) => m.id).sort()
      return json({ ok: true, count: ids.length, models: ids })
    }

    // 리랭킹 점검.
    //
    // 임베딩은 질의와 문서를 따로 벡터로 만들어 거리를 잰다. 그래서 층위가 다르면
    // 뜻이 통해도 점수가 안 나온다 — MITRE·OWASP가 그렇다. 리랭커는 질의와 문서를
    // 한 쌍으로 함께 넣어 채점하므로 그 한계를 넘는다.
    //
    // 모델 목록(/v1/models)에는 안 잡힌다. 리랭커는 /v1/ranking이라는 다른 문을 쓴다.
    // 문서에 적혀 있어도 죽은 모델이 있으니 실제로 불러 봐야 안다.
    if (probe_rerank) {
      // 리랭커는 integrate.api가 아니라 ai.api 쪽 모델별 경로에 있다.
      // 어느 형태가 맞는지는 불러 봐야 알아서 URL을 받게 해 뒀다.
      const url = probe_rerank.url ||
        'https://ai.api.nvidia.com/v1/retrieval/nvidia/reranking'
      const r = await fetch(url, {
        method: 'POST',
        headers: { Authorization: `Bearer ${key}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          model: probe_rerank.model,
          query: { text: probe_rerank.query || 'SSH 22번 포트를 인터넷 전체에 여는 것의 위험' },
          passages: (probe_rerank.passages || [
            'MITRE ATT&CK T1021.004 Remote Services: SSH — 공격자가 유효한 계정으로 SSH에 접속해 측면 이동한다',
            'OWASP A10:2021 서버 측 요청 위조(SSRF) — 서버가 공격자가 지정한 주소로 요청을 보낸다',
          ]).map((t) => ({ text: t })),
        }),
      })
      const text = await r.text()
      return json({ ok: r.ok, status: r.status, model: probe_rerank.model, body: text.slice(0, 800) })
    }

    // 답변 모델 순서 시험. rag-ask·rag-explain과 같은 chatWithFallback을 그대로 돌려
    // 어느 모델에서 몇 초 만에 넘어갔는지(tried)를 돌려준다. 로그인 없이 넘어가는 동작을 확인할 수 있다.
    // chain을 주면 그 순서로(첫 글자 기다림 firstMs 포함) 시험한다.
    if (probe_chain) {
      const t0 = Date.now()
      try {
        // system: 실제 함수와 같은 지시문으로 돌려 볼 때(체험 모드용 답을 미리 만들 때 썼다)
        const r = await chatWithFallback(key, {
          messages: [
            { role: 'system', content: probe_chain.system || '한국어로 두 문장만 쓰세요.' },
            { role: 'user', content: probe_chain.prompt || '보안 그룹에 SSH를 외부에 여는 것이 왜 위험한가요?' },
          ],
          max_tokens: 2000, temperature: 0.2, chain: probe_chain.chain || null,
        })
        return json({ ok: true, total_ms: Date.now() - t0, model: r.model, tried: r.tried,
          content: probe_chain.full ? r.content : r.content.slice(0, 300) })
      } catch (e) {
        return json({ ok: false, total_ms: Date.now() - t0, error: String(e instanceof Error ? e.message : e) })
      }
    }

    // 생성 모델 점검 (스트리밍). 느린 게 '대기열에서 기다리는 것'인지 '느리게 쓰는 것'인지 가른다.
    // 첫 글자(생각 포함)까지 걸린 시간이 답변 모델 순서의 firstMs를 정하는 근거다(_shared/chat.ts).
    if (probe_chat?.stream) {
      const messages = [
        { role: 'system', content: '한국어로 두 문장만 쓰세요.' },
        { role: 'user', content: probe_chat.prompt || '보안 그룹에 SSH를 외부에 여는 것이 왜 위험한가요?' },
      ]
      const t0 = Date.now()
      const ctrl = new AbortController()
      const timer = setTimeout(() => ctrl.abort(), Number(probe_chat.wait_ms) || 120_000)
      let firstAny = 0, firstText = 0, firstContent = 0
      try {
        const r = await fetch('https://integrate.api.nvidia.com/v1/chat/completions', {
          method: 'POST',
          headers: { Authorization: `Bearer ${key}`, 'Content-Type': 'application/json' },
          body: streamBody(probe_chat.model, messages, Number(probe_chat.max_tokens) || 1400, 0.2),
          signal: ctrl.signal,
        })
        const headers_ms = Date.now() - t0
        if (!r.ok) return json({ ok: false, status: r.status, headers_ms, error: (await r.text()).slice(0, 300) })
        const out = await readStream(r, (d) => {
          const now = Date.now() - t0
          if (!firstAny) firstAny = now
          if (!firstText && (d.content || d.reasoning)) firstText = now
          if (!firstContent && d.content) firstContent = now
        })
        clearTimeout(timer)
        return json({
          ok: true, headers_ms, first_chunk_ms: firstAny, first_text_ms: firstText, first_content_ms: firstContent,
          total_ms: Date.now() - t0, finish_reason: out.finish, content_len: out.content.length,
          content: out.content.slice(0, 300), reasoning_len: out.reasoning.length, usage: out.usage,
        })
      } catch (e) {
        clearTimeout(timer)
        return json({ ok: false, aborted: ctrl.signal.aborted, first_chunk_ms: firstAny, first_text_ms: firstText,
          total_ms: Date.now() - t0, error: String(e instanceof Error ? e.message : e) })
      }
    }

    // 생성 모델 점검. 응답 구조를 그대로 돌려준다 — 추론형 모델은 본문이 비고
    // reasoning_content에만 값이 오거나, 토큰 상한에 걸려 잘리는 경우가 있다.
    if (probe_chat) {
      const r = await fetch('https://integrate.api.nvidia.com/v1/chat/completions', {
        method: 'POST',
        headers: { Authorization: `Bearer ${key}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          model: probe_chat.model,
          messages: [
            { role: 'system', content: '한국어로 두 문장만 쓰세요.' },
            { role: 'user', content: probe_chat.prompt || '보안 그룹에 SSH를 외부에 여는 것이 왜 위험한가요?' },
          ],
          temperature: 0.2,
          max_tokens: Number(probe_chat.max_tokens) || 400,
        }),
      })
      const text = await r.text()
      if (!r.ok) return json({ ok: false, status: r.status, error: text.slice(0, 300) })
      const j = JSON.parse(text)
      const m = j.choices?.[0]?.message || {}
      return json({
        ok: true,
        finish_reason: j.choices?.[0]?.finish_reason,
        message_keys: Object.keys(m),
        content_len: (m.content || '').length,
        content: (m.content || '').slice(0, 300),
        reasoning_len: (m.reasoning_content || '').length,
        usage: j.usage,
      })
    }

    if (probe_model) {
      const body = {
        model: probe_model,
        // probe_input: 실제 문서로 시험할 때(모델에 따라 보안 문서를 내용 검사로 거절한다 — 422)
        input: Array.isArray(probe_input) && probe_input.length ? probe_input : ['보안 그룹에 SSH 포트를 여는 신청'],
        input_type: probe_input_type || 'query',
        encoding_format: 'float',
        truncate: 'END',
      }
      if (probe_dimensions) body.dimensions = Number(probe_dimensions)

      const t0 = Date.now()
      const r = await fetch(NIM_EMBED, {
        method: 'POST',
        headers: { Authorization: `Bearer ${key}`, 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      })
      const text = await r.text()
      if (!r.ok) return json({ ok: false, probe_model, status: r.status, error: text.slice(0, 300) })
      const got = JSON.parse(text).data?.[0]?.embedding
      return json({
        ok: true,
        probe_model,
        asked_dimensions: probe_dimensions,
        got_dimensions: Array.isArray(got) ? got.length : null,
        elapsed_ms: Date.now() - t0,
      })
    }

    if (!query || typeof query !== 'string') {
      return json({ ok: false, error: 'query가 필요합니다' }, 400)
    }

    const res = await fetch(NIM_EMBED, {
      method: 'POST',
      headers: { Authorization: `Bearer ${key}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        model: MODEL,
        input: [query],
        input_type: 'query',
        encoding_format: 'float',
        truncate: 'END',
      }),
    })
    if (!res.ok) {
      const detail = await res.text().catch(() => '')
      throw new Error(`임베딩 실패 (${res.status}): ${detail.slice(0, 200)}`)
    }
    const embedding = (await res.json()).data[0].embedding

    const { data, error } = await client.rpc('match_knowledge', {
      query_embedding: JSON.stringify(embedding),
      match_count: Math.min(Number(limit) || 5, 20),
      filter_sources: sources,
      min_similarity: Number(min_similarity) || 0,
    })
    if (error) throw error

    return json({ ok: true, query, count: data?.length ?? 0, results: data ?? [] })
  } catch (e) {
    console.error('rag-search error:', e)
    return json({ ok: false, error: String(e) }, 500)
  }
})
