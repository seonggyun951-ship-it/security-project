import { serve } from "https://deno.land/std@0.168.0/http/server.ts"
import { createClient } from 'https://esm.sh/@supabase/supabase-js@2'
import nacl from 'npm:tweetnacl@1.0.3'
import { requestHash } from '../_shared/discord.ts'

// 디스코드에서 승인 · 거절 버튼을 누르면 디스코드가 이 주소를 부른다.
//
// 로그인(JWT)이 없는 호출이다. 대신 두 가지로 지킨다:
//   서명      디스코드가 보낸 것이 맞는지 앱의 공개 키로 확인한다. 아니면 401
//   누른 사람  디스코드 계정 번호가 최고 관리자 표(admins.discord_id)에 있어야 한다
//
// 여기서는 승인을 '기록'만 한다. AWS는 바꾸지 않는다 — 콘솔에서 최종 승인해야 적용된다.

const J = (body, status = 200) => new Response(JSON.stringify(body), { headers: { 'Content-Type': 'application/json' }, status })
const hex = (s) => new Uint8Array((String(s).match(/.{1,2}/g) || []).map((b) => parseInt(b, 16)))
const OPEN = ['pending', 'awaiting_super']

// 누른 사람에게만 보이는 답
const whisper = (content) => J({ type: 4, data: { content, flags: 64 } })
// 메시지를 고쳐 쓰고 버튼을 없앤다
const settle = (base, note) => J({ type: 7, data: { content: `${base}\n\n${note}`.slice(0, 1990), components: [] } })

serve(async (req) => {
  const sig = req.headers.get('X-Signature-Ed25519')
  const ts = req.headers.get('X-Signature-Timestamp')
  const key = Deno.env.get('DISCORD_PUBLIC_KEY')
  const raw = await req.text()
  let valid = false
  try {
    valid = !!sig && !!ts && !!key && nacl.sign.detached.verify(new TextEncoder().encode(ts + raw), hex(sig), hex(key))
  } catch { valid = false }
  if (!valid) return new Response('invalid request signature', { status: 401 })

  try {
    const body = JSON.parse(raw)
    if (body.type === 1) return J({ type: 1 }) // 디스코드가 주소를 등록할 때 보내는 확인
    if (body.type !== 3) return whisper('지원하지 않는 동작입니다.')

    const [verb, id] = String(body.data?.custom_id || '').split(':')
    const who = body.member?.user || body.user || {}
    const name = who.global_name || who.username || '알 수 없음'
    const base = body.message?.content || ''
    if (!['ok', 'no'].includes(verb) || !id) return whisper('알 수 없는 버튼입니다.')

    const supabase = createClient(Deno.env.get('SUPABASE_URL'), Deno.env.get('SUPABASE_SERVICE_ROLE_KEY'))

    const { data: admin, error: adminErr } = await supabase.from('admins')
      .select('user_id, email').eq('discord_id', String(who.id || '')).eq('is_super', true).maybeSingle()
    if (adminErr) throw adminErr
    if (!admin) {
      return whisper(`승인 권한이 없는 계정입니다.\n디스코드 계정 번호: ${who.id}\n최고 관리자라면 이 번호를 관리자 표에 등록해야 누를 수 있습니다.`)
    }

    const { data: r, error: rowErr } = await supabase.from('aws_requests').select('*').eq('id', id).maybeSingle()
    if (rowErr) throw rowErr
    if (!r) return settle(base, '⚪ 없는 신청입니다.')
    if (!OPEN.includes(r.status)) return settle(base, `⚪ 이미 처리된 신청입니다 (${r.status}).`)
    if (r.discord_message_id !== body.message?.id) return settle(base, '⚪ 이 요청은 새 메시지로 다시 올라갔습니다. 새 메시지에서 눌러 주세요.')

    const when = new Date().toLocaleString('ko-KR', { timeZone: 'Asia/Seoul' })

    if (verb === 'no') {
      const { data: done, error } = await supabase.from('aws_requests')
        .update({ status: 'rejected', reviewed_at: new Date().toISOString(), error_message: `디스코드에서 거절 (${name})` })
        .eq('id', id).in('status', OPEN).select().maybeSingle()
      if (error) throw error
      return settle(base, done ? `🚫 **거절** — ${name} · ${when}` : '⚪ 이미 처리된 신청입니다.')
    }

    if (r.discord_approved_at) return settle(base, `✅ 이미 승인됨 — ${r.discord_approver_name || ''}\n→ 콘솔에서 최종 승인하면 적용됩니다.`)
    // 메시지를 올린 뒤 신청 내용이 바뀌었으면, 지금 보이는 글은 실제 신청이 아니다
    if (r.discord_hash !== await requestHash(r)) {
      return settle(base, '⚠️ 이 메시지를 올린 뒤 신청 내용이 바뀌었습니다. 승인되지 않았습니다. 콘솔에서 다시 보내 주세요.')
    }

    const { data: ok, error } = await supabase.from('aws_requests')
      .update({ discord_approved_at: new Date().toISOString(), discord_approver_id: String(who.id), discord_approver_name: `${name} (${admin.email})` })
      .eq('id', id).in('status', OPEN).is('discord_approved_at', null).select().maybeSingle()
    if (error) throw error
    if (!ok) return settle(base, '⚪ 이미 처리된 신청입니다.')
    return settle(base, `✅ **디스코드 승인** — ${name} · ${when}\n→ 콘솔에서 최종 승인하면 적용됩니다.`)
  } catch (e) {
    console.error('discord-interact error:', e)
    return whisper('처리하지 못했습니다: ' + String(e.message || e).slice(0, 300))
  }
})
