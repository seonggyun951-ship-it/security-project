import { createClient } from '@supabase/supabase-js'
import { createDemoClient } from './demo/client'

// 체험 빌드면 진짜 클라이언트를 아예 만들지 않는다 — 요청이 밖으로 나갈 길이 없다(demo/mode.js).
// DEMO가 아니라 __DEMO__를 바로 쓴다 — 그래야 안 쓰는 쪽이 빌드에서 통째로 빠진다
// (진짜 콘솔엔 가짜 DB·예시 데이터가, 체험엔 Supabase 주소·키가 남지 않는다).
export const supabase = __DEMO__
  ? createDemoClient()
  : createClient(
    import.meta.env.VITE_SUPABASE_URL,
    import.meta.env.VITE_SUPABASE_KEY
  )
