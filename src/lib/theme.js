// 밝게 · 어둡게.
//
// 따로 고르지 않았으면 기기 설정을 따른다(index.css의 prefers-color-scheme).
// 한 번 고르면 <html data-theme="…">로 못 박고 기억해 둔다.
const KEY = 'theme'

const saved = () => {
  try {
    const v = localStorage.getItem(KEY)
    return v === 'light' || v === 'dark' ? v : null
  } catch {
    return null
  }
}

/** 첫 화면을 그리기 전에 부른다. 고른 적이 있으면 그 값으로 시작한다. */
export function initTheme() {
  const v = saved()
  if (v) document.documentElement.dataset.theme = v
}

/** 지금 어두운 화면인가 */
export function isDark() {
  const v = document.documentElement.dataset.theme
  return v ? v === 'dark' : window.matchMedia('(prefers-color-scheme: dark)').matches
}

export function toggleTheme() {
  const next = isDark() ? 'light' : 'dark'
  document.documentElement.dataset.theme = next
  try { localStorage.setItem(KEY, next) } catch { /* 저장이 안 돼도 이번 화면에서는 바뀐다 */ }
  return next
}
