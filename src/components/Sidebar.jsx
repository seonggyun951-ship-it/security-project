import { NavLink, useLocation } from 'react-router-dom'
import { useEffect, useState } from 'react'
import { useIsAdmin, useIsSuperAdmin } from '../lib/auth'
import { usePendingCounts } from '../lib/pending'
import { isDark, toggleTheme } from '../lib/theme'
import Icon from './Icon'

// 사이드바 메뉴 — 그룹 단위로 흐름이 보이게 구성. icon 은 components/Icon.jsx 의 이름이다.
export const NAV_GROUPS = [
  {
    label: '개요',
    items: [
      // 같은 '/' 경로지만 보는 사람에 따라 다른 화면이 뜬다(App.jsx RootPage).
      // 관리자는 전체 현황 대시보드, 신청자는 신청 종류 선택 화면.
      { title: '대시보드', path: '/', adminOnly: true, icon: 'home' },
      { title: '홈', path: '/', requesterOnly: true, icon: 'home' },
      // 관리자는 대시보드 바로 밑. 신청자에겐 GCP 신청 아래에 따로 둔다(아래 그룹).
      { title: '보안 질의', path: '/ask', adminOnly: true, icon: 'chat' },
    ],
  },
  {
    label: 'AWS 신청',
    items: [
      { title: 'Security Group', path: '/request/sg', icon: 'shield' },
      { title: 'WAF', path: '/request/waf', icon: 'cloud' },
      // 계정 생성 / 환경 권한 / 계정 삭제를 한 화면 안 탭으로 둔다
      { title: 'IAM 계정 · 권한', path: '/request/iam', icon: 'user' },
      { title: '네트워크 ACL', path: '/request/nacl', icon: 'grid' },
      { title: 'VPC / 서브넷', path: '/request/infra-network', icon: 'net' },
      { title: 'EC2 인스턴스', path: '/request/infra-compute', icon: 'server' },
    ],
  },
  {
    label: 'AWS 관리',
    items: [
      { title: '관리자 승인', path: '/cloud-automation', adminOnly: true, badge: 'aws', icon: 'check' },
      { title: '승인 이력', path: '/approval-history', adminOnly: true, icon: 'clock' },
      { title: 'AWS 현황', path: '/aws-status', adminOnly: true, icon: 'cloud' },
      { title: '보안 현황', path: '/security', adminOnly: true, icon: 'pulse' },
      { title: '보안 점검 결과', path: '/scan', icon: 'list' },
      { title: '점검 이력', path: '/scan-history', adminOnly: true, icon: 'clock' },
      { title: 'WAF 기본 룰', path: '/waf-baseline', adminOnly: true, icon: 'shield' },
      { title: '방화벽 관리', path: '/firewall', adminOnly: true, icon: 'wall' },
      { title: 'IAM 관리', path: '/iam', adminOnly: true, icon: 'key' },
    ],
  },
  {
    label: 'GCP 신청',
    items: [
      { title: 'Firewall', path: '/gcp/firewall', icon: 'shield' },
      { title: 'Cloud Armor', path: '/gcp/armor', icon: 'cloud' },
      { title: 'IAM 서비스 계정', path: '/gcp/iam', icon: 'user' },
    ],
  },
  {
    label: 'GCP 관리',
    items: [
      { title: '관리자 승인', path: '/gcp/approval', adminOnly: true, badge: 'gcp', icon: 'check' },
    ],
  },
  {
    // 신청자용 위치. 관리자에겐 이 그룹이 비어(아래 항목이 requesterOnly) 안 보이고,
    // 관리자는 위 '개요'의 항목으로 본다.
    label: 'AI 질의',
    items: [
      { title: '보안 질의', path: '/ask', requesterOnly: true, icon: 'chat' },
    ],
  },
  {
    label: '설정',
    items: [
      { title: '계정 관리', path: '/admin/users', superOnly: true, icon: 'gear' },
    ],
  },
  {
    label: '보안 점검',
    items: [
      { title: '클라우드 설정 점검', path: '/cloud', icon: 'flag' },
      { title: '로그 분석', path: '/log', icon: 'list' },
      // 당분간 쓰지 않아 감춰 둔다. 지우지 않은 이유는 언제 다시 쓸지 몰라서다 —
      // 밖에서 쏘아 볼 대상 서버가 없을 뿐이고, EC2를 띄우면 그때 다시 꺼낸다.
      // 지식 베이스의 KEV 1,665건을 읽는 곳이 여기뿐이라 함께 잠든다.
      { title: '취약점 스캔', path: '/vuln', icon: 'alert', hidden: true },
    ],
  },
]

// 접힘 상태는 사용자가 직접 정한다. 화면을 옮겨도 유지되도록 저장해둔다.
const RAIL_KEY = 'sb_rail'

export default function Sidebar({ onLogout }) {
  const [open, setOpen] = useState(false)
  const [rail, setRail] = useState(() => {
    try { return localStorage.getItem(RAIL_KEY) === '1' } catch { return false }
  })
  const location = useLocation()
  // 밝게 · 어둡게. 버튼 그림만 바꾸면 되므로 지금 상태만 들고 있는다(실제 전환은 lib/theme.js).
  const [dark, setDark] = useState(isDark)

  const toggleRail = () => {
    setRail((v) => {
      const next = !v
      try { localStorage.setItem(RAIL_KEY, next ? '1' : '0') } catch { /* 저장 실패해도 동작엔 지장 없음 */ }
      return next
    })
  }
  const isAdmin = useIsAdmin()
  const isSuper = useIsSuperAdmin()
  // 관리자만 대기 건수를 센다. 신청자는 승인 메뉴 자체가 없다.
  const pending = usePendingCounts(isAdmin === true, isSuper === true)

  // 모바일에서 메뉴 선택 후 자동으로 닫기
  useEffect(() => { setOpen(false) }, [location.pathname])

  // 권한 확인이 끝나기 전(isAdmin === null)에는 어느 쪽 전용 메뉴도 보여주지 않는다.
  // 잠깐이라도 관리자 메뉴가 스쳐 보이거나, 메뉴가 두 번 바뀌는 걸 막기 위함.
  const visible = (item) => {
    // 당분간 안 쓰는 메뉴. 관리자·신청자 모두에게 감춘다.
    // 화면과 라우트는 그대로 두었으므로 hidden만 지우면 되살아난다.
    if (item.hidden) return false
    if (item.superOnly) return isSuper === true
    if (item.adminOnly) return isAdmin === true
    if (item.requesterOnly) return isAdmin === false
    return true
  }
  const groups = NAV_GROUPS
    .map((g) => ({ ...g, items: g.items.filter(visible) }))
    .filter((g) => g.items.length > 0)

  return (
    <>
      <button className="sb-toggle" onClick={() => setOpen(true)} aria-label="메뉴 열기"><Icon name="menu" /></button>
      {open && <div className="sb-backdrop" onClick={() => setOpen(false)} />}

      <aside className={`sb ${open ? 'is-open' : ''} ${rail ? 'is-rail' : ''}`}>
        <div className="sb-top">
          <span className="sb-brand">
            <span className="sb-mark"><Icon name="shield" /></span>
            <span className="sb-brand-text">Security Console</span>
          </span>
          <button className="sb-rail-btn" onClick={toggleRail}
            title={rail ? '메뉴 펼치기' : '메뉴 접기'} aria-label={rail ? '메뉴 펼치기' : '메뉴 접기'}>
            <Icon name={rail ? 'fwd' : 'back'} />
          </button>
        </div>

        <nav className="sb-nav">
          {groups.map((group) => (
            <div key={group.label} className="sb-group">
              <div className="sb-group-label">{group.label}</div>
              {group.items.map((item) => (
                <NavLink
                  key={item.path}
                  to={item.path}
                  end={item.path === '/'}
                  // 접힌 상태에서는 아이콘만 보이므로 이름을 title로 띄운다
                  title={rail ? item.title : undefined}
                  className={({ isActive }) => `sb-link ${isActive ? 'is-active' : ''}`}
                >
                  <span className="sb-icon"><Icon name={item.icon} /></span>
                  <span className="sb-link-text">{item.title}</span>
                  {item.badge && pending[item.badge] > 0 && (
                    <span className="sb-badge" title={`승인 대기 ${pending[item.badge]}건`}>
                      {pending[item.badge]}
                    </span>
                  )}
                </NavLink>
              ))}
            </div>
          ))}
        </nav>

        <div className="sb-foot">
          <button className="sb-theme" onClick={() => setDark(toggleTheme() === 'dark')}
            title={dark ? '밝게 보기' : '어둡게 보기'} aria-label={dark ? '밝게 보기' : '어둡게 보기'}>
            <Icon name={dark ? 'sun' : 'moon'} />
          </button>
          {onLogout && (
            <button className="sb-logout" title="로그아웃"
              onClick={() => confirm('로그아웃 하시겠습니까?') && onLogout()}>
              <Icon name="logout" /><span>로그아웃</span>
            </button>
          )}
        </div>
      </aside>
    </>
  )
}
