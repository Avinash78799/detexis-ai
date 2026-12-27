const nav = document.querySelector('#navigation')
const toggle = document.querySelector('#toggle')
const links = [...nav.querySelectorAll('details')]

function closeMenus() {
  for (const item of links) item.open = false
  toggle.setAttribute('aria-expanded', 'false')
}

toggle.addEventListener('click', () => {
  if (toggle.getAttribute('aria-expanded') === 'true') closeMenus()
  else toggle.setAttribute('aria-expanded', 'true')
})
for (const item of links) {
  item.addEventListener('toggle', () => {
    if (item.open) for (const other of links) if (other !== item) other.open = false
  })
}
document.addEventListener('click', event => {
  if (event.target.closest('a') || !event.target.closest('.nav')) closeMenus()
})
document.addEventListener('focusin', event => {
  if (!event.target.closest('.nav')) closeMenus()
  else for (const item of links) if (!item.contains(event.target)) item.open = false
})
document.addEventListener('keydown', event => {
  if (event.key !== 'Escape') return
  const current = links.find(item => item.open)
  if (current) {
    current.open = false
    current.querySelector('summary').focus()
  } else if (toggle.getAttribute('aria-expanded') === 'true') {
    closeMenus()
    toggle.focus()
  }
})
window.matchMedia('(max-width: 820px)').addEventListener('change', closeMenus)

// Only the decorative bars move. Coalesce pointer events and stop work at rest.
const hero = document.querySelector('.hero')
const bars = [...hero.querySelectorAll('.curtain i')]
const motion = window.matchMedia('(prefers-reduced-motion: no-preference)')
let waveFrame = 0
let waveTimer
let wavePosition

function settleWave() {
  cancelAnimationFrame(waveFrame)
  clearTimeout(waveTimer)
  waveFrame = 0
  for (const bar of bars) bar.style.removeProperty('--wave')
}

function liftWave(clientX, pulse = false) {
  if (!motion.matches) return
  clearTimeout(waveTimer)
  wavePosition = clientX
  if (!waveFrame) {
    waveFrame = requestAnimationFrame(() => {
      waveFrame = 0
      const bounds = hero.getBoundingClientRect()
      const center = (wavePosition - bounds.left) / bounds.width * bars.length
      for (const [index, bar] of bars.entries()) {
        const distance = (index + .5 - center) / 1.65
        const weight = Math.exp(-distance * distance).toFixed(2)
        if (weight !== bar.style.getPropertyValue('--wave')) bar.style.setProperty('--wave', weight)
      }
    })
  }
  if (pulse) waveTimer = setTimeout(settleWave, 320)
}

hero.addEventListener('pointermove', event => {
  if (event.pointerType === 'mouse') liftWave(event.clientX)
}, {passive: true})
hero.addEventListener('pointerleave', event => {
  if (event.pointerType === 'mouse') settleWave()
})
hero.addEventListener('pointerup', event => {
  if (event.isPrimary && event.pointerType !== 'mouse') liftWave(event.clientX, true)
})
hero.addEventListener('focusin', event => {
  if (event.target.matches(':focus-visible')) liftWave(innerWidth / 2, true)
})
motion.addEventListener('change', settleWave)
window.addEventListener('blur', settleWave)

const controls = [...document.querySelectorAll('[data-view]')]
for (const button of controls) {
  button.addEventListener('click', () => {
    for (const other of controls) {
      const active = other === button
      other.setAttribute('aria-expanded', String(active))
      document.getElementById(other.getAttribute('aria-controls')).hidden = !active
      document.getElementById('view-' + other.dataset.view).hidden = !active
    }
  })
}

const workspace = 'https://shield-web-production-5ef01a1c.up.railway.app'
const demo = document.getElementById('demo')
const launch = document.getElementById('try-demo')
if (typeof demo.showModal === 'function') {
  const events = [...demo.querySelectorAll('.demo-events button')]
  const notes = [...demo.querySelector('.verdict').children]
  const review = document.getElementById('demo-review')
  const trace = demo.querySelector('.trace')
  const reviewed = new Set()
  let current = 2
  for (const height of [12,25,14,32,22,16,37,56,41,34,22,15,21,12,23,17,31,46,35,53,77,55,24,21,12,23,30,24,47,72,97,76,52,61,34,19]) {
    const bar = document.createElement('span')
    bar.style.height = height + '%'
    trace.append(bar)
  }
  function selectEvent(index) {
    current = index
    events.forEach((item, i) => {
      item.setAttribute('aria-pressed', String(i === index))
      notes[i].hidden = i !== index
    })
    trace.dataset.event = index
    review.setAttribute('aria-pressed', String(reviewed.has(index)))
    review.textContent = reviewed.has(index) ? 'Reviewed ✓ · Undo' : 'Mark reviewed'
  }
  events.forEach((item, i) => item.addEventListener('click', () => selectEvent(i)))
  review.addEventListener('click', () => {
    if (reviewed.has(current)) reviewed.delete(current)
    else reviewed.add(current)
    events[current].classList.toggle('reviewed', reviewed.has(current))
    selectEvent(current)
  })
  launch.addEventListener('click', () => {
    selectEvent(2)
    demo.showModal()
    demo.scrollTop = 0
  })
  document.getElementById('demo-close').addEventListener('click', () => demo.close())
  launch.hidden = false
}
const panel = document.getElementById('workspace-check')
const direct = document.getElementById('direct')
const retry = document.getElementById('retry')
const heading = document.getElementById('check-title')
const detail = document.getElementById('check-detail')
const dismiss = panel.querySelector('.dismiss')
let probe

function cancelCheck() {
  probe?.abort()
  probe = null
  panel.close()
}

async function openWorkspace() {
  const current = new AbortController()
  probe = current
  heading.textContent = 'Opening your workspace'
  detail.textContent = 'Checking the connection to Shield…'
  if (panel.open) dismiss.focus()
  retry.hidden = true
  const show = setTimeout(() => {
    if (probe === current && !panel.open) panel.showModal()
  }, 450)
  const timeout = setTimeout(() => current.abort(), 6000)
  let unavailable = false
  try {
    const response = await fetch(workspace + '/ready', {
      credentials: 'omit', cache: 'no-store', redirect: 'error', signal: current.signal
    })
    unavailable = response.status === 503
    if (response.status !== 200 || (await response.json()).ok !== true) throw Error()
    if (probe !== current) return
    panel.close()
    location.assign(direct.href)
  } catch {
    if (probe !== current) return
    if (!navigator.onLine) {
      heading.textContent = 'You appear to be offline'
      detail.textContent = 'Reconnect to the internet and try again.'
    } else if (unavailable) {
      heading.textContent = 'Workspace temporarily unavailable'
      detail.textContent = 'Shield is having trouble serving requests. Try again in a moment. Your website can keep serving visitors, but monitoring may have gaps.'
    } else {
      heading.textContent = 'Couldn’t confirm availability'
      detail.textContent = 'Your browser or network may have blocked the check. Open the page directly or try again. You don’t need to change browser permissions.'
    }
    retry.hidden = false
    if (!panel.open) panel.showModal()
    if (navigator.onLine && !unavailable) direct.focus()
    else retry.focus()
  } finally {
    clearTimeout(show)
    clearTimeout(timeout)
    if (probe === current) probe = null
  }
}

dismiss.addEventListener('click', cancelCheck)
panel.addEventListener('cancel', cancelCheck)
direct.addEventListener('click', cancelCheck)
document.getElementById('setup-help').addEventListener('click', cancelCheck)
retry.addEventListener('click', openWorkspace)
window.addEventListener('pagehide', cancelCheck)
document.addEventListener('click', event => {
  const link = event.target.closest('a')
  if (!link || link === direct || link.origin !== workspace || link.target ||
      event.defaultPrevented || event.button !== 0 || event.ctrlKey || event.metaKey ||
      event.shiftKey || event.altKey || typeof panel.showModal !== 'function') return
  event.preventDefault()
  cancelCheck()
  direct.href = link.href
  openWorkspace()
})

// Keep the guide readable with scripts disabled or clipboard access denied.
for (const snippet of document.querySelectorAll('.quickstart pre')) {
  const copy = document.createElement('button')
  copy.type = 'button'
  copy.className = 'copy-code'
  copy.textContent = 'Copy code'
  copy.setAttribute('aria-label', 'Copy code for ' + snippet.getAttribute('aria-label'))
  const status = document.createElement('span')
  status.setAttribute('role', 'status')
  snippet.after(copy, status)
  let reset
  copy.addEventListener('click', async () => {
    clearTimeout(reset)
    try {
      await navigator.clipboard.writeText(snippet.textContent)
      status.textContent = 'Copied.'
    } catch {
      snippet.focus()
      window.getSelection()?.selectAllChildren(snippet)
      status.textContent = 'Copy the selected text with your browser’s Copy command.'
    }
    reset = setTimeout(() => { status.textContent = '' }, 5000)
  })
}
