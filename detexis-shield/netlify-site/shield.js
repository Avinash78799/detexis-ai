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
