(() => {
  const samples = [
    ['#install-command', 'Install SDK', 'Copy install command'],
    ['#source-command', 'From GitHub', 'Copy source command'],
    ['#check-version', 'Verify version', 'Copy version check'],
    ['[data-python="fastapi"]', 'FastAPI / Starlette', 'Copy ASGI example'],
    ['[data-python="flask"]', 'Flask', 'Copy Flask example']
  ]
  for (const [selector, label, name] of samples) {
    const block = document.querySelector(selector)
    const code = block?.querySelector('code')
    if (!code) continue
    const bar = document.createElement('div')
    bar.className = 'snippet-tools'
    const title = document.createElement('span')
    title.textContent = label
    const copy = document.createElement('button')
    copy.type = 'button'
    copy.textContent = 'Copy'
    copy.setAttribute('aria-label', name)
    const result = document.createElement('span')
    result.setAttribute('role', 'status')
    result.className = 'snippet-status'
    bar.append(title, copy)
    block.before(bar)
    block.after(result)
    let timer
    copy.addEventListener('click', async () => {
      clearTimeout(timer)
      result.textContent = ''
      try {
        await navigator.clipboard.writeText(code.textContent.trim())
        result.textContent = label + ' copied.'
        timer = setTimeout(() => { result.textContent = '' }, 5000)
      } catch {
        block.focus()
        const range = document.createRange()
        range.selectNodeContents(code)
        const selection = window.getSelection()
        selection.removeAllRanges()
        selection.addRange(range)
        result.textContent = 'Text selected. Use your device’s Copy command.'
      }
    })
  }
})()
