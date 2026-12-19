const BrowserOpener = {
  mounted() {
    const openInternal = () => {
      const box = document.getElementById("muse-internal")
      const main = document.querySelector("main")
      if (!box || !main || !window.ipc) return
      const rect = box.getBoundingClientRect()
      const mainRect = main.getBoundingClientRect()
      const banner = document.querySelector("[data-profile-banner]")
      const header = document.querySelector("[data-navigation-header]")
      const topLimit = banner
        ? banner.getBoundingClientRect().bottom
        : header
          ? header.getBoundingClientRect().bottom
          : 0
      const x = Math.max(rect.x, mainRect.x, 0)
      const y = Math.max(rect.y, mainRect.y, topLimit, 0)
      const right = Math.min(rect.x + rect.width, mainRect.x + mainRect.width, window.innerWidth)
      const bottom = Math.min(rect.y + rect.height, mainRect.y + mainRect.height, window.innerHeight)
      const width = right - x
      const height = bottom - y
      const visible = width > 0 && height > 0
      window.ipc.postMessage(
        "muse_internal\nhttps://muse.ai\n" + visible + "\n" +
        [x, y, Math.max(width, 0), Math.max(height, 0)].join(",")
      )
    }
    requestAnimationFrame(openInternal)
    const box = document.getElementById("muse-internal")
    if (box && window.ResizeObserver) {
      this.__internalObserver = new ResizeObserver(openInternal)
      this.__internalObserver.observe(box)
    }
    window.addEventListener("resize", openInternal)
    window.addEventListener("scroll", openInternal, true)
    this.handleEvent("open_browser", ({url}) => {
      if (window.ipc) {
        window.ipc.postMessage(url)
      }
    })
    this.handleEvent("open_muse_internal", ({url, visible}) => {
      const box = document.getElementById("muse-internal")
      if (box) box.scrollIntoView()
      const rect = box ? box.getBoundingClientRect() : {x: 0, y: 0, width: 0, height: 0}
      if (window.ipc) {
        window.ipc.postMessage(
          "muse_internal\n" + url + "\n" + visible + "\n" +
          [rect.x, rect.y, rect.width, rect.height].join(",")
        )
      }
    })
    this.handleEvent("monitor_send", ({text}) => {
      if (window.ipc) {
        window.ipc.postMessage("monitor_send\n" + text)
      }
    })
    window.__instituteMonitorHook = this
    window.__instituteMonitorResponse = (text) => {
      if (window.__instituteMonitorHook) {
        window.__instituteMonitorHook.pushEvent("monitor_response", {text: text})
      }
    }
  }
}

BrowserOpener.destroyed = function() {
  if (window.ipc) window.ipc.postMessage("muse_internal\nhttps://muse.ai\nfalse\n0,0,0,0")
}

export default BrowserOpener
