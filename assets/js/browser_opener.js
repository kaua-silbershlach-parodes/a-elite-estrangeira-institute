const BrowserOpener = {
  mounted() {
    this.handleEvent("open_browser", ({url}) => {
      if (window.ipc) {
        window.ipc.postMessage(url)
      }
    })
    this.handleEvent("monitor_send", ({text}) => {
      if (window.ipc) {
        window.ipc.postMessage("monitor_send\n" + text)
      }
    })
    window.__museMonitorHook = this
    window.__museMonitorResponse = (text) => {
      if (window.__museMonitorHook) {
        window.__museMonitorHook.pushEvent("monitor_response", {text: text})
      }
    }
  }
}

export default BrowserOpener
