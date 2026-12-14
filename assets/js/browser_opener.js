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
    window.__instituteMonitorHook = this
    window.__instituteMonitorResponse = (text) => {
      if (window.__instituteMonitorHook) {
        window.__instituteMonitorHook.pushEvent("monitor_response", {text: text})
      }
    }
  }
}

export default BrowserOpener
