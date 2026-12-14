const BrowserOpener = {
  mounted() {
    this.handleEvent("open_browser", ({url}) => {
      if (window.ipc) {
        window.ipc.postMessage(url)
      }
    })
  }
}

export default BrowserOpener
