import "phoenix_html"
import {Socket} from "phoenix"
import {LiveSocket} from "phoenix_live_view"
import Downloader from "./downloader"
import BrowserOpener from "./browser_opener"

const csrfMeta = document.querySelector("meta[name='csrf-token']")
if (!csrfMeta) throw new Error("csrf-token meta tag not found, so LiveSocket has no CSRF token to send")
const csrfToken = csrfMeta.getAttribute("content")
const liveSocket = new LiveSocket("/live", Socket, {
  longPollFallbackMs: 2500,
  params: {_csrf_token: csrfToken},
  hooks: {Downloader, BrowserOpener},
})

liveSocket.connect()

if (process.env.NODE_ENV === "development") {
  window.liveSocket = liveSocket
}
