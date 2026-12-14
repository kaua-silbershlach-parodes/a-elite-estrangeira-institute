export default {
  mounted() {
    this.handleEvent("download_results", ({filename, json}) => {
      if (!isSafeFilename(filename)) return
      const blob = new Blob([json], {type: "application/json"})
      const url = URL.createObjectURL(blob)
      const a = document.createElement("a")
      a.href = url
      a.download = filename
      a.click()
      setTimeout(() => URL.revokeObjectURL(url), 1000)
    })
  }
}

function isSafeFilename(filename) {
  return typeof filename === "string"
    && filename.length > 0
    && filename.endsWith(".json")
    && !filename.includes("/")
    && !filename.includes("\\")
    && !filename.includes("..")
}
