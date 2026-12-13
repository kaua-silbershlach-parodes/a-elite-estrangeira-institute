// YouTube background music integration (structure only).
// Plays audio in the background from a single YouTube link through
// the official IFrame Player API. The link is provided by config;
// nothing is hardcoded here.

export const YoutubeBackgroundMusic = {
  mounted() {
    this.videoUrl = this.el.dataset.videoUrl || null
    this.player = null
    this.ready = false
  },

  destroyed() {
    if (this.player && this.player.destroy) this.player.destroy()
  }
}
