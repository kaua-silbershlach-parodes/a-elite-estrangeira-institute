defmodule AEliteEstrangeiraWeb.AudioExperienceEliteSound do
  @moduledoc """
  Site sound configuration owned by the server.

  Replaces the configuration half of the former
  audio-experience-elite-sound.js script: the asset URLs, the stored
  preference, the gain and volume levels, the hover selectors and the
  timing rules now live here, so templates and the remaining client
  hook read one definition instead of values buried in a script.

  Playback itself stays in the browser. The ambient track streams
  through a media element, the header and footer cues are decoded
  once on first use and played through WebAudio, and every start is
  gated by the browser autoplay policy and user activation. None of
  that can move server-side: the server can render the configuration
  and the initial enabled state, but only the browser can play,
  suspend on tab hide, and resume after a genuine gesture.
  """

  @storage_key "asound-enabled"
  @change_event "aelite:soundchange"
  @ready_attribute "data-elite-audio-ready"

  @audio_urls %{
    ambient:
      "https://res.cloudinary.com/letxdnsv/video/upload/v1797352500/10bde3adfaa6a2a8df55bd716e59bd73e9f70854.mp3?v=20261107-audiofix2",
    header_hover:
      "https://res.cloudinary.com/letxdnsv/video/upload/v1797352501/42b6a9b08660d057fb6bf6da5c3d567435f5e895.mp3?v=20261107-audiofix2",
    footer_hover:
      "https://res.cloudinary.com/letxdnsv/video/upload/v1797352502/700a27aebe55c422bf00ff0bd51a6b70d9feb626.mp3?v=20261107-audiofix2"
  }

  @master_gain 0.78
  @ambient_volume 0.13
  @cue_gains %{header_hover: 1.0, footer_hover: 0.2}
  @cue_throttle_ms 70
  @ambient_retry_dedupe_ms 900

  @header_hover_selector ".navigation-menu_trigger__AmZ48, .navigation-menu_link__vSiGj"
  @footer_hover_selector "footer a, #profile-menu a, #elite-lang-card .elite-lang-item"

  @gesture_events ~w(pointerover pointermove wheel scroll touchmove pointerdown keydown)

  @doc "Storage and cookie key carrying the sound preference."
  def storage_key, do: @storage_key

  @doc "Event dispatched after the preference changes, with the new flag as detail."
  def change_event, do: @change_event

  @doc "Root attribute marking that the audio runtime already booted."
  def ready_attribute, do: @ready_attribute

  @doc "Asset URL for the ambient track and the two hover cues."
  def audio_urls, do: @audio_urls

  @doc "Normalizes a stored preference; only the exact \"on\" value enables sound."
  def enabled?("on"), do: true
  def enabled?(_value), do: false

  @doc "Enabled flag from a cookie map, defaulting to off."
  def enabled_from_cookies(cookies) when is_map(cookies), do: enabled?(cookies[@storage_key])

  @doc "Master WebAudio gain while sound is enabled; zero while disabled."
  def master_gain(true), do: @master_gain
  def master_gain(false), do: 0

  @doc "Ambient media element volume while sound is enabled; zero while disabled."
  def ambient_volume(true), do: @ambient_volume
  def ambient_volume(false), do: 0

  @doc "Per-cue gain applied on top of the master gain."
  def cue_gain(kind), do: Map.fetch!(@cue_gains, kind)

  @doc "Minimum interval between two plays of the same hover cue."
  def cue_throttle_ms, do: @cue_throttle_ms

  @doc "Window in which repeated ambient start attempts of one type are ignored."
  def ambient_retry_dedupe_ms, do: @ambient_retry_dedupe_ms

  @doc "Elements whose hover plays the header cue."
  def header_hover_selector, do: @header_hover_selector

  @doc "Elements whose rendered text hover plays the footer cue."
  def footer_hover_selector, do: @footer_hover_selector

  @doc """
  First-interaction events that may start the ambient track. Wheel and
  scroll only count while moving down, and synthetic events never do.
  """
  def gesture_events, do: @gesture_events

  @doc "Whole configuration for the client hook, in one map."
  def config(enabled) when is_boolean(enabled) do
    %{
      storage_key: @storage_key,
      change_event: @change_event,
      ready_attribute: @ready_attribute,
      audio_urls: @audio_urls,
      enabled: enabled,
      master_gain: master_gain(enabled),
      ambient_volume: ambient_volume(enabled),
      cue_gains: @cue_gains,
      cue_throttle_ms: @cue_throttle_ms,
      ambient_retry_dedupe_ms: @ambient_retry_dedupe_ms,
      header_hover_selector: @header_hover_selector,
      footer_hover_selector: @footer_hover_selector,
      gesture_events: @gesture_events
    }
  end
end
