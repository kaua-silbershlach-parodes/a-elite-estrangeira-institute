defmodule AEliteEstrangeira.Integrations.YoutubeBackgroundMusic do
  @moduledoc """
  YouTube background music integration (structure only).

  Holds the single YouTube link used for background playback through
  the official IFrame Player API on the client. Configuration comes
  from the application environment; no link is hardcoded here.
  """

  @doc "Returns the configured background music link, or nil."
  def video_url do
    Application.get_env(:a_elite_estrangeira, __MODULE__, [])[:video_url]
  end
end
