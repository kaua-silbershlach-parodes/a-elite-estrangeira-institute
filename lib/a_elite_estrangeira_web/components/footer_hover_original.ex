defmodule AEliteEstrangeiraWeb.FooterHoverOriginal do
  @moduledoc """
  Footer hover arrows rendered by the server.

  Replaces the former footer-hover-original.js script, which walked
  every footer link in the browser, wrapped its label text and
  appended the hover arrow. The home template now carries the same
  label spans, arrow markup and data attributes from the server, and
  this component renders the arrow for any future footer link.
  """

  use Phoenix.Component

  def arrow(assigns) do
    ~H"""
    <span class="illuminati-footer-hover-arrow" aria-hidden="true"><span class="illuminati-arrow-switch"><span class="illuminati-arrow-sans"><svg
          viewBox="0 0 32 32"
          aria-hidden="true"
        ><path
            fill="currentColor"
            d="M24.35 18H0v-4h24.35L13.15 2.8 16 0l16 16-16 16-2.85-2.8z"
          ></path></svg></span><span class="illuminati-arrow-legacy">↗</span></span></span>
    """
  end
end
