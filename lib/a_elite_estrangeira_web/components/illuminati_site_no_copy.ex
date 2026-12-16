defmodule AEliteEstrangeiraWeb.IlluminatiSiteNoCopy do
  @moduledoc """
  Content protection rendered by the server.

  Replaces the former illuminati-site-no-copy.js script: the same user-select rules
  are emitted as a nonce style element, and drag protection is covered by
  -webkit-user-drag. Form fields stay selectable and editable.
  """

  use Phoenix.Component

  attr :nonce, :string, default: nil

  def style(assigns) do
    ~H"""
    <style id="elite-no-copy-style" nonce={@nonce}>
      html{-webkit-user-select:none;-moz-user-select:none;user-select:none;-webkit-touch-callout:none}
      input,textarea,select,[contenteditable]{-webkit-user-select:text;-moz-user-select:text;user-select:text;-webkit-touch-callout:default}
      img,a{-webkit-user-drag:none}
    </style>
    """
  end
end
