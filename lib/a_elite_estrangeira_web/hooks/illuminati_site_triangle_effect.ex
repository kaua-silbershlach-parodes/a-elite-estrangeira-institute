defmodule AEliteEstrangeiraWeb.IlluminatiSiteTriangleEffect do
  @moduledoc """
  Triangle effect state owned by the server.

  Replaces the former illuminati-site-triangle-effect.js script, which only forced
  data-triangle-effect back to "on" in the browser. The root layout now
  renders the attribute from this module, so the enabled animation is
  preserved without any client script.
  """

  @doc "The triangle effect stays enabled."
  def enabled?, do: true

  @doc "Value rendered into the root data-triangle-effect attribute."
  def attribute_value, do: if(enabled?(), do: "on", else: "off")
end
