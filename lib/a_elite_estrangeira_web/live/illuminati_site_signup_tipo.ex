defmodule AEliteEstrangeiraWeb.IlluminatiSiteSignupTipo do
  @moduledoc """
  Signup type selection.

  The former illuminati-site-signup-tipo.js stored the signup type and returned to the root; that behavior already lives in the account routing layer, and the type values are owned here.
  """

  @tipos ["pessoal", "crianca", "empresa"]

  @doc "Valid signup types."
  def tipos, do: @tipos
end
