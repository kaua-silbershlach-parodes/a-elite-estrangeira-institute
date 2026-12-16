defmodule AEliteEstrangeiraWeb.IlluminatiSiteEnterpriseForm do
  @moduledoc """
  Enterprise page form guard, owned by the server.

  Replaces the former illuminati-site-enterprise-form.js script. There is no
  lead backend or destination, so submission is held: the native
  submit would put the field values in the URL. The reference markup
  ships its selects disabled and enables them when the page mounts;
  the server renders them enabled instead. Select enhancement is
  `AEliteEstrangeiraWeb.Plugs.IlluminatiSiteGoogleSelect`.
  """

  @scope_class "elite-enterprise-scope"
  @guard_attr "data-elite-enterprise-guard"

  def scope_class, do: @scope_class
  def guard_attr, do: @guard_attr

  @doc "Form attributes: submission is held, never sent to the URL."
  def form_attrs do
    [{String.to_atom(@guard_attr), "1"}, "phx-submit": "enterprise_form_guard"]
  end

  @doc "Selects render enabled; the reference disabled state is dropped."
  def select_attrs(attrs \\ []), do: Keyword.delete(attrs, :disabled)

  @doc "LiveView event handler target: acknowledge and keep the values local."
  def handle_submit(_params, socket), do: {:noreply, socket}
end
