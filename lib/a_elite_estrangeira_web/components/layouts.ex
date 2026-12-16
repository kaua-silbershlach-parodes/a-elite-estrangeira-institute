defmodule AEliteEstrangeiraWeb.Layouts do
  @moduledoc false

  use AEliteEstrangeiraWeb, :html

  embed_templates "layouts/*"

  attr :name, :string, required: true
  attr :nonce, :string, default: nil
  attr :defer, :boolean, default: false

  @doc """
  Renders a site script as a base64 data URI with the request CSP nonce.
  """
  def illuminati_site_script(assigns) do
    src =
      if AEliteEstrangeiraWeb.ScriptAssets.hashed?(assigns.name) do
        AEliteEstrangeiraWeb.ScriptAssets.hashed_path(assigns.name)
      else
        AEliteEstrangeiraWeb.ScriptAssets.data_uri(assigns.name)
      end

    assigns = assign(assigns, :src, src)

    ~H"""
    <script src={@src} nonce={@nonce} defer={@defer}></script>
    """
  end
end
