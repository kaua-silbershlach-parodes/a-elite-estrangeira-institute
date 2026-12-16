defmodule AEliteEstrangeiraWeb.IlluminatiWhatsAppLeadsLive do
  @moduledoc false
  use AEliteEstrangeiraWeb, :live_view
  alias AEliteEstrangeira.EtsRegistry
  @dedupe_ttl_ms 86_400_000
  def mount(_params, _session, socket), do: {:ok, socket}
  @doc "Dedupe guard: :new first time, :duplicate after. Hash only."
  def mark_lead(contact_hash) when is_binary(contact_hash) do
    key = "whatsapp:lead:" <> (:crypto.hash(:sha256, contact_hash) |> Base.encode16(case: :lower) |> binary_part(0, 32))
    case EtsRegistry.mark_seen(EtsRegistry, key, @dedupe_ttl_ms) do
      :duplicate -> :duplicate
      _ -> :new
    end
  end
end
