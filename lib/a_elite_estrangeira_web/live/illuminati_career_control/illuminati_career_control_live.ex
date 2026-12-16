defmodule AEliteEstrangeiraWeb.IlluminatiCareerControlLive do
  @moduledoc false
  use AEliteEstrangeiraWeb, :live_view
  alias AEliteEstrangeira.EtsRegistry
  alias AEliteEstrangeira.Illuminati.CareerReadiness
  @dedupe_ttl_ms 86_400_000
  def mount(_params, _session, socket), do: {:ok, socket}
  def readiness_plan(input), do: CareerReadiness.plan(input)
  @doc "Dedupe guard: :new first time, :duplicate after. Hash only."
  def mark_application(destination_hash, resume_version_hash) when is_binary(destination_hash) and is_binary(resume_version_hash) do
    key = "career:application:" <> (:crypto.hash(:sha256, destination_hash <> ":" <> resume_version_hash) |> Base.encode16(case: :lower) |> binary_part(0, 32))
    case EtsRegistry.mark_seen(EtsRegistry, key, @dedupe_ttl_ms) do
      :duplicate -> :duplicate
      _ -> :new
    end
  end
end
