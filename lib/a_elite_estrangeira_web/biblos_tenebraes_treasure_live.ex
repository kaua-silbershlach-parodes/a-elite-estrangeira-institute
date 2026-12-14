defmodule AEliteEstrangeiraWeb.BiblosTenebraesTreasureLive do
  @moduledoc false

  use AEliteEstrangeiraWeb, :live_view

  @sectors_path Path.expand(
                  "../../native/ordo-elitis-extranae-o-e-e/sectors.json",
                  __DIR__
                )
  @external_resource @sectors_path
  @sectors @sectors_path |> File.read!() |> Jason.decode!()

  def mount(_params, _session, socket) do
    {:ok, assign(socket, sectors: @sectors)}
  end
end
