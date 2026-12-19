defmodule AEliteEstrangeiraWeb.Api.V1.InstituteStateController do
  use AEliteEstrangeiraWeb, :controller

  def show(conn, _params) do
    json(conn, %{state: AEliteEstrangeira.InstituteState.get()})
  end
end
