defmodule AEliteEstrangeiraWeb.ConnCase do
  @moduledoc false

  use ExUnit.CaseTemplate

  using do
    quote do
      @endpoint AEliteEstrangeiraWeb.Endpoint

      use AEliteEstrangeiraWeb, :verified_routes

      import Plug.Conn
      import Phoenix.ConnTest
    end
  end

  setup do
    {:ok, conn: Phoenix.ConnTest.build_conn()}
  end
end
