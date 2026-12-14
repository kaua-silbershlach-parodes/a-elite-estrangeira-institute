defmodule AEliteEstrangeiraWeb.Api.V1.SessionAlertController do
  @moduledoc """
  Redacted session alert intake for SIEM, SOAR and MISP integration.

  Payloads carry hash, category, severity and status only. Raw session
  values are never accepted or returned.
  """

  use AEliteEstrangeiraWeb, :controller

  def create(conn, params) do
    alert = %{
      token_hash: params["token_hash"],
      category: params["category"],
      severity: params["severity"],
      status: "PENDING_REVOCATION"
    }

    conn
    |> put_status(:accepted)
    |> json(%{alert: alert})
  end
end
