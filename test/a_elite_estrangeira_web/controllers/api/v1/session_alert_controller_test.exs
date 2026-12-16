defmodule AEliteEstrangeiraWeb.Api.V1.SessionAlertControllerTest do
  use AEliteEstrangeiraWeb.ConnCase, async: false
  test "accepts redacted alert and validates language", %{conn: conn} do
    AEliteEstrangeira.Backpressure.reset(:session_alert)
    conn = post(conn, "/api/v1/session-alerts", %{"token_hash" => "abc", "category" => "cookie", "language_code" => "pt"})
    assert %{"alert" => %{"language_code" => "pt", "status" => "PENDING_REVOCATION"}} = json_response(conn, 202)
  end
  test "unknown language falls back to en", %{conn: conn} do
    AEliteEstrangeira.Backpressure.reset(:session_alert)
    conn = post(conn, "/api/v1/session-alerts", %{"category" => "cookie", "language_code" => "xx"})
    assert %{"alert" => %{"language_code" => "en"}} = json_response(conn, 202)
  end
end
