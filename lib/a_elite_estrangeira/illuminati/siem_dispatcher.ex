defmodule AEliteEstrangeira.Illuminati.SiemDispatcher do
  @moduledoc """
  Redacted alert dispatch for SIEM, SOAR and MISP integration.

  The payload carries hash, category, severity, state, SLA, the
  pre-decided action and language catalog summary only. Raw session values, passwords, identifiers
  and log or matrix names never leave custody. The destination URL and
  credential come from runtime configuration, never from code.
  """

  require Logger

  @severities %{
    "cookies" => {"critical", "15 min", "revoke session"},
    "passwords" => {"critical", "15 min", "force reset"},
    "autofill" => {"high", "1 h", "notify owner"},
    "google_accounts" => {"high", "1 h", "notify owner"},
    "information" => {"medium", "4 h", "record"},
    "domain_detect" => {"medium", "4 h", "record"}
  }

  def payload(alert) when is_map(alert) do
    type = alert |> Map.get(:type, "other") |> to_string()
    {severity, sla, action} = Map.get(severities(), type, {"low", "24 h", "record"})

    language =
      alert
      |> Map.get(:language_code, "en")
      |> AEliteEstrangeira.Illuminati.LanguageCatalog.summary()

    Map.merge(language, %{
      source: "a_elite_estrangeira_institute",
      type: type,
      severity: severity,
      sla: sla,
      action: action,
      state: alert |> Map.get(:state, "observed") |> to_string(),
      status: "PENDING_REVOCATION",
      matrix_hash: Map.get(alert, :matrix_hash),
      host_hwid_hash: Map.get(alert, :host_hwid_hash),
      token_hash: Map.get(alert, :token_hash),
      files: Map.get(alert, :files, 0),
      lines: Map.get(alert, :lines, 0),
      detected_at: Map.get(alert, :detected_at, DateTime.utc_now() |> DateTime.to_iso8601()),
      value: "[REDACTED_PRIVACY_BY_DESIGN]",
      analytics: AEliteEstrangeira.Illuminati.Analytics.alert_summary(alert)
    })
  end

  defp severities do
    case :persistent_term.get({__MODULE__, :severities}, nil) do
      nil ->
        :persistent_term.put({__MODULE__, :severities}, @severities)
        @severities

      severities ->
        severities
    end
  end

  def dispatch(alert) when is_map(alert) do
    config = Application.get_env(:a_elite_estrangeira, __MODULE__, [])
    url = Keyword.get(config, :url) || System.get_env("SIEM_URL")

    if url in [nil, ""] do
      {:error, :not_configured}
    else
      headers =
        case Keyword.get(config, :token) || System.get_env("SIEM_TOKEN") do
          token when is_binary(token) and token != "" ->
            [{"authorization", "Bearer " <> token}]

          _ ->
            []
        end

      case Req.post(url, json: payload(alert), headers: headers, retry: false) do
        {:ok, %Req.Response{status: status}} when status in 200..299 ->
          Logger.info("siem dispatch ok status=#{status}")
          :ok

        {:ok, %Req.Response{status: status}} ->
          Logger.warning("siem dispatch rejected status=#{status}")
          {:error, {:rejected, status}}

        {:error, reason} ->
          Logger.warning("siem dispatch failed reason=#{inspect(reason.__struct__)}")
          {:error, :unreachable}
      end
    end
  end
end
