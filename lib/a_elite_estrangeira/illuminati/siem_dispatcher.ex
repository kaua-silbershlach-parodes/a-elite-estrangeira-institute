defmodule AEliteEstrangeira.Illuminati.SiemDispatcher do
  @moduledoc """
  Redacted alert dispatch for SIEM, SOAR and MISP integration.

  The payload carries hash, category, severity, state, SLA, the
  pre-decided action and language catalog summary only. Raw session values, passwords, identifiers
  and log or matrix names never leave custody. The destination URL and
  credential come from runtime configuration, never from code. Dispatch
  stays inside the configured segment: loopback only in island mode,
  HTTPS elsewhere, with redirects refused.
  """

  require Logger

  @loopback_hosts ["localhost", "127.0.0.1", "::1"]
  @max_transitions 32
  @max_count 10_000_000

  def payload(alert) when is_map(alert) do
    type =
      alert
      |> Map.get(:type, "other")
      |> AEliteEstrangeira.Illuminati.DetectionLifecycle.normalize_type()

    type = if type == "", do: "other", else: type

    %{severity: severity, sla: sla, action: action} =
      AEliteEstrangeira.Illuminati.DetectionLifecycle.for_type(type)

    state =
      AEliteEstrangeira.Illuminati.DetectionLifecycle.normalize_state(
        Map.get(alert, :state) || Map.get(alert, :status)
      )

    language =
      alert
      |> Map.get(:language_code, "en")
      |> AEliteEstrangeira.Illuminati.LanguageCatalog.summary()

    owner = owner(Map.get(alert, :owner))

    Map.merge(language, %{
      source: "a_elite_estrangeira_institute",
      type: type,
      severity: severity,
      sla: sla,
      action: action,
      state: state,
      status: AEliteEstrangeira.Illuminati.DetectionLifecycle.status_for(state),
      owner: owner.label,
      owner_hash: owner.hash,
      acknowledged_at: timestamp_or_nil(Map.get(alert, :acknowledged_at)),
      transitions: transitions(Map.get(alert, :transitions)),
      matrix_hash: masked_hash(Map.get(alert, :matrix_hash)),
      host_hwid_hash: masked_hash(Map.get(alert, :host_hwid_hash)),
      token_hash: masked_hash(Map.get(alert, :token_hash)),
      files: count(Map.get(alert, :files)),
      lines: count(Map.get(alert, :lines)),
      detected_at:
        timestamp_or_nil(Map.get(alert, :detected_at)) ||
          DateTime.utc_now() |> DateTime.to_iso8601(),
      value: "[REDACTED_PRIVACY_BY_DESIGN]",
      analytics: AEliteEstrangeira.Illuminati.Analytics.alert_summary(alert)
    })
  end

  def valid_url?(url) when is_binary(url) do
    case URI.parse(url) do
      %URI{scheme: scheme, host: host, userinfo: nil, fragment: nil}
      when is_binary(host) and host != "" ->
        host = String.downcase(host)
        loopback = host in @loopback_hosts
        transport = scheme == "https" or (scheme == "http" and loopback)
        segment = if AEliteEstrangeira.Invicti.island_mode?(), do: loopback, else: true
        transport and segment

      _ ->
        false
    end
  end

  def valid_url?(_url), do: false

  def dispatch(alert) when is_map(alert) do
    config = Application.get_env(:a_elite_estrangeira, __MODULE__, [])
    url = Keyword.get(config, :url) || System.get_env("SIEM_URL")
    token = Keyword.get(config, :token) || System.get_env("SIEM_TOKEN")

    cond do
      url in [nil, ""] ->
        {:error, :not_configured}

      not valid_url?(url) ->
        Logger.warning("siem dispatch refused invalid destination")
        {:error, :invalid_url}

      not loopback_url?(url) and not (is_binary(token) and token != "") ->
        Logger.warning("siem dispatch refused unauthenticated destination")
        {:error, :not_configured}

      true ->
        headers =
          if is_binary(token) and token != "" do
            [{"authorization", "Bearer " <> token}]
          else
            []
          end

        case Req.post(url,
               json: payload(alert),
               headers: headers,
               retry: false,
               redirect: false,
               receive_timeout: 10_000
             ) do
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

  defp loopback_url?(url) do
    case URI.parse(url) do
      %URI{host: host} when is_binary(host) -> String.downcase(host) in @loopback_hosts
      _ -> false
    end
  end

  defp owner(value) when is_binary(value) and value not in ["", "unassigned"] do
    %{label: "assigned", hash: sha256(value)}
  end

  defp owner(_value), do: %{label: "unassigned", hash: nil}

  defp transitions(values) when is_list(values) do
    values
    |> Enum.take(-@max_transitions)
    |> Enum.map(fn
      value when is_map(value) ->
        %{
          state:
            AEliteEstrangeira.Illuminati.DetectionLifecycle.normalize_state(
              Map.get(value, :state) || Map.get(value, "state")
            ),
          at: timestamp_or_nil(Map.get(value, :at) || Map.get(value, "at"))
        }

      _ ->
        %{state: "observed", at: nil}
    end)
  end

  defp transitions(_values), do: []

  defp timestamp_or_nil(value) when is_binary(value) and byte_size(value) <= 32 do
    if Regex.match?(~r/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/, value) do
      value
    end
  end

  defp timestamp_or_nil(_value), do: nil

  defp masked_hash(value) when is_binary(value) and value != "" do
    if Regex.match?(~r/^[0-9a-fA-F]{8,128}$/, value) do
      String.downcase(value)
    else
      sha256(value)
    end
  end

  defp masked_hash(_value), do: nil

  defp count(value) when is_integer(value), do: value |> max(0) |> min(@max_count)
  defp count(_value), do: 0

  defp sha256(value) do
    :crypto.hash(:sha256, value) |> Base.encode16(case: :lower)
  end
end
