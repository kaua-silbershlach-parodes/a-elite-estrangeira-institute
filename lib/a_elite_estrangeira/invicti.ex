defmodule AEliteEstrangeira.Invicti do
  @moduledoc false

  require Logger

  alias AEliteEstrangeira.Alerts
  alias AEliteEstrangeira.Backpressure
  alias AEliteEstrangeira.EtsRegistry

  @default_url "https://localhost:3443/api/v1"
  @full_scan_profile_id "11111111-1111-1111-1111-111111111111"
  @cert_fingerprint "45a08cc96eee93324295f56ba5d2ae75ae729d43d94f4ecb4ff458d35188465a"
  @key_ttl_seconds 30 * 60
  @circuit_max_failures 3
  @circuit_open_seconds 60
  @list_cache_ttl_ms 5_000

  def default_url, do: @default_url

  def accepted_fingerprints do
    Application.get_env(
      :a_elite_estrangeira,
      :invicti_cert_fingerprints,
      [@cert_fingerprint]
    )
  end

  def fingerprint_accepted?(fingerprint) when is_binary(fingerprint) do
    String.downcase(fingerprint) in accepted_fingerprints()
  end

  def fingerprint_accepted?(_), do: false

  def island_mode? do
    Application.get_env(:a_elite_estrangeira, :island_mode, true)
  end

  def valid_url?(url) do
    case URI.parse(url) do
      %URI{scheme: scheme, host: host}
      when scheme in ["http", "https"] and is_binary(host) and host != "" ->
        if island_mode?(), do: host in ["localhost", "127.0.0.1"], else: true

      _ ->
        false
    end
  end

  def get_key do
    case Application.get_env(:a_elite_estrangeira, :invicti_api_key, "") do
      "" ->
        ""

      key ->
        saved_at = Application.get_env(:a_elite_estrangeira, :invicti_key_saved_at, 0)

        cond do
          saved_at == 0 ->
            refresh_key()
            key

          System.system_time(:second) - saved_at > @key_ttl_seconds ->
            clear_key()
            Logger.info("invicti key expired")
            ""

          true ->
            key
        end
    end
  end

  def put_key(key) do
    Application.put_env(:a_elite_estrangeira, :invicti_api_key, key)
    Application.put_env(:a_elite_estrangeira, :invicti_key_saved_at, System.system_time(:second))
    :ok
  end

  def clear_key do
    Application.put_env(:a_elite_estrangeira, :invicti_api_key, "")
    Application.delete_env(:a_elite_estrangeira, :invicti_key_saved_at)
    :ok
  end

  def refresh_key do
    Application.put_env(:a_elite_estrangeira, :invicti_key_saved_at, System.system_time(:second))
    :ok
  end

  def list_targets(api_key, base_url \\ @default_url) do
    cached_list("targets", base_url, fn -> fetch_targets(api_key, base_url) end)
  end

  defp fetch_targets(api_key, base_url) do
    with :ok <- check_base_url(base_url),
         :ok <- check_circuit(),
         :ok <- throttle() do
      url = String.trim_trailing(base_url, "/") <> "/targets"

      (case Req.get(url,
              headers: %{"x-auth" => api_key},
              receive_timeout: 10_000,
              retry: false,
              connect_options: [transport_opts: transport_opts()]
            ) do
         {:ok, %Req.Response{status: 200, body: body}} ->
           record_success()
           {:ok, targets(body)}

         {:ok, %Req.Response{status: status, body: body}} when status in [401, 403] ->
           Logger.warning("invicti api http_error status=#{status} body=#{Alerts.sanitize(inspect(body))}")
           {:error, :unauthorized}

         {:ok, %Req.Response{status: status, body: body}} ->
           Logger.warning("invicti api http_error status=#{status} body=#{Alerts.sanitize(inspect(body))}")
           {:error, "API request failed"}

         {:error, exception} ->
           record_transport_failure()
           Logger.warning("invicti api transport_error error=#{inspect(exception)}")
           {:error, "API request failed"}
       end)
      |> log_api("list_targets", base_url)
    end
  end

  def error_message(:unauthorized), do: "API request failed"
  def error_message(message) when is_binary(message), do: message

  def create_scan(api_key, target_id, base_url \\ @default_url) do
    with :ok <- check_base_url(base_url),
         :ok <- check_circuit(),
         :ok <- throttle() do
      url = String.trim_trailing(base_url, "/") <> "/scans"

      body = %{
        "target_id" => target_id,
        "profile_id" => @full_scan_profile_id,
        "schedule" => %{"disable" => true}
      }

      case Req.post(url,
             json: body,
             headers: %{"x-auth" => api_key},
             receive_timeout: 10_000,
             retry: false,
             connect_options: [transport_opts: transport_opts()]
           ) do
        {:ok, %Req.Response{status: status, body: resp_body}} when status in 200..299 ->
          record_success()

          case resp_body["scan_id"] do
            scan_id when is_binary(scan_id) ->
              if valid_uuid?(scan_id) do
                {:ok, scan_id}
              else
                Logger.warning("invicti api invalid scan_id=#{Alerts.sanitize(inspect(scan_id))}")
                {:error, "API request failed"}
              end

            _ ->
              Logger.warning("invicti api missing scan_id")
              {:error, "API request failed"}
          end

        {:ok, %Req.Response{status: status, body: resp_body}} ->
          Logger.warning("invicti api http_error status=#{status} body=#{Alerts.sanitize(inspect(resp_body))}")
          {:error, "API request failed"}

        {:error, exception} ->
          record_transport_failure()
          Logger.warning("invicti api transport_error error=#{inspect(exception)}")
          {:error, "API request failed"}
      end
      |> log_api("create_scan", base_url)
    end
  end

  def list_scans(api_key, base_url \\ @default_url) do
    cached_list("scans", base_url, fn -> fetch_scans(api_key, base_url) end)
  end

  defp fetch_scans(api_key, base_url) do
    with :ok <- check_base_url(base_url),
         :ok <- check_circuit(),
         :ok <- throttle() do
      url = String.trim_trailing(base_url, "/") <> "/scans"

      case Req.get(url,
             headers: %{"x-auth" => api_key},
             receive_timeout: 10_000,
             retry: false,
             connect_options: [transport_opts: transport_opts()]
           ) do
        {:ok, %Req.Response{status: 200, body: body}} ->
          record_success()
          {:ok, scans(body)}

        {:ok, %Req.Response{status: status, body: body}} ->
          Logger.warning("invicti api http_error status=#{status} body=#{Alerts.sanitize(inspect(body))}")
          {:error, "API request failed"}

        {:error, exception} ->
          record_transport_failure()
          Logger.warning("invicti api transport_error error=#{inspect(exception)}")
          {:error, "API request failed"}
      end
      |> log_api("list_scans", base_url)
    end
  end

  def get_scan(api_key, scan_id, base_url \\ @default_url) do
    with :ok <- check_base_url(base_url),
         :ok <- check_scan_id(scan_id),
         :ok <- check_circuit(),
         :ok <- throttle() do
      url = String.trim_trailing(base_url, "/") <> "/scans/" <> scan_id

      case Req.get(url,
             headers: %{"x-auth" => api_key},
             receive_timeout: 10_000,
             retry: false,
             connect_options: [transport_opts: transport_opts()]
           ) do
        {:ok, %Req.Response{status: 200, body: body}} ->
          record_success()

          if valid_scan?(body) do
            {:ok, body}
          else
            Logger.warning("invicti api invalid scan body")
            {:error, "API request failed"}
          end

        {:ok, %Req.Response{status: status, body: body}} ->
          Logger.warning("invicti api http_error status=#{status} body=#{Alerts.sanitize(inspect(body))}")
          {:error, "API request failed"}

        {:error, exception} ->
          record_transport_failure()
          Logger.warning("invicti api transport_error error=#{inspect(exception)}")
          {:error, "API request failed"}
      end
      |> log_api("get_scan", base_url)
    end
  end

  def stop_scan(api_key, scan_id, base_url \\ @default_url) do
    with :ok <- check_base_url(base_url),
         :ok <- check_scan_id(scan_id),
         :ok <- check_circuit(),
         :ok <- throttle() do
      url = String.trim_trailing(base_url, "/") <> "/scans/" <> scan_id <> "/abort"

      case Req.post(url,
             headers: %{"x-auth" => api_key},
             receive_timeout: 10_000,
             retry: false,
             connect_options: [transport_opts: transport_opts()]
           ) do
        {:ok, %Req.Response{status: status}} when status in 200..299 ->
          record_success()
          :ok

        {:ok, %Req.Response{status: status, body: body}} ->
          Logger.warning("invicti api http_error status=#{status} body=#{Alerts.sanitize(inspect(body))}")
          {:error, "API request failed"}

        {:error, exception} ->
          record_transport_failure()
          Logger.warning("invicti api transport_error error=#{inspect(exception)}")
          {:error, "API request failed"}
      end
      |> log_api("stop_scan", base_url)
    end
  end

  # Short TTL cache for list endpoints, keyed by hashed base URL.
  defp cached_list(kind, base_url, fun) do
    key = "invicti:" <> kind <> ":" <> (:crypto.hash(:sha256, to_string(base_url)) |> Base.encode16(case: :lower) |> binary_part(0, 32))
    case EtsRegistry.get(EtsRegistry, key) do
      {:ok, value} -> value
      :miss ->
        result = fun.()
        case result do
          {:ok, _} -> _ = EtsRegistry.put(EtsRegistry, key, result, @list_cache_ttl_ms)
          _ -> :ok
        end
        result
    end
  end

  defp transport_opts do
    [
      verify: :verify_peer,
      verify_fun: {&verify_cert/3, :first}
    ]
  end

  defp verify_cert({:bad_cert, reason}, _event, _state) do
    {:fail, reason}
  end

  defp verify_cert({:extension, _extension}, _event, state) do
    {:valid, state}
  end

  defp verify_cert({:cert, der}, _event, :first) do
    fingerprint = :crypto.hash(:sha256, der) |> Base.encode16(case: :lower)

    if fingerprint_accepted?(fingerprint) do
      {:valid, :checked}
    else
      Alerts.record("tls", "fingerprint_mismatch", "invicti", "error")
      {:fail, :fingerprint_mismatch}
    end
  end

  defp verify_cert({:cert, _der}, _event, :checked) do
    {:valid, :checked}
  end

  defp verify_cert(_other, _event, state) do
    {:valid, state}
  end

  defp throttle do
    case Backpressure.check(:invicti) do
      :ok ->
        :ok

      {:shed, retry_after_ms} ->
        Process.sleep(retry_after_ms)
        throttle()
    end
  end

  defp log_api(result, operation, base_url) do
    host = URI.parse(base_url).host

    case result do
      {:ok, value} when is_list(value) ->
        Logger.info("invicti #{operation} host=#{host} ok count=#{length(value)}")

      {:ok, _value} ->
        Logger.info("invicti #{operation} host=#{host} ok")

      :ok ->
        Logger.info("invicti #{operation} host=#{host} ok")

      {:error, message} ->
        Logger.warning("invicti #{operation} host=#{host} error=#{inspect(message)}")
    end

    result
  end

  defp check_circuit do
    open_until = Application.get_env(:a_elite_estrangeira, :invicti_circuit_open_until, 0)

    if System.system_time(:second) < open_until do
      Logger.warning("invicti circuit open")
      {:error, "API request failed"}
    else
      :ok
    end
  end

  defp record_transport_failure do
    failures = Application.get_env(:a_elite_estrangeira, :invicti_circuit_failures, 0) + 1

    if failures >= @circuit_max_failures do
      Application.put_env(:a_elite_estrangeira, :invicti_circuit_failures, 0)

      Application.put_env(
        :a_elite_estrangeira,
        :invicti_circuit_open_until,
        System.system_time(:second) + @circuit_open_seconds
      )

      Alerts.record("circuit", "open", "invicti", "open")
      Logger.warning("invicti circuit open after #{@circuit_max_failures} transport failures")
    else
      Application.put_env(:a_elite_estrangeira, :invicti_circuit_failures, failures)
    end
  end

  defp record_success do
    Application.put_env(:a_elite_estrangeira, :invicti_circuit_failures, 0)
  end

  defp check_base_url(base_url) do
    if valid_url?(base_url), do: :ok, else: {:error, "Invalid API URL"}
  end

  defp check_scan_id(scan_id) do
    if valid_uuid?(scan_id), do: :ok, else: {:error, "Invalid scan ID"}
  end

  defp valid_uuid?(value) when is_binary(value) do
    String.match?(
      value,
      ~r/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
    )
  end

  defp valid_uuid?(_), do: false

  defp valid_target?(%{"address" => address, "target_id" => target_id} = target)
       when is_binary(address) and is_binary(target_id) do
    valid_uuid?(target_id) and
      (case URI.parse(address) do
         %URI{scheme: scheme, host: host}
         when scheme in ["http", "https"] and is_binary(host) and host != "" ->
           true

         _ ->
           false
       end) and
      (is_nil(target["description"]) or is_binary(target["description"]))
  end

  defp valid_target?(_), do: false

  defp valid_scan?(%{"scan_id" => scan_id, "status" => status, "target_id" => target_id} = scan)
       when is_binary(scan_id) and is_binary(status) and is_binary(target_id) do
    valid_uuid?(scan_id) and valid_uuid?(target_id) and valid_session?(scan["current_session"])
  end

  defp valid_scan?(_), do: false

  defp valid_session?(nil), do: true

  defp valid_session?(session) when is_map(session) do
    is_nil(session["status"]) or is_binary(session["status"])
  end

  defp valid_session?(_), do: false

  defp targets(%{"targets" => targets}) when is_list(targets),
    do: Enum.filter(targets, &valid_target?/1)

  defp targets(targets) when is_list(targets), do: Enum.filter(targets, &valid_target?/1)
  defp targets(_), do: []

  defp scans(%{"scans" => scans}) when is_list(scans), do: Enum.filter(scans, &valid_scan?/1)
  defp scans(scans) when is_list(scans), do: Enum.filter(scans, &valid_scan?/1)
  defp scans(_), do: []
end
