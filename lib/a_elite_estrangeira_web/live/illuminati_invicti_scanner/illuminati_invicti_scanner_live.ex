defmodule AEliteEstrangeiraWeb.IlluminatiInvictiScannerLive do
  @moduledoc false

  use AEliteEstrangeiraWeb, :live_view

  require Logger

  alias AEliteEstrangeira.Alerts
  alias AEliteEstrangeira.Invicti

  @max_failed_connects 5
  @lockout_seconds 15 * 60

  def mount(_params, _session, socket) do
    api_url =
      Application.get_env(:a_elite_estrangeira, :invicti_api_url) || Invicti.default_url()

    socket =
      assign(socket, api_url: api_url, status: :disconnected, targets: [], error: nil)

    socket =
      case Invicti.get_key() do
        "" ->
          socket

        api_key ->
          case Invicti.list_targets(api_key, api_url) do
            {:ok, targets} ->
              Invicti.refresh_key()
              assign(socket, status: :connected, targets: targets)

            {:error, error} ->
              assign(socket, status: :error, error: Invicti.error_message(error))
          end
      end

    {:ok, socket}
  end

  def handle_event("connect", %{"api_url" => api_url, "api_key" => api_key}, socket) do
    api_url = String.trim(api_url)
    api_key = String.trim(api_key)

    cond do
      locked_out?() ->
        Logger.warning("invicti_scanner connect locked out")
        Alerts.record("connect", "lockout", "invicti", "denied")

        {:noreply,
         assign(socket,
           status: :error,
           targets: [],
           error: "Too many failed attempts. Try again later."
         )}

      not Invicti.valid_url?(api_url) ->
        host = URI.parse(api_url).host || "unknown"
        Logger.warning("invicti_scanner connect host=#{host} rejected")
        Alerts.record("connect", "rejected", host, "denied")

        {:noreply,
         assign(socket,
           api_url: api_url,
           status: :error,
           targets: [],
           error: "Invalid API URL"
         )}

      true ->
        Application.put_env(:a_elite_estrangeira, :invicti_api_url, api_url)
        Invicti.put_key(api_key)

        case Invicti.list_targets(api_key, api_url) do
          {:ok, targets} ->
            reset_failed_connects()
            Alerts.record("connect", "success", URI.parse(api_url).host, "ok")

            Logger.info(
              "invicti_scanner connect host=#{URI.parse(api_url).host} ok targets=#{length(targets)}"
            )

            {:noreply,
             assign(socket,
               api_url: api_url,
               status: :connected,
               targets: targets,
               error: nil
             )}

          {:error, error} ->
            if error == :unauthorized, do: record_failed_connect()

            Alerts.record("connect", "failed", URI.parse(api_url).host, "error")

            Logger.warning(
              "invicti_scanner connect host=#{URI.parse(api_url).host} error=#{inspect(error)}"
            )

            {:noreply,
             assign(socket,
               api_url: api_url,
               status: :error,
               targets: [],
               error: Invicti.error_message(error)
             )}
        end
    end
  end

  def handle_event("disconnect", _params, socket) do
    Invicti.clear_key()
    Logger.info("invicti_scanner disconnect")
    {:noreply, assign(socket, status: :disconnected, targets: [], error: nil)}
  end

  defp locked_out? do
    until = Application.get_env(:a_elite_estrangeira, :invicti_lockout_until, 0)
    System.system_time(:second) < until
  end

  defp record_failed_connect do
    count = Application.get_env(:a_elite_estrangeira, :invicti_failed_connects, 0) + 1

    if count >= @max_failed_connects do
      Application.put_env(:a_elite_estrangeira, :invicti_failed_connects, 0)

      Application.put_env(
        :a_elite_estrangeira,
        :invicti_lockout_until,
        System.system_time(:second) + @lockout_seconds
      )

      Logger.warning("invicti_scanner lockout after #{@max_failed_connects} failed connects")
    else
      Application.put_env(:a_elite_estrangeira, :invicti_failed_connects, count)
    end
  end

  defp reset_failed_connects do
    Application.put_env(:a_elite_estrangeira, :invicti_failed_connects, 0)
    Application.delete_env(:a_elite_estrangeira, :invicti_lockout_until)
  end
end
