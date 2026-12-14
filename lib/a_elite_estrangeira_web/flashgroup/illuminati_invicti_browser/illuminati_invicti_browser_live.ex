defmodule AEliteEstrangeiraWeb.IlluminatiInvictiBrowserLive do
  @moduledoc false

  use AEliteEstrangeiraWeb, :live_view

  require Logger

  alias AEliteEstrangeira.Alerts
  alias AEliteEstrangeira.Invicti

  def mount(_params, _session, socket) do
    api_url =
      Application.get_env(:a_elite_estrangeira, :invicti_api_url) || Invicti.default_url()

    api_key = Invicti.get_key()

    socket =
      assign(socket,
        api_url: api_url,
        api_key: api_key,
        targets: [],
        target: nil,
        url: "",
        scans: [],
        running_scan: nil,
        error: nil
      )

    socket =
      if api_key != "" do
        socket |> load_targets() |> load_scans()
      else
        socket
      end

    {:ok, socket}
  end

  def handle_event("load_url", %{"url" => url}, socket) do
    url = normalize_url(url, default_url(socket.assigns.targets))

    if valid_url?(url, socket.assigns.targets) do
      target = find_target(socket.assigns.targets, url)
      Logger.info("invicti_browser load_url host=#{URI.parse(url).host}")
      Alerts.record("browser", "url_opened", URI.parse(url).host, "ok")

      socket =
        socket
        |> assign(url: url, target: target, error: nil)
        |> put_running_scan()
        |> push_event("open_browser", %{url: url})

      {:noreply, socket}
    else
      Logger.warning("invicti_browser load_url host=#{inspect(URI.parse(url).host)} rejected")
      Alerts.record("browser", "url_rejected", URI.parse(url).host || "unknown", "denied")

      {:noreply, assign(socket, error: "Invalid URL")}
    end
  end

  def handle_event("start_scan", _params, socket) do
    %{api_key: api_key, api_url: api_url, target: target} = socket.assigns

    case Invicti.create_scan(api_key, target["target_id"], api_url) do
      {:ok, scan_id} ->
        Logger.info("invicti_browser start_scan target=#{target["target_id"]} scan=#{scan_id}")
        socket = socket |> load_scans() |> assign(error: nil)
        {:noreply, socket}

      {:error, message} ->
        Logger.warning("invicti_browser start_scan target=#{target["target_id"]} error=#{inspect(message)}")
        {:noreply, assign(socket, error: message)}
    end
  end

  def handle_event("stop_scan", _params, socket) do
    %{api_key: api_key, api_url: api_url, running_scan: running} = socket.assigns

    case Invicti.stop_scan(api_key, running["scan_id"], api_url) do
      :ok ->
        Logger.info("invicti_browser stop_scan scan=#{running["scan_id"]} ok")
        socket = socket |> load_scans() |> assign(error: nil)
        {:noreply, socket}

      {:error, message} ->
        Logger.warning("invicti_browser stop_scan scan=#{running["scan_id"]} error=#{inspect(message)}")
        {:noreply, assign(socket, error: message)}
    end
  end

  def handle_event("refresh_scans", _params, socket) do
    {:noreply, load_scans(socket)}
  end

  defp load_targets(socket) do
    %{api_key: api_key, api_url: api_url} = socket.assigns

    case Invicti.list_targets(api_key, api_url) do
      {:ok, targets} ->
        target = List.first(targets)
        assign(socket, targets: targets, target: target, url: target["address"] || "")

      {:error, error} ->
        assign(socket, error: Invicti.error_message(error))
    end
  end

  defp load_scans(socket) do
    %{api_key: api_key, api_url: api_url} = socket.assigns

    case Invicti.list_scans(api_key, api_url) do
      {:ok, scans} -> socket |> assign(scans: scans) |> put_running_scan()
      {:error, message} -> assign(socket, error: message)
    end
  end

  defp put_running_scan(socket) do
    %{target: target, scans: scans} = socket.assigns

    running =
      if target do
        Enum.find(scans, fn scan ->
          scan["target_id"] == target["target_id"] and
            get_in(scan, ["current_session", "status"]) == "processing"
        end)
      end

    assign(socket, running_scan: running)
  end

  defp default_url([]), do: "https://localhost:666"
  defp default_url([target | _]), do: target["address"] || "https://localhost:666"

  defp normalize_url(url, default_url) do
    url = String.trim(url)

    cond do
      url == "" ->
        default_url

      String.starts_with?(url, "http://") or String.starts_with?(url, "https://") ->
        url

      true ->
        "https://" <> url
    end
  end

  defp valid_url?(url, targets) do
    case URI.parse(url) do
      %URI{scheme: scheme, host: host, userinfo: nil}
      when scheme in ["http", "https"] and is_binary(host) and host != "" ->
        allowed_host?(targets, host)

      _ ->
        false
    end
  end

  defp allowed_host?(targets, host) do
    host in ["localhost", "127.0.0.1"] or
      Enum.any?(targets, fn t ->
        is_binary(t["address"]) and URI.parse(t["address"]).host == host
      end)
  end

  defp find_target(targets, url) do
    host = URI.parse(url).host

    Enum.find(targets, fn t ->
      t["address"] == url or
        (is_binary(t["address"]) and URI.parse(t["address"]).host == host)
    end)
  end
end
