defmodule AEliteEstrangeira.Pipeline.MatrixConsumer do
  @moduledoc """
  GenStage consumer with strict backpressure control (max_demand: 10).
  Consumes file batches from the 17 matrices and calls the native
  Rust NIFs, keeping memory stable under massive loads.
  """
  use GenStage
  alias AEliteEstrangeira.Institute.NativeEngine
  require Logger

  def start_link(opts) do
    GenStage.start_link(__MODULE__, opts)
  end

  @impl true
  def init(_opts) do
    {:consumer, :ok,
     subscribe_to: [
       {AEliteEstrangeira.Pipeline.MatrixProducer, max_demand: 10, min_demand: 2}
     ]}
  end

  @impl true
  def handle_events(file_paths, _from, state) do
    salt = Application.get_env(:a_elite_estrangeira, :token_salt)
    corp_domain = Application.get_env(:a_elite_estrangeira, :corp_domain)

    Enum.each(file_paths, fn file_path ->
      process_file_with_rust_nif(file_path, salt, corp_domain)
    end)

    {:noreply, [], state}
  end

  defp process_file_with_rust_nif(file_path, salt, corp_domain) do
    filename = Path.basename(file_path)

    case File.read(file_path) do
      {:ok, content} ->
        cond do
          String.contains?(filename, "information") ->
            telemetry = NativeEngine.parse_telemetry_file_nif(content)
            broadcast_and_save_telemetry(telemetry)

          String.contains?(filename, "passwords") ->
            credentials = NativeEngine.parse_passwords_log_nif(content, salt, corp_domain)
            broadcast_credentials(credentials)

          String.contains?(filename, "domain detect") ->
            summary = NativeEngine.parse_domain_detect_nif(content)
            broadcast_domain_summary(summary)

          String.contains?(filename, "Cookies") or String.contains?(filename, "Default.txt") ->
            cookies = NativeEngine.parse_netscape_log_nif(content, salt)
            broadcast_session_tokens(cookies)

          true ->
            :ok
        end

      {:error, reason} ->
        Logger.error("Failed to read file #{file_path}: #{inspect(reason)}")
    end
  end

  defp broadcast_and_save_telemetry(telemetry) do
    Phoenix.PubSub.broadcast(
      AEliteEstrangeira.PubSub,
      "institute:telemetry",
      {:telemetry_ingested, telemetry}
    )
  end

  defp broadcast_credentials(credentials) do
    Phoenix.PubSub.broadcast(
      AEliteEstrangeira.PubSub,
      "institute:alerts",
      {:credentials_compromised, credentials}
    )
  end

  defp broadcast_domain_summary(summary) do
    Phoenix.PubSub.broadcast(
      AEliteEstrangeira.PubSub,
      "institute:fast_path",
      {:high_value_target, summary}
    )
  end

  defp broadcast_session_tokens(cookies) do
    Phoenix.PubSub.broadcast(
      AEliteEstrangeira.PubSub,
      "institute:tokens",
      {:tokens_classified, cookies}
    )
  end
end
