# Institute benchmark: real-path measurement with warmup and percentiles.
# Run against a running instance: BENCH_URL=https://localhost:666 mix run benchmark.exs

defmodule InstituteBenchmark do
  @warmup 10
  @samples 100

  def run do
    url = System.get_env("BENCH_URL", "https://localhost:666")

    measure("language lookup", fn ->
      AEliteEstrangeira.Illuminati.LanguageCatalog.lookup("pt")
    end)

    measure("language search", fn ->
      AEliteEstrangeira.Illuminati.LanguageCatalog.search("Deutsch")
    end)

    measure("siem payload", fn ->
      AEliteEstrangeira.Illuminati.SiemDispatcher.payload(%{
        type: "cookies",
        language_code: "pt"
      })
    end)

    measure("backpressure check", fn ->
      AEliteEstrangeira.Backpressure.check(:session_alert)
    end)

    IO.puts("target: #{url}")
  end

  defp measure(name, fun) do
    for _ <- 1..@warmup, do: fun.()

    samples =
      for _ <- 1..@samples do
        start = System.monotonic_time(:microsecond)
        fun.()
        System.monotonic_time(:microsecond) - start
      end
      |> Enum.sort()

    avg = Enum.sum(samples) / @samples
    p50 = Enum.at(samples, div(@samples, 2))
    p95 = Enum.at(samples, trunc(@samples * 0.95) - 1)

    IO.puts(
      "#{name}: avg #{Float.round(avg, 1)}us p50 #{p50}us p95 #{p95}us " <>
        "min #{hd(samples)}us max #{List.last(samples)}us"
    )
  end
end

InstituteBenchmark.run()
