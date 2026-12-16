#!/usr/bin/env elixir
# Real HTTP benchmark over a plain TCP socket (:gen_tcp). No dependencies,
# no credentials, no TLS: point it at a plain-HTTP endpoint (for example a
# local server). Each request opens a new connection and sends
# `Connection: close`, so the numbers include TCP connect time.
#
# Usage:
#   BENCH_HOST=127.0.0.1 BENCH_PORT=8080 BENCH_PATH=/ elixir benchmark.exs
#
# Environment:
#   BENCH_HOST           target host            (default "127.0.0.1")
#   BENCH_PORT           target port            (default 8080)
#   BENCH_PATH           request path           (default "/")
#   BENCH_REQUESTS       measured requests      (default 100)
#   BENCH_WARMUP         warmup requests, excluded from the report (default 10)
#   BENCH_CONCURRENCY    parallel connections   (default 10)
#   BENCH_TIMEOUT_MS     per-request deadline   (default 5000)
#   BENCH_JSON           "1" to also print one JSON summary line (default off)
#   BENCH_FAIL_ON_ERROR  "0" to exit 0 even when requests fail (default: fail)
#
# Internal measurements kept per request (all from a monotonic clock):
# connect time, time to first byte (from request start) and total time.

defmodule Benchmark do
  def main do
    config = %{
      host: env("BENCH_HOST", "127.0.0.1"),
      port: env_int("BENCH_PORT", 8080),
      path: normalize_path(env("BENCH_PATH", "/")),
      requests: env_int("BENCH_REQUESTS", 100),
      warmup: env_int("BENCH_WARMUP", 10),
      concurrency: env_int("BENCH_CONCURRENCY", 10),
      timeout_ms: env_int("BENCH_TIMEOUT_MS", 5_000),
      json: env("BENCH_JSON", "0") == "1",
      fail_on_error: env("BENCH_FAIL_ON_ERROR", "1") != "0"
    }

    validate!(config)

    IO.puts(
      "target http://#{host_header(config)}#{config.path} " <>
        "warmup=#{config.warmup} requests=#{config.requests} " <>
        "concurrency=#{config.concurrency} timeout_ms=#{config.timeout_ms}"
    )

    if config.warmup > 0 do
      warmup = run_phase(config, config.warmup, 1)
      warmup_errors = Enum.count(warmup, &(not &1.ok))
      IO.puts("warmup done: #{length(warmup)} requests, #{warmup_errors} errors (excluded)")
    end

    {wall_us, results} =
      :timer.tc(fn -> run_phase(config, config.requests, config.concurrency) end)

    summary = summarize(results, wall_us)
    report(config, summary)

    if config.json, do: IO.puts(json_line(config, summary))

    if config.fail_on_error and summary.errors > 0 do
      System.halt(1)
    end
  end

  # -- configuration ---------------------------------------------------------

  defp env(name, default) do
    case System.get_env(name) do
      nil -> default
      "" -> default
      value -> value
    end
  end

  defp env_int(name, default) do
    case System.get_env(name) do
      nil ->
        default

      "" ->
        default

      value ->
        case Integer.parse(String.trim(value)) do
          {int, ""} -> int
          _ -> raise ArgumentError, "#{name} must be an integer, got: #{inspect(value)}"
        end
    end
  end

  defp normalize_path(path) do
    cond do
      String.starts_with?(path, "/") -> path
      true -> "/" <> path
    end
  end

  defp validate!(config) do
    cond do
      config.port < 1 or config.port > 65_535 ->
        raise ArgumentError, "BENCH_PORT must be in 1..65535, got: #{config.port}"

      config.requests < 1 ->
        raise ArgumentError, "BENCH_REQUESTS must be >= 1, got: #{config.requests}"

      config.warmup < 0 ->
        raise ArgumentError, "BENCH_WARMUP must be >= 0, got: #{config.warmup}"

      config.concurrency < 1 ->
        raise ArgumentError, "BENCH_CONCURRENCY must be >= 1, got: #{config.concurrency}"

      config.timeout_ms < 1 ->
        raise ArgumentError, "BENCH_TIMEOUT_MS must be >= 1, got: #{config.timeout_ms}"

      String.contains?(config.host, [" ", "\r", "\n", "/"]) ->
        raise ArgumentError, "BENCH_HOST contains invalid characters: #{inspect(config.host)}"

      String.contains?(config.path, [" ", "\r", "\n"]) ->
        raise ArgumentError, "BENCH_PATH contains invalid characters: #{inspect(config.path)}"

      true ->
        :ok
    end
  end

  defp host_header(%{host: host, port: port}) do
    if String.contains?(host, ":") do
      "[#{host}]:#{port}"
    else
      "#{host}:#{port}"
    end
  end

  # -- request phase ---------------------------------------------------------

  defp run_phase(_config, 0, _concurrency), do: []

  defp run_phase(config, count, concurrency) do
    1..count
    |> Task.async_stream(fn _ -> request(config) end,
      max_concurrency: concurrency,
      ordered: false,
      timeout: :infinity
    )
    |> Enum.map(fn
      {:ok, result} -> result
      {:exit, reason} -> error_result(nil, "task_exit: #{inspect(reason)}", 0)
    end)
  end

  defp request(config) do
    start = System.monotonic_time(:microsecond)
    deadline = start + config.timeout_ms * 1_000

    base_opts = [:binary, packet: :raw, active: false]
    opts = if String.contains?(config.host, ":"), do: [:inet6 | base_opts], else: base_opts

    case connect_socket(config, opts) do
      {:error, reason} ->
        error_result(nil, "connect: #{inspect(reason)}", elapsed_us(start))

      {:ok, socket} ->
        connect_us = elapsed_us(start)

        payload =
          "GET #{config.path} HTTP/1.1\r\n" <>
            "Host: #{host_header(config)}\r\n" <>
            "User-Agent: lot-proof-benchmark\r\n" <>
            "Accept: */*\r\n" <>
            "Connection: close\r\n" <>
            "\r\n"

        result =
          case send_socket(socket, payload) do
            :ok -> recv_loop(socket, "", nil, start, connect_us, deadline)
            {:error, reason} -> error_result(connect_us, "send: #{inspect(reason)}", elapsed_us(start))
          end

        close_socket(socket)
        result
    end
  end

  defp tls?, do: System.get_env("BENCH_TLS") in ["1", "true"]
  defp connect_socket(config, opts) do
    if tls?() do
      :ssl.start()
      :ssl.connect(String.to_charlist(config.host), config.port, opts ++ [verify: :verify_none, server_name_indication: String.to_charlist(config.host)], config.timeout_ms)
    else
      :gen_tcp.connect(String.to_charlist(config.host), config.port, opts, config.timeout_ms)
    end
  end
  defp send_socket(s, payload), do: if(tls?(), do: :ssl.send(s, payload), else: :gen_tcp.send(s, payload))
  defp recv_socket(s, ms), do: if(tls?(), do: :ssl.recv(s, 0, ms), else: :gen_tcp.recv(s, 0, ms))
  defp close_socket(s), do: if(tls?(), do: :ssl.close(s), else: :gen_tcp.close(s))

  defp recv_loop(socket, buffer, first_byte_us, start, connect_us, deadline) do
    remaining_us = deadline - System.monotonic_time(:microsecond)

    if remaining_us <= 0 do
      error_result(connect_us, "timeout", elapsed_us(start))
    else
      remaining_ms = max(div(remaining_us, 1_000), 1)
      case recv_socket(socket, remaining_ms) do
        {:ok, chunk} ->
          first_byte_us = first_byte_us || elapsed_us(start)
          buffer = buffer <> chunk

          if complete?(buffer) do
            success_result(buffer, connect_us, first_byte_us, elapsed_us(start))
          else
            recv_loop(socket, buffer, first_byte_us, start, connect_us, deadline)
          end

        {:error, :closed} ->
          if buffer == "" do
            error_result(connect_us, "closed_without_response", elapsed_us(start))
          else
            success_result(buffer, connect_us, first_byte_us, elapsed_us(start))
          end

        {:error, reason} ->
          error_result(connect_us, "recv: #{inspect(reason)}", elapsed_us(start))
      end
    end
  end

  # A response is complete once the headers are in and either the declared
  # Content-Length body arrived or the terminating chunk of a chunked body
  # arrived. Otherwise we keep reading until the server closes (we asked for
  # `Connection: close`) or the deadline hits.
  defp complete?(buffer) do
    case :binary.split(buffer, "\r\n\r\n") do
      [headers, body] ->
        cond do
          chunked?(headers) -> String.ends_with?(body, "0\r\n\r\n")
          true ->
            case content_length(headers) do
              nil -> false
              length -> byte_size(body) >= length
            end
        end

      _ ->
        false
    end
  end

  defp chunked?(headers) do
    headers
    |> String.downcase()
    |> String.contains?("transfer-encoding: chunked")
  end

  defp content_length(headers) do
    headers
    |> String.split("\r\n")
    |> Enum.find_value(fn line ->
      case String.split(line, ":", parts: 2) do
        [name, value] ->
          if String.downcase(String.trim(name)) == "content-length" do
            case Integer.parse(String.trim(value)) do
              {length, ""} -> length
              _ -> nil
            end
          end

        _ ->
          nil
      end
    end)
  end

  defp status_of(buffer) do
    case String.split(buffer, " ", parts: 3) do
      [_version, code, _rest] ->
        case Integer.parse(code) do
          {status, ""} -> status
          _ -> nil
        end

      _ ->
        nil
    end
  end

  defp success_result(buffer, connect_us, first_byte_us, total_us) do
    %{
      ok: true,
      status: status_of(buffer),
      bytes: byte_size(buffer),
      connect_us: connect_us,
      ttfb_us: first_byte_us,
      total_us: total_us,
      error: nil
    }
  end

  defp error_result(connect_us, error, total_us) do
    %{
      ok: false,
      status: nil,
      bytes: 0,
      connect_us: connect_us,
      ttfb_us: nil,
      total_us: total_us,
      error: error
    }
  end

  defp elapsed_us(start), do: System.monotonic_time(:microsecond) - start

  # -- summary / report ------------------------------------------------------

  defp summarize(results, wall_us) do
    ok = Enum.filter(results, & &1.ok)
    errors = Enum.reject(results, & &1.ok)
    wall_s = wall_us / 1_000_000
    bytes = ok |> Enum.map(& &1.bytes) |> Enum.sum()

    %{
      requests: length(results),
      ok: length(ok),
      errors: length(errors),
      error_samples: errors |> Enum.map(& &1.error) |> Enum.frequencies(),
      statuses: ok |> Enum.map(& &1.status) |> Enum.frequencies(),
      wall_s: wall_s,
      throughput_rps: if(wall_s > 0, do: length(ok) / wall_s, else: 0.0),
      mib_per_s: if(wall_s > 0, do: bytes / 1_048_576 / wall_s, else: 0.0),
      bytes: bytes,
      connect: stats(Enum.map(ok, & &1.connect_us)),
      ttfb: stats(Enum.map(ok, & &1.ttfb_us)),
      total: stats(Enum.map(ok, & &1.total_us))
    }
  end

  # Nearest-rank percentiles over microsecond samples (nil samples dropped).
  defp stats(samples) do
    sorted = samples |> Enum.reject(&is_nil/1) |> Enum.sort()

    case sorted do
      [] ->
        %{count: 0, min: nil, mean: nil, p50: nil, p95: nil, p99: nil, max: nil}

      _ ->
        %{
          count: length(sorted),
          min: hd(sorted),
          mean: Enum.sum(sorted) / length(sorted),
          p50: percentile(sorted, 50),
          p95: percentile(sorted, 95),
          p99: percentile(sorted, 99),
          max: List.last(sorted)
        }
    end
  end

  defp percentile(sorted, p) do
    rank = ceil(p / 100 * length(sorted))
    Enum.at(sorted, max(rank - 1, 0))
  end

  defp report(config, s) do
    IO.puts("")
    IO.puts("== benchmark report ==")
    IO.puts("target          http://#{host_header(config)}#{config.path}")
    IO.puts("requests        #{s.requests} (ok #{s.ok}, errors #{s.errors})")
    IO.puts("statuses        #{inspect(s.statuses)}")
    if s.errors > 0, do: IO.puts("error samples   #{inspect(s.error_samples)}")
    IO.puts("wall time       #{fmt(s.wall_s)} s")
    IO.puts("throughput      #{fmt(s.throughput_rps)} req/s (successful)")
    IO.puts("transfer        #{s.bytes} bytes, #{fmt(s.mib_per_s)} MiB/s")
    IO.puts("connect  ms     #{stats_line(s.connect)}")
    IO.puts("ttfb     ms     #{stats_line(s.ttfb)}")
    IO.puts("total    ms     #{stats_line(s.total)}")
  end

  defp stats_line(%{count: 0}), do: "n/a (no successful requests)"

  defp stats_line(s) do
    "min #{ms(s.min)}  mean #{ms(s.mean)}  p50 #{ms(s.p50)}  " <>
      "p95 #{ms(s.p95)}  p99 #{ms(s.p99)}  max #{ms(s.max)}"
  end

  defp ms(nil), do: "n/a"
  defp ms(us), do: fmt(us / 1_000)
  defp fmt(number), do: :erlang.float_to_binary(number * 1.0, decimals: 3)

  # One JSON line, encoded by hand so the script stays dependency-free.
  defp json_line(config, s) do
    "{" <>
      ~s("host":#{json_string(config.host)},"port":#{config.port},) <>
      ~s("path":#{json_string(config.path)},"requests":#{s.requests},) <>
      ~s("ok":#{s.ok},"errors":#{s.errors},"wall_s":#{fmt(s.wall_s)},) <>
      ~s("throughput_rps":#{fmt(s.throughput_rps)},"bytes":#{s.bytes},) <>
      ~s("connect_ms":#{json_stats(s.connect)},"ttfb_ms":#{json_stats(s.ttfb)},) <>
      ~s("total_ms":#{json_stats(s.total)}})
  end

  defp json_stats(%{count: 0}), do: "null"

  defp json_stats(s) do
    ~s({"min":#{ms(s.min)},"mean":#{ms(s.mean)},"p50":#{ms(s.p50)},) <>
      ~s("p95":#{ms(s.p95)},"p99":#{ms(s.p99)},"max":#{ms(s.max)}})
  end

  defp json_string(value) do
    escaped =
      value
      |> String.replace("\\", "\\\\")
      |> String.replace("\"", "\\\"")

    "\"" <> escaped <> "\""
  end
end

Benchmark.main()
