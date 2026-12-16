defmodule AEliteEstrangeira.Backpressure do
  @moduledoc """
  Server backpressure: protects the machinery against floods.

  Fixed one second window per operation:
    - inside the limit -> `:ok`
    - above the limit -> `{:shed, retry_after_ms}` (the caller applies
      backoff and checks again; HTTP callers answer 429 with a
      `Retry-After` header)

  The default limit comes from `A_ELITE_ESTRANGEIRA_MAX_RPS`
  (default 2000, clamped to 1..10_000). Named operations carry their
  own defaults. `set_limit/2` and `reset/1` exist for tests and
  runtime tuning.
  """

  use GenServer

  require Logger

  alias AEliteEstrangeira.EtsRegistry

  @window_ms 1_000

  def start_link(opts \\ []) do
    GenServer.start_link(__MODULE__, %{}, Keyword.put_new(opts, :name, __MODULE__))
  end

  def check(operation \\ :default) do
    GenServer.call(__MODULE__, {:check, operation})
  end

  def set_limit(n) when is_integer(n), do: set_limit(:default, n)

  def set_limit(operation, n) when is_atom(operation) and is_integer(n) do
    GenServer.call(__MODULE__, {:set_limit, operation, n |> max(1) |> min(10_000)})
  end

  def status(operation \\ :default) do
    GenServer.call(__MODULE__, {:status, operation})
  end

  def status_all do
    GenServer.call(__MODULE__, :status_all)
  end

  def reset(operation \\ :all) do
    GenServer.call(__MODULE__, {:reset, operation})
  end

  @impl true
  def init(_) do
    {:ok, %{ops: %{}}}
  end

  @impl true
  def handle_call({:check, operation}, _from, state) do
    now = now_ms()
    state = normalize_state(state)
    op = op_state(state, operation, now)
    op = maybe_roll_window(op, now)

    cond do
      shedding?(op, now) ->
        Logger.warning("backpressure shed operation=#{operation} retry_after_ms=#{op.shed_until - now}")
        mirror_counter(operation, :shed)

        {:reply, {:shed, op.shed_until - now},
         put_op(state, operation, %{op | shed_count: Map.get(op, :shed_count, 0) + 1})}

      op.count < op.limit ->
        mirror_counter(operation, :accepted)

        {:reply, :ok,
         put_op(state, operation, %{
           op
           | count: op.count + 1,
             accepted_count: Map.get(op, :accepted_count, 0) + 1
         })}

      true ->
        shed_until = op.window_start + @window_ms
        Logger.warning("backpressure shed operation=#{operation} retry_after_ms=#{max(shed_until - now, 0)}")
        mirror_counter(operation, :shed)

        {:reply, {:shed, max(shed_until - now, 0)},
         put_op(state, operation, %{
           op
           | shed_until: shed_until,
             shed_count: Map.get(op, :shed_count, 0) + 1
         })}
    end
  end

  def handle_call({:set_limit, operation, n}, _from, state) do
    state = normalize_state(state)
    op = %{
      limit: n,
      count: 0,
      shed_until: nil,
      window_start: now_ms(),
      accepted_count: 0,
      shed_count: 0
    }
    {:reply, :ok, put_op(state, operation, op)}
  end

  def handle_call({:status, operation}, _from, state) do
    state = normalize_state(state)
    op = op_state(state, operation, now_ms())
    {:reply, Map.put(op, :now_ms, now_ms()), state}
  end

  def handle_call(:status_all, _from, state) do
    state = normalize_state(state)
    {:reply, Map.put(state.ops, :now_ms, now_ms()), state}
  end

  def handle_call({:reset, :all}, _from, _state) do
    {:reply, :ok, %{ops: %{}}}
  end

  def handle_call({:reset, operation}, _from, state) do
    state = normalize_state(state)
    {:reply, :ok, %{state | ops: Map.delete(state.ops, operation)}}
  end

  # ETS mirror of accepted/shed counters.
  defp mirror_counter(operation, kind) do
    _ = EtsRegistry.incr(EtsRegistry, "backpressure:#{operation}:#{kind}")
    :ok
  end

  defp normalize_state(%{ops: _} = state), do: state

  defp normalize_state(%{
         limit: limit,
         window_start: window_start,
         count: count,
         shed_until: shed_until
       }) do
    %{
      ops: %{
        default: %{
          limit: limit,
          window_start: window_start,
          count: count,
          shed_until: shed_until
        }
      }
    }
  end

  defp normalize_state(_), do: %{ops: %{}}

  defp op_state(%{ops: ops}, operation, now) do
    Map.get_lazy(ops, operation, fn ->
      %{
        limit: default_limit(operation),
        window_start: now,
        count: 0,
        shed_until: nil,
        accepted_count: 0,
        shed_count: 0
      }
    end)
  end

  defp put_op(state, operation, op) do
    %{state | ops: Map.put(state.ops, operation, op)}
  end

  defp shedding?(%{shed_until: nil}, _now), do: false
  defp shedding?(%{shed_until: until}, now), do: now < until

  defp maybe_roll_window(%{window_start: start} = op, now) do
    if now - start >= @window_ms do
      %{op | window_start: now, count: 0, shed_until: nil}
    else
      op
    end
  end

  defp now_ms, do: System.monotonic_time(:millisecond)

  defp default_limit(:js_error), do: 10

  defp default_limit(:live_socket), do: 100

  defp default_limit(:page), do: 100

  defp default_limit(:invicti), do: 100

  defp default_limit(:dark_web_monitoring), do: 100

  defp default_limit(:session_alert), do: 100

  defp default_limit(_operation) do
    case System.get_env("A_ELITE_ESTRANGEIRA_MAX_RPS") do
      nil -> 2_000
      value -> case Integer.parse(value) do
        {n, ""} -> n |> max(1) |> min(10_000)
        _ -> 2_000
      end
    end
  end
end
