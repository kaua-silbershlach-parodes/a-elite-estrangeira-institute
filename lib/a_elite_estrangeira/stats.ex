defmodule AEliteEstrangeira.Stats do
  @moduledoc """
  Online statistics with closed memory.

  Welford mean and variance in O(1) memory, plus a fixed-size
  ring buffer over :queue for the recent window.
  """

  defstruct count: 0, mean: 0.0, m2: 0.0, window: :queue.new(), window_size: 0, cap: 100

  def new(cap \\ 100) when is_integer(cap) and cap > 0, do: %__MODULE__{cap: cap}

  def push(%__MODULE__{} = stats, value) when is_number(value) do
    count = stats.count + 1
    delta = value - stats.mean
    mean = stats.mean + delta / count
    m2 = stats.m2 + delta * (value - mean)

    window = :queue.in(value, stats.window)
    size = stats.window_size + 1

    {window, size} =
      if size > stats.cap do
        {{:value, _oldest}, window} = :queue.out(window)
        {window, size - 1}
      else
        {window, size}
      end

    %__MODULE__{stats | count: count, mean: mean, m2: m2, window: window, window_size: size}
  end

  def variance(%__MODULE__{count: count}) when count < 2, do: 0.0
  def variance(%__MODULE__{} = stats), do: stats.m2 / (stats.count - 1)

  def stddev(stats), do: :math.sqrt(variance(stats))

  def recent(%__MODULE__{} = stats), do: :queue.to_list(stats.window)

  def summary(%__MODULE__{} = stats) do
    %{
      count: stats.count,
      mean: stats.mean,
      variance: variance(stats),
      stddev: stddev(stats),
      window_size: stats.window_size
    }
  end
end
