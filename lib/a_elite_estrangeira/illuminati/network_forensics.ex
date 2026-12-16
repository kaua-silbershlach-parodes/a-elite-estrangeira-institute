defmodule AEliteEstrangeira.Illuminati.Flow do
  @moduledoc "Flow record with derived metrics computed at query time."
  def derived(%{bytes: b, packets: p, duration_ms: d}) do
    sec = max(d, 1) / 1000
    %{pps: p / sec, bps: b * 8 / sec, bpp: if(p > 0, do: b / p, else: 0)}
  end

  def coalesce(flows) do
    flows
    |> Enum.group_by(&{&1.proto, &1.src, &1.sport, &1.dst, &1.dport})
    |> Enum.map(fn {_k, group} ->
      first = hd(group)
      %{first | bytes: Enum.sum(Enum.map(group, & &1.bytes)),
        packets: Enum.sum(Enum.map(group, & &1.packets)),
        duration_ms: Enum.sum(Enum.map(group, & &1.duration_ms))}
    end)
  end

  def classify(%{dport: 443, duration_ms: d}) when d > 3_600_000, do: [:long_https]
  def classify(%{dport: 53, bytes: b, duration_ms: d}) when b > 1_000_000 and d > 600_000, do: [:dns_tunnel_like]
  def classify(%{dport: 22, duration_ms: d}) when d > 600_000, do: [:ssh_shell_like]
  def classify(_), do: []
end

defmodule AEliteEstrangeira.Illuminati.Exfiltration do
  @moduledoc "Outbound asymmetry and staging sequence scoring."
  def score(%{bytes_out: out, bytes_in: inn}) do
    ratio = out / max(inn, 1)
    %{ratio: ratio, suspect: ratio > 10 and out > 10_000_000}
  end

  def staging?(events) do
    kinds = Enum.map(events, & &1.kind)
    kinds == [:archive_created, :archive_deleted, :upload]
  end
end

defmodule AEliteEstrangeira.Illuminati.ScanDetect do
  @moduledoc "Distinct destinations and ports per source in a window."
  def scan(flows, opts \\ []) do
    port_limit = Keyword.get(opts, :distinct_ports, 20)
    dst_limit = Keyword.get(opts, :distinct_dst, 50)
    flows
    |> Enum.group_by(& &1.src)
    |> Enum.map(fn {src, group} ->
      ports = group |> Enum.map(& &1.dport) |> Enum.uniq() |> length()
      dsts = group |> Enum.map(& &1.dst) |> Enum.uniq() |> length()
      %{src_hash: hash(src), distinct_ports: ports, distinct_dst: dsts,
        suspect: ports >= port_limit or dsts >= dst_limit}
    end)
  end
  defp hash(v), do: :crypto.hash(:sha256, to_string(v)) |> Base.encode16(case: :lower) |> binary_part(0, 16)
end

defmodule AEliteEstrangeira.Illuminati.DnsIntel do
  @moduledoc "DNS abuse signals from local logs only, no live lookup."
  alias AEliteEstrangeira.Illuminati.{Enrich, FrequencyScore}

  def dga_score(queries) do
    total = max(length(queries), 1)
    nx = Enum.count(queries, &(&1.rcode == "NXDOMAIN")) / total
    low = Enum.count(queries, &(FrequencyScore.score(&1.name) < 8)) / total
    %{nxdomain_rate: nx, low_frequency_rate: low, score: round(nx * 60 + low * 40)}
  end

  def fast_flux?(%{ttl: ttl, answers: answers}), do: ttl < 300 and answers > 12
  def tunnel_score(%{qtype: q, name: name, proto: proto}) do
    (if q in ["TXT", "NULL"], do: 40, else: 0) +
    (if String.length(name) > 100, do: 30, else: 0) +
    (if proto == :tcp, do: 30, else: 0)
  end
  def rogue?(server, allowed), do: server not in allowed
  def rebinding?(answers) do
    classes = Enum.map(answers, &Enrich.classify_ip/1)
    :public in classes and :private in classes and
      Enum.find_index(classes, &(&1 == :public)) < Enum.find_index(classes, &(&1 == :private))
  end
  def direct_ip?(flow, dns_names), do: flow.dst not in dns_names
end

defmodule AEliteEstrangeira.Illuminati.HttpIntel do
  @moduledoc "Proxy and HTTP intent checks, hashes only."
  def check(%{method: m, status: s, bytes: b, host: host, dport: port}) do
    []
    |> add(m == "POST" and b == 0, :post_empty_body)
    |> add(s == 405, :status_405)
    |> add(String.contains?(host, ":"), :host_has_port)
    |> add(port not in [80, 443, 8080, 8443], :nonstandard_port)
    |> add(m == "CONNECT" and port != 443, :connect_tunnel)
    |> add(m == "TRACE", :trace_probe)
  end
  defp add(list, true, tag), do: [tag | list]
  defp add(list, false, _), do: list

  def iocs(events, n \\ 10) do
    %{
      callbacks: top(events, & &1.host, n),
      protocol_attrs: top(events, & &1.user_agent, n)
    }
  end
  defp top(events, fun, n) do
    events |> Enum.frequencies_by(fn e -> hash(fun.(e)) end)
    |> Enum.sort_by(fn {_, c} -> -c end) |> Enum.take(n)
  end
  defp hash(v), do: :crypto.hash(:sha256, to_string(v)) |> Base.encode16(case: :lower) |> binary_part(0, 16)
end

defmodule AEliteEstrangeira.Illuminati.PivotGraph do
  @moduledoc "Bipartite association graph with fan in and fan out."
  def build(edges) do
    Enum.reduce(edges, %{}, fn {a, b}, acc ->
      acc
      |> Map.update(a, %{out: MapSet.new([b]), in: MapSet.new()}, &%{&1 | out: MapSet.put(&1.out, b)})
      |> Map.update(b, %{out: MapSet.new(), in: MapSet.new([a])}, &%{&1 | in: MapSet.put(&1.in, a)})
    end)
    |> Map.new(fn {node, v} -> {node, %{fan_out: MapSet.size(v.out), fan_in: MapSet.size(v.in)}} end)
  end
end

defmodule AEliteEstrangeira.Illuminati.AttackChain do
  @moduledoc "Ordered stage sequence matching within deadlines."
  def match(events, stages) do
    {_rest, matched} =
      Enum.reduce(stages, {events, 0}, fn stage, {remaining, count} ->
        case Enum.split_while(remaining, &(&1.kind != stage)) do
          {_, []} -> {[], count}
          {_, [_hit | rest]} -> {rest, count + 1}
        end
      end)
    %{matched: matched, complete: matched == length(stages)}
  end
end

defmodule AEliteEstrangeira.Illuminati.Fingerprint do
  @moduledoc "Generic categorical fingerprint, local lists only."
  def compute(features) do
    features |> Enum.join(",") |> then(&:crypto.hash(:md5, &1)) |> Base.encode16(case: :lower)
  end
end

defmodule AEliteEstrangeira.Illuminati.MailTrace do
  @moduledoc "Received chain order and spoofing signals."
  def trace(hops) do
    ordered = Enum.reverse(hops)
    %{hops: length(ordered),
      first_hop_private: match?(%{ip_class: :private}, hd(ordered)),
      negative_delta: Enum.any?(Enum.zip(ordered, tl(ordered)), fn {a, b} -> b.ts < a.ts end)}
  end
end

defmodule AEliteEstrangeira.Illuminati.Wlan do
  @moduledoc "Wireless flood and rogue access point signals."
  def deauth_suspect?(count_per_minute), do: count_per_minute > 100
  def rogue?(bssid, inventory), do: bssid not in inventory
end
