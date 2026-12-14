defmodule AEliteEstrangeira.TestHttpServer do
  @moduledoc false

  def start(status, body \\ "{}") do
    {:ok, listen} =
      :gen_tcp.listen(0, [:binary, packet: :raw, active: false, reuseaddr: true])

    {:ok, port} = :inet.port(listen)
    pid = spawn(fn -> accept_loop(listen, status, body) end)
    {:ok, port, listen, pid}
  end

  def stop(listen, pid) do
    Process.exit(pid, :kill)
    :gen_tcp.close(listen)
    :ok
  end

  defp accept_loop(listen, status, body) do
    case :gen_tcp.accept(listen) do
      {:ok, socket} ->
        :gen_tcp.recv(socket, 0, 5000)
        :gen_tcp.send(socket, response(status, body))
        :gen_tcp.close(socket)
        accept_loop(listen, status, body)

      {:error, _} ->
        :ok
    end
  end

  defp response(status, body) do
    reason =
      %{200 => "OK", 401 => "Unauthorized", 403 => "Forbidden", 500 => "Internal Server Error"}
      |> Map.get(status, "Error")

    "HTTP/1.1 #{status} #{reason}\r\nContent-Type: application/json\r\nContent-Length: #{byte_size(body)}\r\nConnection: close\r\n\r\n#{body}"
  end
end
