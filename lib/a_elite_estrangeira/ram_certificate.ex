defmodule AEliteEstrangeira.RamCertificate do
  @moduledoc false

  def generate do
    private_key = X509.PrivateKey.new_rsa(2048)
    now = DateTime.utc_now() |> DateTime.truncate(:second)
    validity = X509.Certificate.Validity.new(now, DateTime.add(now, 2, :day))

    certificate =
      X509.Certificate.self_signed(
        private_key,
        "/CN=localhost",
        template: :server,
        validity: validity,
        extensions: [
          subject_alt_name:
            X509.Certificate.Extension.subject_alt_name(["localhost", "127.0.0.1"])
        ]
      )

    {X509.Certificate.to_der(certificate),
     {:RSAPrivateKey, X509.PrivateKey.to_der(private_key)}}
  rescue
    error -> raise "RAM certificate generation failed: #{inspect(error.__struct__)}"
  end

  def install do
    config = Application.get_env(:a_elite_estrangeira, AEliteEstrangeiraWeb.Endpoint, [])
    https = Keyword.get(config, :https, [])

    if https != [] and Keyword.get(config, :server) != false and not File.exists?("priv/cert/localhost.pem") do
      {certificate, key} = generate()

      thousand_island_options = Keyword.get(https, :thousand_island_options, [])
      transport_options = Keyword.get(thousand_island_options, :transport_options, [])

      transport_options =
        transport_options
        |> Keyword.put(:cert, certificate)
        |> Keyword.put(:key, key)
        |> Keyword.put_new(:versions, [:"tlsv1.2", :"tlsv1.3"])

      https =
        https
        |> Keyword.delete(:certfile)
        |> Keyword.delete(:keyfile)
        |> Keyword.put(
          :thousand_island_options,
          Keyword.put(thousand_island_options, :transport_options, transport_options)
        )

      Application.put_env(
        :a_elite_estrangeira,
        AEliteEstrangeiraWeb.Endpoint,
        Keyword.put(config, :https, https)
      )
    end

    :ok
  end
end
