defmodule AEliteEstrangeira.ApplicationTest do
  use ExUnit.Case, async: false

  @names [
    "SECRET_KEY_BASE",
    "SESSION_SIGNING_SALT",
    "SESSION_ENCRYPTION_SALT",
    "SIEM_TOKEN"
  ]

  setup do
    previous = Map.new(@names, &{&1, System.get_env(&1)})
    Enum.each(@names, &System.delete_env/1)

    on_exit(fn ->
      Enum.each(previous, fn
        {name, nil} -> System.delete_env(name)
        {name, value} -> System.put_env(name, value)
      end)
    end)

    :ok
  end

  test "accepts unset and strong secrets" do
    assert :ok = AEliteEstrangeira.Application.validate_env!()
    System.put_env("SECRET_KEY_BASE", String.duplicate("a", 64))
    System.put_env("SESSION_SIGNING_SALT", String.duplicate("b", 32))
    System.put_env("SESSION_ENCRYPTION_SALT", String.duplicate("c", 32))
    System.put_env("SIEM_TOKEN", String.duplicate("d", 16))
    assert :ok = AEliteEstrangeira.Application.validate_env!()
  end

  test "rejects weak secrets" do
    System.put_env("SECRET_KEY_BASE", "short")

    assert_raise ArgumentError, ~r/SECRET_KEY_BASE/, fn ->
      AEliteEstrangeira.Application.validate_env!()
    end
  end

  test "rejects reused session salts" do
    salt = String.duplicate("s", 32)
    System.put_env("SESSION_SIGNING_SALT", salt)
    System.put_env("SESSION_ENCRYPTION_SALT", salt)

    assert_raise ArgumentError, ~r/must differ/, fn ->
      AEliteEstrangeira.Application.validate_env!()
    end
  end
end
