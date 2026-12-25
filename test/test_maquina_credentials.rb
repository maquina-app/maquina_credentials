# frozen_string_literal: true

require "fileutils"
require "open3"
require "stringio"
require "tmpdir"

require "test_helper"
require "maquina/credentials/cli"

class TestMaquinaCredentials < Minitest::Test
  MASTER_KEY = "test-master-key"
  OTHER_MASTER_KEY = "other-test-master-key"

  def setup
    @original_master_key = ENV["MAQUINA_MASTER_KEY"]
    @original_credentials_file = ENV["MAQUINA_CREDENTIALS_FILE"]
    @original_editor = ENV["EDITOR"]
    @original_visual = ENV["VISUAL"]
    @tmpdir = Dir.mktmpdir
    @credentials_path = File.join(@tmpdir, "credentials.yml.enc")
    @original_home = ENV["HOME"]
    @original_shell = ENV["SHELL"]
    @original_zdotdir = ENV["ZDOTDIR"]
    @home = File.join(@tmpdir, "home")
    FileUtils.mkdir_p(@home)
    ENV["HOME"] = @home
    ENV["SHELL"] = "/bin/zsh"
    ENV["ZDOTDIR"] = nil
    ENV["MAQUINA_CREDENTIALS_FILE"] = nil
    on_macos(true)
    @keychain = nil
    test = self
    redefine_without_warning(Maquina::Credentials::Keychain, :lookup) { test.keychain_lookup }
    redefine_without_warning(Maquina::Credentials::Keychain, :store) { |key| test.keychain_store(key) }
  end

  # nil: no keychain. {}: an empty one. {key: "..."}: has a key.
  def keychain_lookup
    return [:unavailable, nil] unless @keychain

    @keychain[:key] ? [:found, @keychain[:key]] : [:missing, nil]
  end

  def keychain_store(key)
    @keychain[:key] = key
    true
  end

  def teardown
    ENV["MAQUINA_MASTER_KEY"] = @original_master_key
    ENV["MAQUINA_CREDENTIALS_FILE"] = @original_credentials_file
    ENV["EDITOR"] = @original_editor
    ENV["VISUAL"] = @original_visual
    ENV["HOME"] = @original_home
    ENV["SHELL"] = @original_shell
    ENV["ZDOTDIR"] = @original_zdotdir
    FileUtils.remove_entry(@tmpdir) if @tmpdir && File.exist?(@tmpdir)
  end

  def test_that_it_has_a_version_number
    refute_nil ::Maquina::Credentials::VERSION
  end

  def test_read_with_present_key
    write_credentials("api_key" => "secret")

    assert_equal "secret", credentials.read("api_key")
  end

  def test_read_with_absent_key
    write_credentials("api_key" => "secret")

    assert_equal "", credentials.read("missing")
  end

  def test_read_with_nil
    assert_equal "", credentials.read(nil)
  end

  def test_read_with_empty_string
    assert_equal "", credentials.read("")
  end

  def test_read_with_dot_path
    write_credentials("database" => {"password" => "prod-secret"})

    assert_equal "prod-secret", credentials.read("database.password")
  end

  def test_read_with_integer_key_in_yaml
    write_credentials(2024 => "year-secret")

    assert_equal "year-secret", credentials.read("2024")
  end

  def test_missing_file_returns_empty_string_without_master_key
    ENV.delete("MAQUINA_MASTER_KEY")

    assert_equal "", credentials.read("anything")
    assert_equal "", credentials.read("again")
  end

  def test_default_path_uses_current_working_directory
    Dir.chdir(@tmpdir) do
      assert_equal File.join(Dir.pwd, "credentials.yml.enc"), Maquina::Credentials.resolve_credentials_path
    end
  end

  def test_env_path_is_used_when_no_explicit_path
    env_path = File.join(@tmpdir, "from-env.yml.enc")
    ENV["MAQUINA_CREDENTIALS_FILE"] = env_path

    assert_equal env_path, Maquina::Credentials.resolve_credentials_path
  end

  def test_explicit_path_wins_over_env_path
    explicit_path = File.join(@tmpdir, "explicit.yml.enc")
    ENV["MAQUINA_CREDENTIALS_FILE"] = File.join(@tmpdir, "from-env.yml.enc")

    assert_equal explicit_path, Maquina::Credentials.resolve_credentials_path(explicit_path)
  end

  def test_missing_master_key_raises_when_file_exists
    write_credentials("api_key" => "secret")
    ENV.delete("MAQUINA_MASTER_KEY")

    assert_raises(Maquina::Credentials::MasterKeyMissing) do
      credentials.read("api_key")
    end
  end

  def test_wrong_key_raises_decryption_failed
    write_credentials("api_key" => "secret")
    ENV["MAQUINA_MASTER_KEY"] = OTHER_MASTER_KEY

    assert_raises(Maquina::Credentials::DecryptionFailed) do
      credentials.read("api_key")
    end
  end

  def test_malformed_base64_raises_decryption_failed
    ENV["MAQUINA_MASTER_KEY"] = MASTER_KEY
    write_file("not base64!!")

    assert_raises(Maquina::Credentials::DecryptionFailed) do
      credentials.read("api_key")
    end
  end

  def test_truncated_payload_raises_decryption_failed
    ENV["MAQUINA_MASTER_KEY"] = MASTER_KEY
    write_file(strict_base64_encode("short"))

    assert_raises(Maquina::Credentials::DecryptionFailed) do
      credentials.read("api_key")
    end
  end

  def test_tampered_ciphertext_raises_decryption_failed
    write_credentials("api_key" => "secret")
    bytes = strict_base64_decode(File.read(@credentials_path)).bytes
    bytes[Maquina::Credentials::IV_LENGTH] ^= 1
    write_file(strict_base64_encode(bytes.pack("C*")))

    assert_raises(Maquina::Credentials::DecryptionFailed) do
      credentials.read("api_key")
    end
  end

  def test_unsafe_yaml_raises_decryption_failed
    ENV["MAQUINA_MASTER_KEY"] = MASTER_KEY
    encrypted = Maquina::Credentials.encrypt("--- !ruby/object:Object {}\n", MASTER_KEY)
    write_file(encrypted)

    assert_raises(Maquina::Credentials::DecryptionFailed) do
      credentials.read("api_key")
    end
  end

  def test_round_trip_write_read
    write_credentials("api_key" => "secret", "nested" => {"token" => "abc"})

    assert_equal "secret", credentials.read("api_key")
    assert_equal "abc", credentials.read("nested.token")
  end

  def test_iv_is_unique_across_writes
    write_credentials("api_key" => "one")
    first_iv = iv_from_file
    write_credentials("api_key" => "two")
    second_iv = iv_from_file

    refute_equal first_iv, second_iv
  end

  def test_written_iv_is_not_all_zeroes
    write_credentials("api_key" => "secret")

    refute_equal "\x00".b * Maquina::Credentials::IV_LENGTH, iv_from_file
  end

  def test_file_permissions_are_0600
    write_credentials("api_key" => "secret")

    assert_equal 0o600, File.stat(@credentials_path).mode & 0o777
  end

  def test_atomic_write_failure_cleans_temp_file_and_preserves_original
    write_credentials("api_key" => "original")
    original = File.read(@credentials_path)
    original_rename = File.method(:rename)

    redefine_without_warning(File, :rename) do |*_args|
      raise Errno::EACCES, "simulated rename failure"
    end

    assert_raises(Errno::EACCES) do
      Maquina::Credentials.write({"api_key" => "new"}, credentials_path: @credentials_path)
    end

    assert_equal original, File.read(@credentials_path)
    assert_empty Dir.glob("#{@credentials_path}.tmp.*")
  ensure
    redefine_without_warning(File, :rename, original_rename) if original_rename
  end

  def test_instance_caches_decrypted_result
    write_credentials("api_key" => "secret")
    decrypt_count = 0
    original_decrypt = Maquina::Credentials.method(:decrypt)

    redefine_without_warning(Maquina::Credentials, :decrypt) do |encrypted, raw_key|
      decrypt_count += 1
      original_decrypt.call(encrypted, raw_key)
    end

    reader = credentials
    assert_equal "secret", reader.read("api_key")
    assert_equal "secret", reader.read("api_key")
    assert_equal 1, decrypt_count
  ensure
    redefine_without_warning(Maquina::Credentials, :decrypt, original_decrypt) if original_decrypt
  end

  def test_cli_write_reads_yaml_from_stdin
    ENV["MAQUINA_MASTER_KEY"] = MASTER_KEY
    stdin = StringIO.new("api_key: cli-secret\n")

    assert_equal 0, run_cli(["--file", @credentials_path, "write"], stdin: stdin)
    assert_equal "cli-secret", credentials.read("api_key")
  end

  def test_cli_read_writes_value_to_stdout
    write_credentials("api_key" => "cli-secret")
    stdout = StringIO.new

    assert_equal 0, run_cli(["--file", @credentials_path, "read", "api_key"], stdout: stdout)
    assert_equal "cli-secret\n", stdout.string
  end

  def test_cli_read_fails_for_missing_key
    write_credentials("database" => {"password" => "x"})

    ["nope", "database.nope", "database.password.nope"].each do |key|
      stdout = StringIO.new
      stderr = StringIO.new

      assert_equal 1, run_cli(["--file", @credentials_path, "read", key], stdout: stdout, stderr: stderr)
      assert_empty stdout.string
      assert_equal "No value for #{key}\n", stderr.string
    end
  end

  def test_cli_read_succeeds_for_empty_and_false_values
    write_credentials("blank" => "", "null" => nil, "off" => false)

    {"blank" => "\n", "null" => "\n", "off" => "false\n"}.each do |key, expected|
      stdout = StringIO.new
      assert_equal 0, run_cli(["--file", @credentials_path, "read", key], stdout: stdout)
      assert_equal expected, stdout.string
    end
  end

  def test_fetch_raises_for_missing_key_and_read_does_not
    write_credentials("a" => "1")

    assert_equal "1", credentials.fetch("a")
    assert_raises(Maquina::Credentials::KeyMissing) { credentials.fetch("b") }
    assert_equal "", credentials.read("b")
  end

  def test_cli_uses_env_credentials_file
    ENV["MAQUINA_MASTER_KEY"] = MASTER_KEY
    ENV["MAQUINA_CREDENTIALS_FILE"] = @credentials_path
    assert_equal 0, run_cli(["write"], stdin: StringIO.new("api_key: env-secret\n"))

    stdout = StringIO.new
    assert_equal 0, run_cli(["read", "api_key"], stdout: stdout)
    assert_equal "env-secret\n", stdout.string
  end

  def test_cli_uses_current_working_directory_when_file_is_not_specified
    ENV["MAQUINA_MASTER_KEY"] = MASTER_KEY
    Dir.chdir(@tmpdir) do
      assert_equal 0, run_cli(["write"], stdin: StringIO.new("api_key: pwd-secret\n"))

      stdout = StringIO.new
      assert_equal 0, run_cli(["read", "api_key"], stdout: stdout)
      assert_equal "pwd-secret\n", stdout.string
    end
  end

  def test_cli_generate_prints_random_master_key
    stdout = StringIO.new

    assert_equal 0, run_cli(["generate"], stdout: stdout)
    key = stdout.string.chomp
    assert_match(/\A[0-9a-f]{64}\z/, key)
  end

  def test_cli_generate_produces_unique_keys
    first = StringIO.new
    second = StringIO.new

    run_cli(["generate"], stdout: first)
    run_cli(["generate"], stdout: second)

    refute_equal first.string, second.string
  end

  def test_class_merge_preserves_existing_keys
    write_credentials("api_key" => "secret")

    Maquina::Credentials.merge({"gh_token" => "ghp_xxx"}, credentials_path: @credentials_path)

    assert_equal "secret", credentials.read("api_key")
    assert_equal "ghp_xxx", credentials.read("gh_token")
  end

  def test_class_merge_updates_existing_value
    write_credentials("api_key" => "old")

    Maquina::Credentials.merge({"api_key" => "new"}, credentials_path: @credentials_path)

    assert_equal "new", credentials.read("api_key")
  end

  def test_class_merge_deep_merges_nested_hashes
    write_credentials("database" => {"host" => "db.local", "password" => "old"})

    Maquina::Credentials.merge({"database" => {"password" => "new"}}, credentials_path: @credentials_path)

    assert_equal "db.local", credentials.read("database.host")
    assert_equal "new", credentials.read("database.password")
  end

  def test_class_merge_into_missing_file_creates_it
    ENV["MAQUINA_MASTER_KEY"] = MASTER_KEY

    Maquina::Credentials.merge({"api_key" => "secret"}, credentials_path: @credentials_path)

    assert_equal "secret", credentials.read("api_key")
  end

  def test_read_all_returns_empty_hash_for_missing_file_without_master_key
    ENV.delete("MAQUINA_MASTER_KEY")

    assert_equal({}, Maquina::Credentials.read_all(credentials_path: @credentials_path))
  end

  def test_cli_write_merges_instead_of_replacing
    ENV["MAQUINA_MASTER_KEY"] = MASTER_KEY
    assert_equal 0, run_cli(["--file", @credentials_path, "write"], stdin: StringIO.new("api_key: secret\n"))
    assert_equal 0, run_cli(["--file", @credentials_path, "write"], stdin: StringIO.new("gh_token: ghp_xxx\n"))

    assert_equal "secret", credentials.read("api_key")
    assert_equal "ghp_xxx", credentials.read("gh_token")
  end

  def test_cli_edit_opens_decrypted_content_and_saves
    write_credentials("api_key" => "secret")
    seen = nil
    editor = lambda do |path|
      seen = File.read(path)
      File.write(path, "api_key: secret\ngh_token: ghp_xxx\n")
      true
    end

    assert_equal 0, run_cli(["--file", @credentials_path, "edit"], editor: editor)
    assert_match(/api_key: secret/, seen)
    assert_equal "secret", credentials.read("api_key")
    assert_equal "ghp_xxx", credentials.read("gh_token")
  end

  def test_cli_edit_replaces_full_document_so_deletions_apply
    write_credentials("api_key" => "secret", "gh_token" => "ghp_xxx")
    editor = lambda do |path|
      File.write(path, "api_key: secret\n")
      true
    end

    assert_equal 0, run_cli(["--file", @credentials_path, "edit"], editor: editor)
    assert_equal "secret", credentials.read("api_key")
    assert_equal "", credentials.read("gh_token")
  end

  def test_cli_edit_starts_from_template_when_file_absent
    ENV["MAQUINA_MASTER_KEY"] = MASTER_KEY
    seen = nil
    editor = lambda do |path|
      seen = File.read(path)
      File.write(path, "api_key: fresh\n")
      true
    end

    assert_equal 0, run_cli(["--file", @credentials_path, "edit"], editor: editor)
    assert_match(/Edit your credentials/, seen)
    assert_equal "fresh", credentials.read("api_key")
  end

  def test_cli_edit_rejects_non_hash_and_leaves_file_unchanged
    write_credentials("api_key" => "secret")
    stderr = StringIO.new
    editor = lambda do |path|
      File.write(path, "- nope\n")
      true
    end

    assert_equal 1, run_cli(["--file", @credentials_path, "edit"], editor: editor, stderr: stderr)
    assert_match(/YAML hash/, stderr.string)
    assert_equal "secret", credentials.read("api_key")
  end

  def test_cli_edit_aborts_when_editor_fails_and_leaves_file_unchanged
    write_credentials("api_key" => "secret")
    editor = ->(_path) { false }

    assert_equal 1, run_cli(["--file", @credentials_path, "edit"], editor: editor)
    assert_equal "secret", credentials.read("api_key")
  end

  def test_cli_edit_without_editor_env_reports_error
    write_credentials("api_key" => "secret")
    ENV.delete("EDITOR")
    ENV.delete("VISUAL")
    stderr = StringIO.new

    assert_equal 1, run_cli(["--file", @credentials_path, "edit"], stderr: stderr)
    assert_match(/EDITOR/, stderr.string)
  end

  def test_cli_help_mentions_edit
    stdout = StringIO.new

    assert_equal 0, run_cli(["help"], stdout: stdout)
    assert_match(/mcr edit/, stdout.string)
  end

  def test_cli_help_mentions_generate
    stdout = StringIO.new

    assert_equal 0, run_cli(["help"], stdout: stdout)
    assert_match(/mcr generate/, stdout.string)
  end

  def test_cli_rejects_non_hash_yaml
    stderr = StringIO.new

    assert_equal 1, run_cli(["--file", @credentials_path, "write"], stdin: StringIO.new("- nope\n"), stderr: stderr)
    assert_match(/YAML hash/, stderr.string)
  end

  def test_cli_help_is_useful_and_mentions_no_env_vars
    stdout = StringIO.new

    assert_equal 0, run_cli(["help"], stdout: stdout)
    assert_match(/mcr help/, stdout.string)
    assert_match(/mcr read KEY/, stdout.string)
    assert_match(/credentials\.yml\.enc in the current directory/, stdout.string)
    refute_match(/ENV/i, stdout.string)
  end

  def test_setup_saves_key_to_profile_and_creates_user_file
    File.write(profile, "export A=1")
    status, stderr = run_setup("y\ny\n1\n")

    assert_equal 0, status
    key = File.read(profile)[/\Aexport A=1\nexport MAQUINA_MASTER_KEY=(\h{64})\n\z/, 1]
    assert key
    refute_includes stderr, key
    assert_equal "600", mode(user_path)
    assert_equal "700", mode(File.dirname(user_path))

    ENV["MAQUINA_MASTER_KEY"] = key
    assert_equal({}, Maquina::Credentials.read_all(credentials_path: user_path))
  end

  def test_setup_prints_key_when_profile_is_declined
    status, stderr = run_setup("y\nn\n2\n")

    assert_equal 0, status
    refute_path_exists profile
    assert_match(/export MAQUINA_MASTER_KEY=\h{64}/, stderr)
    assert_path_exists File.join(@tmpdir, "credentials.yml.enc")
    refute_path_exists user_path
  end

  def test_setup_declined_or_eof_changes_nothing
    ["n\n", ""].each do |answers|
      assert_equal 1, run_setup(answers).first
      refute_path_exists profile
      refute_path_exists user_path
    end
  end

  def test_setup_never_creates_a_key_for_an_existing_file
    write_credentials("api_key" => "secret")
    before = File.binread(@credentials_path)
    status, stderr = run_setup("y\ny\n1\n")

    assert_equal 1, status
    assert_match(/only opens with the key/, stderr)
    assert_equal before, File.binread(@credentials_path)
    refute_path_exists profile
  end

  def test_setup_does_not_add_a_second_key_to_profile
    File.write(profile, "export MAQUINA_MASTER_KEY=old\n")
    status, stderr = run_setup("y\ny\n1\n")

    assert_equal 1, status
    assert_match(/source ~\/\.zprofile/, stderr)
    assert_equal "export MAQUINA_MASTER_KEY=old\n", File.read(profile)
  end

  def test_setup_on_linux_uses_the_file_new_terminals_read
    on_macos(false)

    {"bash" => ".bashrc", "zsh" => ".zshrc"}.each do |shell, name|
      ENV["SHELL"] = "/usr/bin/#{shell}"
      path = File.join(@home, name)
      assert_equal 0, run_setup("y\ny\n1\n").first
      assert_match(/^export MAQUINA_MASTER_KEY=\h{64}$/, File.read(path))
      FileUtils.rm([path, user_path])
    end
  end

  def test_setup_finds_a_key_saved_in_another_profile
    on_macos(false)
    ENV["SHELL"] = "/usr/bin/bash"
    File.write(File.join(@home, ".bash_profile"), "export MAQUINA_MASTER_KEY=old\n")
    status, stderr = run_setup("y\ny\n1\n")

    assert_equal 1, status
    assert_match(/source ~\/\.bash_profile/, stderr)
    refute_path_exists File.join(@home, ".bashrc")
  end

  def test_master_key_comes_from_env_then_keychain
    write_credentials("a" => "1")
    ENV.delete("MAQUINA_MASTER_KEY")
    @keychain = {key: MASTER_KEY}
    assert_equal "1", credentials.read("a")

    ENV["MAQUINA_MASTER_KEY"] = OTHER_MASTER_KEY
    assert_raises(Maquina::Credentials::DecryptionFailed) { credentials.read("a") }
  end

  def test_setup_saves_new_key_in_keychain_and_not_in_profile
    @keychain = {}
    status, stderr = run_setup("y\ny\n1\n")

    assert_equal 0, status
    assert_match(/\A\h{64}\z/, @keychain[:key])
    refute_includes stderr, @keychain[:key]
    refute_path_exists profile
  end

  def test_setup_asks_about_keychain_once_when_declined
    @keychain = {}
    status, stderr = run_setup("y\nn\ny\n1\n")

    assert_equal 0, status
    assert_empty @keychain
    assert_equal 1, stderr.scan("Save the key in the").size
    assert_path_exists profile
  end

  def test_setup_offers_to_copy_an_exported_key_to_keychain
    write_credentials("a" => "1")
    File.write(profile, "export MAQUINA_MASTER_KEY=#{MASTER_KEY}\n")
    @keychain = {}
    stderr = TTY.new

    assert_equal 0, run_cli(["--file", @credentials_path, "setup"], stdin: TTY.new("y\n"), stdout: TTY.new, stderr: stderr)
    assert_equal MASTER_KEY, @keychain[:key]
    assert_match(/~\/\.zprofile still has the key/, stderr.string)
  end

  def test_values_are_kept_as_typed
    ENV["MAQUINA_MASTER_KEY"] = MASTER_KEY
    typed = {"pin" => "0123", "version" => "1.10", "flag" => "yes", "expires" => "2026-01-31", "at" => "2026-01-31 10:00:00", "big" => "1_000", "sym" => ":prod", "on" => "true"}
    yaml = typed.map { |key, value| "#{key}: #{value}\n" }.join

    # A second write merges with what the first one stored.
    2.times { assert_equal 0, run_cli(["--file", @credentials_path, "write"], stdin: StringIO.new(yaml)) }
    assert_equal typed, Maquina::Credentials.read_all(credentials_path: @credentials_path)
  end

  def test_multiline_and_special_values_survive
    ENV["MAQUINA_MASTER_KEY"] = MASTER_KEY
    yaml = "key: |\n  line \"1\"\n  línea \\n 2\nempty:\nnothing: ~\nquoted: 'null'\nlist: [01, a]\n"

    assert_equal 0, run_cli(["--file", @credentials_path, "write"], stdin: StringIO.new(yaml))
    expected = {"key" => "line \"1\"\nlínea \\n 2\n", "empty" => nil, "nothing" => nil, "quoted" => "null", "list" => ["01", "a"]}
    assert_equal expected, Maquina::Credentials.read_all(credentials_path: @credentials_path)
  end

  def test_edit_with_aliases_reports_error_and_leaves_file_unchanged
    write_credentials("a" => "1")
    stderr = StringIO.new
    editor = ->(path) { File.write(path, "a: &x 1\nb: *x\n") }

    assert_equal 1, run_cli(["--file", @credentials_path, "edit"], editor: editor, stderr: stderr)
    assert_match(/no changes saved/, stderr.string)
    assert_equal "1", credentials.read("a")
  end

  def test_rotate_reencrypts_every_file_and_updates_saved_keys
    other = File.join(@tmpdir, "other.yml.enc")
    link = File.join(@tmpdir, "link.yml.enc")
    write_credentials("a" => "1")
    Maquina::Credentials.write({b: "2"}, credentials_path: other)
    File.symlink(other, link)
    File.write(profile, "# keep\nexport MAQUINA_MASTER_KEY=\"#{MASTER_KEY}\"\nexport B=1\n", perm: 0o640)
    @keychain = {key: MASTER_KEY}

    status, stderr = run_rotate([@credentials_path, link], "y\ny\n")
    new_key = stderr[/^  (\h{64})$/, 1]

    assert_equal 0, status
    assert_equal new_key, @keychain[:key]
    assert_equal "# keep\nexport MAQUINA_MASTER_KEY=\"#{new_key}\"\nexport B=1\n", File.read(profile)
    assert_equal "640", mode(profile)
    assert File.symlink?(link)
    assert_raises(Maquina::Credentials::DecryptionFailed) { credentials.read("a") }

    ENV["MAQUINA_MASTER_KEY"] = new_key
    assert_equal "1", credentials.read("a")
    assert_equal "2", Maquina::Credentials.new(credentials_path: other).read("b")
    assert_empty Dir.glob("#{@tmpdir}/*.rotate.*")
  end

  def test_rotate_changes_nothing_when_declined
    write_credentials("a" => "1")
    before = File.binread(@credentials_path)

    ["\n", "n\n", ""].each { |answer| assert_equal 1, run_rotate([@credentials_path], answer).first }
    assert_equal before, File.binread(@credentials_path)
  end

  def test_rotate_changes_nothing_when_one_file_has_another_key
    other = File.join(@tmpdir, "other.yml.enc")
    ENV["MAQUINA_MASTER_KEY"] = OTHER_MASTER_KEY
    Maquina::Credentials.write({b: "2"}, credentials_path: other)
    write_credentials("a" => "1")
    status, stderr = run_rotate([@credentials_path, other], "y\n")

    assert_equal 1, status
    assert_match(/does not open .*other/, stderr)
    assert_equal "1", credentials.read("a")
  end

  def test_rotate_requires_a_terminal
    write_credentials("a" => "1")

    assert_equal 1, run_cli(["rotate", @credentials_path])
    assert_equal "1", credentials.read("a")
  end

  COMMENTED = <<~YAML
    # Production
    database:
      # rotated in June
      password: old # keep me
      user: app

    # Third parties
    pin: 0123
    pem: |
      line 1

      line 2
    # the end
  YAML

  def test_set_changes_one_line_and_keeps_comments
    write_text(COMMENTED)

    assert_equal 0, run_mcr("set", "database.password", stdin: "new\n").first
    assert_equal COMMENTED.sub("old #", "new #"), stored_text
  end

  def test_set_adds_keys_next_to_their_group
    write_text(COMMENTED)

    assert_equal 0, run_mcr("set", "database.host", stdin: "db").first
    assert_equal 0, run_mcr("set", "smtp.auth.token", stdin: "t").first
    assert_equal COMMENTED.sub("  user: app\n", "  user: app\n  host: db\n").sub("# the end\n", "smtp:\n  auth:\n    token: t\n# the end\n"), stored_text
  end

  def test_set_round_trips_awkward_values
    write_text(COMMENTED)
    before = Maquina::Credentials.read_all(credentials_path: @credentials_path)
    ["0123", "yes", "null", "~", "# no", "a: b", "it's \"q\"", " lead", "tab\t", "line 1\n\n  line 2\nend", "ñ€😀", "{x", "*a", "- b", "2026-01-31", "\\n"].each do |value|
      %w[database.password pem pin new.key].each do |key|
        status, stderr = run_mcr("set", key, stdin: value)
        assert_equal 0, status, stderr
        assert_equal value, credentials.fetch(key), key
        assert_equal before["database"]["user"], credentials.fetch("database.user")
        assert_includes stored_text, "# rotated in June"
      end
    end
  end

  def test_set_asks_for_the_value_in_a_terminal
    write_credentials("a" => "1")
    stderr = TTY.new

    assert_equal 0, run_cli(["--file", @credentials_path, "set", "b"], stdin: TTY.new("s3cret\n"), stdout: TTY.new, stderr: stderr)
    assert_equal "s3cret", credentials.fetch("b")
    refute_includes stderr.string, "s3cret"
  end

  def test_set_refuses_bad_input_and_changes_nothing
    write_text(COMMENTED)

    [["database"], ["pin.x"], ["a..b"], ["a", "value"], []].each do |args|
      assert_equal 1, run_mcr("set", *args, stdin: "x").first, args.inspect
    end
    assert_equal 1, run_mcr("set", "a", stdin: "").first
    assert_equal COMMENTED, stored_text
  end

  def test_set_in_flow_layout_warns_that_comments_are_lost
    write_text("# note\ndatabase: {user: app}\n")
    status, stderr = run_mcr("set", "database.password", stdin: "x")

    assert_equal 0, status
    assert_match(/Comments in the file could not be kept/, stderr)
    assert_equal({"database" => {"user" => "app", "password" => "x"}}, Maquina::Credentials.read_all(credentials_path: @credentials_path))
  end

  def test_set_creates_the_file
    ENV["MAQUINA_MASTER_KEY"] = MASTER_KEY

    assert_equal 0, run_mcr("set", "a.b", stdin: "1").first
    assert_equal "1", credentials.fetch("a.b")
  end

  def test_delete_keeps_the_rest_and_removes_empty_groups
    write_text(COMMENTED)

    assert_equal 0, run_mcr("delete", "pem").first
    assert_equal COMMENTED.sub("pem: |\n  line 1\n\n  line 2\n", ""), stored_text
    assert_equal 0, run_mcr("delete", "database.password").first
    assert_equal 0, run_mcr("delete", "database.user").first
    assert_equal({"pin" => "0123"}, Maquina::Credentials.read_all(credentials_path: @credentials_path))
    assert_equal 0, run_mcr("delete", "pin").first
    assert_equal({}, Maquina::Credentials.read_all(credentials_path: @credentials_path))
    assert_equal 1, run_mcr("delete", "pin").first
  end

  def test_delete_asks_first_in_a_terminal
    write_credentials("db" => {"a" => "1", "b" => "2"})
    stderr = TTY.new

    assert_equal 1, run_cli(["--file", @credentials_path, "delete", "db"], stdin: TTY.new("\n"), stdout: TTY.new, stderr: stderr)
    assert_match(/  db\.a\n  db\.b\n/, stderr.string)
    assert_equal "1", credentials.fetch("db.a")
  end

  def test_list_prints_names_and_never_values
    write_credentials("db" => {"user" => "v1", "deep" => {"x" => "v2"}}, "tags" => ["v3"], "empty" => nil)

    assert_equal "db.user\ndb.deep.x\ntags\nempty\n", stdout_of("list")
    assert_equal "db.deep.x\n", stdout_of("list", "db.deep")
    assert_equal 1, run_mcr("list", "nope").first
  end

  def test_read_group_fails_and_list_value_is_yaml
    write_credentials("db" => {"user" => "app"}, "tags" => ["a", "b"])
    status, stderr = run_mcr("read", "db")

    assert_equal 1, status
    assert_match(/mcr list db/, stderr)
    assert_equal "- a\n- b\n", stdout_of("read", "tags")
  end

  def test_write_and_edit_keep_comments
    write_text(COMMENTED)

    assert_equal 0, run_mcr("write", stdin: "database:\n  password: new\n  port: 05\n").first
    assert_includes stored_text, "  password: new # keep me\n"
    assert_equal "05", credentials.fetch("database.port")

    editor = ->(path) { File.write(path, File.read(path).sub("0123", "0456 # ñ")) }
    assert_equal 0, run_cli(["--file", @credentials_path, "edit"], editor: editor)
    assert_includes stored_text, "pin: 0456 # ñ\n"
  end

  def test_edit_does_not_store_the_template
    write_credentials({})
    editor = ->(path) { File.write(path, "#{File.read(path)}# mine\na: 1\n") }

    assert_equal 0, run_cli(["--file", @credentials_path, "edit"], editor: editor)
    assert_equal "# mine\na: 1\n", stored_text
  end

  def test_decryption_error_names_file_and_key_source
    write_credentials("a" => "1")
    ENV["MAQUINA_MASTER_KEY"] = OTHER_MASTER_KEY
    status, stderr = run_mcr("read", "a")

    assert_equal 1, status
    assert_includes stderr, @credentials_path
    assert_includes stderr, "MAQUINA_MASTER_KEY"
  end

  def test_run_passes_credentials_as_variables
    write_credentials("db" => {"user-name" => "app", "deep" => {"x" => "0123"}}, "1st" => "a", "none" => nil, "tags" => ["t"])
    call, status, stderr = run_with("--", "cmd", "--file", "-v", "a b")

    assert_equal 0, status
    assert_equal [{"DB_USER_NAME" => "app", "DB_DEEP_X" => "0123", "_1ST" => "a", "NONE" => ""}, ["cmd", "cmd"], "--file", "-v", "a b"], call
    assert_match(/Skipped tags/, stderr)
    assert_equal({"USER_NAME" => "app", "DEEP_X" => "0123"}, run_with("db", "--", "cmd").first.first)
  end

  def test_run_does_not_start_the_command_when_something_is_wrong
    write_credentials("a" => {"b" => "1"}, "a_b" => "2", "empty" => {})

    [["--", "cmd"], ["nope", "--", "cmd"], ["a_b", "--", "cmd"], ["empty", "--", "cmd"], ["--"], ["a"], ["a", "b", "--", "cmd"]].each do |args|
      call, status = run_with(*args)
      assert_nil call, args.inspect
      assert_equal 1, status, args.inspect
    end

    ENV["MAQUINA_MASTER_KEY"] = OTHER_MASTER_KEY
    assert_nil run_with("a", "--", "cmd").first
  end

  def test_run_starts_a_real_process_without_a_shell
    write_credentials("secret" => "it's $HOME")
    mcr = [RbConfig.ruby, "-I", File.expand_path("../lib", __dir__), File.expand_path("../exe/mcr", __dir__), "--file", @credentials_path, "run", "--"]

    out, status = Open3.capture2(*mcr, RbConfig.ruby, "-e", "print ENV['SECRET'], ARGV.inspect; exit 7", "$X;", "*")
    assert_equal "it's $HOME[\"$X;\", \"*\"]", out
    assert_equal 7, status.exitstatus
    assert_equal 127, Open3.capture3(*mcr, "no-such-command").last.exitstatus
  end

  def test_doctor_is_happy_and_never_prints_secrets
    write_credentials("a" => "s3cret", "b" => {"c" => "x"})
    status, stdout = doctor

    assert_equal 0, status, stdout
    assert_match(/opens the file \(2 credentials\)/, stdout)
    refute_includes stdout, "s3cret"
    refute_includes stdout, MASTER_KEY
  end

  def test_doctor_reports_key_problems
    write_credentials("a" => "1")
    ENV["MAQUINA_MASTER_KEY"] = OTHER_MASTER_KEY
    assert_match(/✗ The key does not open the file/, doctor.last)

    @keychain = {key: MASTER_KEY}
    assert_match(/but the one in the macOS Keychain does/, doctor.last)

    ENV.delete("MAQUINA_MASTER_KEY")
    assert_equal 0, doctor.first

    @keychain = {}
    File.write(profile, "export MAQUINA_MASTER_KEY=#{MASTER_KEY}\n", perm: 0o644)
    status, stdout = doctor
    assert_equal 1, status
    assert_match(/Run: source ~\/\.zprofile/, stdout)
    assert_match(/chmod 600 ~\/\.zprofile/, stdout)
  end

  def test_doctor_reports_missing_file
    ENV["MAQUINA_MASTER_KEY"] = MASTER_KEY
    status, stdout = doctor

    assert_equal 1, status
    assert_match(/✗ Credentials file not found/, stdout)
  end

  def test_doctor_checks_the_bundle_of_projects_that_use_kamal
    write_credentials("a" => "1")
    lock = File.join(@tmpdir, "Gemfile.lock")
    File.write(lock, "GEM\n  specs:\n    rake (13.0)\n")
    assert_equal 0, doctor.first

    FileUtils.mkdir_p(File.join(@tmpdir, ".kamal"))
    File.write(File.join(@tmpdir, ".kamal/secrets"), "A=$(mcr read a)\n")
    status, stdout = doctor
    assert_equal 1, status
    assert_match(/bin\/kamal gets blank secrets/, stdout)

    File.write(lock, "GEM\n  specs:\n    maquina_credentials (0.2.0)\n")
    assert_equal 0, doctor.first
    ENV.delete("MAQUINA_MASTER_KEY")
    @keychain = {key: MASTER_KEY}
    assert_match(/0\.2\.0, which cannot read the macOS Keychain/, doctor.last)
  end

  def test_setup_requires_a_terminal
    ENV.delete("MAQUINA_MASTER_KEY")
    assert_equal 1, run_cli(["setup"])
  end

  def test_edit_runs_setup_then_opens_editor
    ENV.delete("MAQUINA_MASTER_KEY")
    editor = ->(path) { File.write(path, "api_key: fresh\n") }

    Dir.chdir(@tmpdir) do
      assert_equal 0, run_cli(["edit"], stdin: TTY.new("y\ny\n1\n"), stdout: TTY.new, stderr: TTY.new, editor: editor)
      assert_equal "fresh", Maquina::Credentials.new.read("api_key")
    end
  end

  def test_read_does_not_prompt_when_stdout_is_captured
    ENV.delete("MAQUINA_MASTER_KEY")
    stderr = TTY.new

    Dir.chdir(@tmpdir) do
      assert_equal 1, run_cli(["read", "x"], stdin: TTY.new("y\n"), stdout: StringIO.new, stderr: stderr)
    end
    refute_match(/Create a new master key/, stderr.string)
    assert_match(/Credentials file not found/, stderr.string)
  end

  def test_local_file_wins_over_user_file
    ENV["MAQUINA_MASTER_KEY"] = MASTER_KEY
    Maquina::Credentials.write({a: "user"}, credentials_path: user_path)

    Dir.chdir(@tmpdir) do
      assert_equal "user", Maquina::Credentials.new.read("a")
      write_credentials("a" => "local")
      assert_equal "local", Maquina::Credentials.new.read("a")
    end
  end

  def test_symbol_values_are_stored_as_strings
    write_credentials(mode: :prod)

    assert_equal "prod", credentials.read("mode")
  end

  def test_unsupported_value_raises_and_leaves_file_unchanged
    write_credentials("a" => "1")

    assert_raises(ArgumentError) { write_credentials("at" => Object.new) }
    assert_equal "1", credentials.read("a")
  end

  def test_trailing_newline_in_file_is_ignored
    write_credentials("a" => "1")
    File.write(@credentials_path, "\n", mode: "a")

    assert_equal "1", credentials.read("a")
  end

  def test_edit_reopens_with_edits_after_invalid_yaml
    write_credentials("a" => "1")
    seen = []
    editor = lambda do |path|
      seen << File.read(path)
      File.write(path, (seen.size == 1) ? "a: [\n" : "a: fixed\n")
    end

    assert_equal 0, run_cli(["--file", @credentials_path, "edit"], stdin: TTY.new("y\n"), stdout: TTY.new, stderr: TTY.new, editor: editor)
    assert_equal "a: [\n", seen.last
    assert_equal "fixed", credentials.read("a")
  end

  def test_edit_without_changes_does_not_rewrite_file
    write_credentials("a" => "1")
    before = File.binread(@credentials_path)

    assert_equal 0, run_cli(["--file", @credentials_path, "edit"], editor: ->(_path) { true })
    assert_equal before, File.binread(@credentials_path)
  end

  def test_file_errors_are_reported_without_a_stack_trace
    ENV["MAQUINA_MASTER_KEY"] = MASTER_KEY
    blocker = File.join(@tmpdir, "blocker")
    File.write(blocker, "")
    stderr = StringIO.new

    assert_equal 1, run_cli(["--file", "#{blocker}/c.enc", "write"], stdin: StringIO.new("a: 1\n"), stderr: stderr)
    refute_empty stderr.string
  end

  private

  class TTY < StringIO
    def tty? = true
  end

  def on_macos(value)
    redefine_without_warning(Maquina::Credentials, :macos?) { value }
  end

  def run_with(*args)
    call = nil
    executor = lambda do |*received|
      call = received
      0
    end
    stderr = StringIO.new
    status = Maquina::Credentials::CLI.start(["--file", @credentials_path, "run", *args], stdin: StringIO.new, stdout: StringIO.new, stderr: stderr, executor: executor)
    [call, status, stderr.string]
  end

  def doctor
    stdout = StringIO.new
    [Dir.chdir(@tmpdir) { run_cli(["doctor"], stdout: stdout) }, stdout.string]
  end

  def run_mcr(*args, stdin: "")
    stderr = StringIO.new
    [run_cli(["--file", @credentials_path, *args], stdin: StringIO.new(stdin), stderr: stderr), stderr.string]
  end

  def stdout_of(*args)
    stdout = StringIO.new
    assert_equal 0, run_cli(["--file", @credentials_path, *args], stdout: stdout)
    stdout.string
  end

  def write_text(text)
    ENV["MAQUINA_MASTER_KEY"] = MASTER_KEY
    Maquina::Credentials.write_text(text, credentials_path: @credentials_path)
  end

  def stored_text
    Maquina::Credentials.load_document(credentials_path: @credentials_path).text
  end

  def run_rotate(paths, answers)
    stderr = TTY.new
    status = run_cli(["rotate", *paths], stdin: TTY.new(answers), stdout: TTY.new, stderr: stderr)
    [status, stderr.string]
  end

  def run_setup(answers)
    ENV.delete("MAQUINA_MASTER_KEY")
    stderr = TTY.new
    status = Dir.chdir(@tmpdir) { run_cli(["setup"], stdin: TTY.new(answers), stdout: TTY.new, stderr: stderr) }
    [status, stderr.string]
  end

  def profile = File.join(@home, ".zprofile")

  def user_path = File.join(@home, ".config/maquina/credentials.yml.enc")

  def mode(path) = (File.stat(path).mode & 0o777).to_s(8)

  def credentials
    Maquina::Credentials.new(credentials_path: @credentials_path)
  end

  def write_credentials(hash)
    ENV["MAQUINA_MASTER_KEY"] = MASTER_KEY
    Maquina::Credentials.write(hash, credentials_path: @credentials_path)
  end

  def write_file(contents)
    FileUtils.mkdir_p(File.dirname(@credentials_path))
    File.write(@credentials_path, contents)
  end

  def iv_from_file
    strict_base64_decode(File.read(@credentials_path)).byteslice(0, Maquina::Credentials::IV_LENGTH)
  end

  def strict_base64_encode(bytes)
    [bytes].pack("m0")
  end

  def strict_base64_decode(encoded)
    encoded.unpack1("m0")
  end

  def redefine_without_warning(object, method_name, method_object = nil, &block)
    original_verbose = $VERBOSE
    $VERBOSE = nil
    method_object ? object.define_singleton_method(method_name, method_object) : object.define_singleton_method(method_name, &block)
  ensure
    $VERBOSE = original_verbose
  end

  def run_cli(argv, stdin: StringIO.new, stdout: StringIO.new, stderr: StringIO.new, editor: nil)
    Maquina::Credentials::CLI.start(argv, stdin: stdin, stdout: stdout, stderr: stderr, editor: editor)
  end
end
