# frozen_string_literal: true

require "fileutils"
require "openssl"
require "securerandom"
require "yaml"
require_relative "credentials/document"
require_relative "credentials/keychain"

module Maquina
  class Credentials
    class MasterKeyMissing < StandardError; end
    class DecryptionFailed < StandardError; end
    class KeyMissing < KeyError; end

    DEFAULT_CREDENTIALS_PATH = "credentials.yml.enc"
    ENV_KEY = "MAQUINA_MASTER_KEY"
    FILE_ENV_KEY = "MAQUINA_CREDENTIALS_FILE"
    CIPHER = "aes-256-gcm"
    KEY_LENGTH = 32
    IV_LENGTH = 12
    AUTH_TAG_LENGTH = 16
    HKDF_INFO = "maquina-credentials-v1"
    YAML_NULLS = ["", "~", "null", "Null", "NULL"].freeze

    def self.write(hash, credentials_path: nil)
      write_text(dump(hash), credentials_path: credentials_path)
    end

    # Encrypts YAML text as it is, comments included.
    def self.write_text(text, credentials_path: nil)
      credentials_path = resolve_credentials_path(credentials_path)
      encrypted = encrypt(text, master_key)

      FileUtils.mkdir_p(File.dirname(credentials_path))
      atomic_write(credentials_path, encrypted, mode: 0o600)
    end

    # Yields the Document of a credentials file, saves the changes made to it,
    # and returns it.
    def self.update(credentials_path: nil)
      credentials_path = resolve_credentials_path(credentials_path)
      document = load_document(credentials_path: credentials_path)
      yield document
      write_text(document.text, credentials_path: credentials_path)
      document
    end

    # An empty Document when the file does not exist.
    def self.load_document(credentials_path: nil)
      credentials_path = resolve_credentials_path(credentials_path)
      return Document.new unless File.exist?(credentials_path)

      text = decrypt(File.read(credentials_path), master_key)
      begin
        Document.new(text)
      rescue Psych::Exception, ArgumentError
        raise DecryptionFailed
      end
    end

    def self.atomic_write(path, content, mode:)
      tmp_path = "#{path}.tmp.#{Process.pid}"
      File.binwrite(tmp_path, content, perm: 0o600)
      File.rename(tmp_path, path)
      File.chmod(mode, path)
    ensure
      File.delete(tmp_path) if tmp_path && File.exist?(tmp_path)
    end

    def self.merge(hash, credentials_path: nil)
      update(credentials_path: credentials_path) { |document| document.merge(deep_stringify(hash)) }
    end

    def self.read_all(credentials_path: nil)
      load_document(credentials_path: credentials_path).data
    end

    # The value at a dot-separated path; raises KeyMissing when it is not there.
    def self.value_at(hash, path)
      raise KeyMissing, "No key given" if path.nil? || path.empty?

      path.split(".").reduce(hash) do |current, key|
        raise KeyMissing, "No value for #{path}" unless current.is_a?(Hash) && current.key?(key)

        current[key]
      end
    end

    # Loads YAML keeping every value as it was typed: 0123, 1.10, yes and
    # 2026-01-31 stay text instead of becoming 83, 1.1, true and a Date. Nulls
    # stay nil. Objects and aliases are refused, as with YAML.safe_load.
    def self.parse_yaml(text)
      stream = YAML.parse_stream(text)
      stream.each do |node|
        next unless node.is_a?(Psych::Nodes::Scalar) && node.plain && node.tag.nil?
        next if YAML_NULLS.include?(node.value)

        node.plain = false
        node.quoted = true
        node.style = Psych::Nodes::Scalar::DOUBLE_QUOTED
      end
      YAML.safe_load(stream.to_yaml, permitted_classes: [])
    end

    # Every value with its path: {"a" => {"b" => "1"}} is [[["a", "b"], "1"]].
    # Lists count as one value; empty groups have none.
    def self.leaves(hash, prefix = [])
      hash.flat_map do |key, value|
        path = prefix + [key]
        value.is_a?(Hash) ? leaves(value, path) : [[path, value]]
      end
    end

    # Refuses values that read_all could not load back, so a write can never
    # leave an unreadable file behind.
    def self.dump(hash)
      payload = YAML.dump(deep_stringify(hash))
      parse_yaml(payload)
      payload
    rescue Psych::DisallowedClass => error
      raise ArgumentError, "Unsupported credential value (#{error.message}); convert it to a string first"
    end

    def self.encrypt(payload, raw_key)
      cipher = OpenSSL::Cipher.new(CIPHER)
      cipher.encrypt
      cipher.key = derive_key(raw_key)
      iv = cipher.random_iv
      cipher.iv = iv
      cipher.auth_data = ""

      ciphertext = cipher.update(payload) + cipher.final
      strict_base64_encode(iv + ciphertext + cipher.auth_tag)
    end

    def self.decrypt(encrypted, raw_key)
      decoded = strict_base64_decode(encrypted.strip)
      raise DecryptionFailed if decoded.bytesize < IV_LENGTH + AUTH_TAG_LENGTH

      iv = decoded.byteslice(0, IV_LENGTH)
      auth_tag = decoded.byteslice(-AUTH_TAG_LENGTH, AUTH_TAG_LENGTH)
      ciphertext = decoded.byteslice(IV_LENGTH, decoded.bytesize - IV_LENGTH - AUTH_TAG_LENGTH)

      cipher = OpenSSL::Cipher.new(CIPHER)
      cipher.decrypt
      cipher.key = derive_key(raw_key)
      cipher.iv = iv
      cipher.auth_tag = auth_tag
      cipher.auth_data = ""
      cipher.update(ciphertext) + cipher.final
    rescue ArgumentError, OpenSSL::Cipher::CipherError
      raise DecryptionFailed
    end

    def self.strict_base64_encode(bytes)
      [bytes].pack("m0")
    end

    def self.strict_base64_decode(encoded)
      unless encoded.match?(/\A(?:[A-Za-z0-9+\/]{4})*(?:[A-Za-z0-9+\/]{2}==|[A-Za-z0-9+\/]{3}=)?\z/)
        raise ArgumentError
      end

      encoded.unpack1("m0")
    end

    def self.derive_key(raw_key)
      raw_key = raw_key.b
      return raw_key[0, KEY_LENGTH] if raw_key.bytesize == KEY_LENGTH

      OpenSSL::KDF.hkdf(
        raw_key,
        salt: "",
        info: HKDF_INFO,
        length: KEY_LENGTH,
        hash: "SHA256"
      )
    end

    def self.master_key
      find_master_key || raise(MasterKeyMissing)
    end

    # The environment variable, then the system keychain; nil when neither has it.
    def self.find_master_key
      key = ENV[ENV_KEY]
      return key unless key.nil? || key.empty?

      Keychain.lookup.last
    end

    def self.macos?
      RbConfig::CONFIG["host_os"].include?("darwin")
    end

    def self.resolve_credentials_path(credentials_path = nil)
      return credentials_path unless credentials_path.nil? || credentials_path.empty?

      env_path = ENV[FILE_ENV_KEY]
      return env_path unless env_path.nil? || env_path.empty?

      local_path = File.join(Dir.pwd, DEFAULT_CREDENTIALS_PATH)
      return local_path if File.exist?(local_path)

      user_path = user_credentials_path
      (user_path && File.exist?(user_path)) ? user_path : local_path
    end

    # nil when there is no home directory, as in some containers.
    def self.user_credentials_path
      File.join(Dir.home, ".config", "maquina", DEFAULT_CREDENTIALS_PATH)
    rescue ArgumentError
      nil
    end

    def self.deep_stringify(obj)
      case obj
      when Hash
        obj.transform_keys(&:to_s).transform_values { |value| deep_stringify(value) }
      when Array
        obj.map { |value| deep_stringify(value) }
      when Symbol
        obj.to_s
      else
        obj
      end
    end

    def initialize(credentials_path: nil)
      @credentials_path = self.class.resolve_credentials_path(credentials_path)
      @credentials = nil
      @loaded = false
    end

    def read(path)
      fetch(path)
    rescue KeyMissing
      ""
    end

    # Like read, but raises KeyMissing when the path does not exist. A key that
    # exists with an empty value still returns "".
    def fetch(path)
      self.class.value_at(credentials, path).to_s
    end

    private

    attr_reader :credentials_path

    def credentials
      return @credentials if @loaded

      @credentials = load_credentials
      @loaded = true
      @credentials
    end

    def load_credentials
      self.class.read_all(credentials_path: credentials_path)
    end
  end
end
