# frozen_string_literal: true

require "fileutils"
require "securerandom"
require_relative "prompt"
require_relative "shell_profile"

module Maquina
  class Credentials
    # Interactive first-run setup: creates a master key, offers to save it in
    # the system keychain or the shell profile, and creates an empty credentials
    # file.
    class Setup
      include Prompt

      def initialize(stdin:, stderr:, credentials_path: nil)
        @stdin = stdin
        @stderr = stderr
        @explicit_path = [credentials_path, ENV[FILE_ENV_KEY]].find { |path| path && !path.empty? }
        @profile = ShellProfile.new
      end

      # Returns the credentials path when everything is ready, nil otherwise.
      def run
        return unless Credentials.find_master_key || create_key

        path = credentials_path
        return path if File.exist?(path)

        create_file
      end

      # Copies a key that is only in the environment to the keychain.
      def offer_keychain
        key = ENV[ENV_KEY].to_s
        return if key.empty? || @asked_keychain || Keychain.lookup.first != :missing
        return unless save_to_keychain(key)

        @profile.files_with_key(key).each do |file|
          @stderr.puts "#{display(file)} still has the key as plain text; you can remove that line."
        end
      end

      private

      def credentials_path
        Credentials.resolve_credentials_path(@explicit_path)
      end

      def create_key
        @stderr.puts "#{ENV_KEY} is not set."

        if (file = @profile.files_with_key.first)
          @stderr.puts "#{display(file)} already sets it, but this shell has not loaded it."
          @stderr.puts "Open a new terminal, or run: source #{display(file)}"
          return false
        end

        if File.exist?(credentials_path)
          @stderr.puts "#{display(credentials_path)} already exists and only opens with the key that encrypted it."
          @stderr.puts "Set that key with: export #{ENV_KEY}=<key>"
          return false
        end

        return false unless confirm("Create a new master key?")

        key = SecureRandom.hex(32)
        store_key(key)
        ENV[ENV_KEY] = key
        true
      end

      def store_key(key)
        # Only when the keychain says it has no key: one it cannot show us may
        # exist, and must not be replaced.
        return if Keychain.lookup.first == :missing && save_to_keychain(key)
        return if save_to_profile(key)

        @stderr.puts "Store this key somewhere safe. It will not be shown again:"
        @stderr.puts "  #{ShellProfile.export_line(key)}"
      end

      def save_to_keychain(key)
        @asked_keychain = true
        return false unless confirm("Save the key in the #{Keychain.name}?")

        unless Keychain.store(key)
          @stderr.puts "Could not save it in the #{Keychain.name}."
          return false
        end

        @stderr.puts "Saved. mcr reads it from there. To see it: #{Keychain.show_command}"
        true
      end

      def save_to_profile(key)
        path = @profile.path
        return false unless path && confirm("Save it to #{display(path)}? It is stored there as plain text.")

        @profile.append(key)
        @stderr.puts "Saved. New terminals will load it; for this one, run: source #{display(path)}"
        true
      rescue SystemCallError => error
        @stderr.puts "Could not update #{display(path)}: #{error.message}"
        false
      end

      def create_file
        path = @explicit_path || choose_path
        return unless path

        FileUtils.mkdir_p(File.dirname(path), mode: 0o700) if path == Credentials.user_credentials_path
        Credentials.write({}, credentials_path: path)
        @stderr.puts "Created #{display(path)}"
        path
      end

      def choose_path
        local = File.join(Dir.pwd, DEFAULT_CREDENTIALS_PATH)
        user = Credentials.user_credentials_path
        return local unless user

        @stderr.puts "No credentials file found. Where should it go?"
        @stderr.puts "  1) #{display(user)} (used from any folder without its own file)"
        @stderr.puts "  2) ./#{DEFAULT_CREDENTIALS_PATH} (this folder only)"

        loop do
          case ask("Choose 1 or 2, or q to cancel [1]: ")
          when "", "1" then return user
          when "2" then return local
          when nil, "q", "n" then return
          end
        end
      end
    end
  end
end
