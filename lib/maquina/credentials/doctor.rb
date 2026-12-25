# frozen_string_literal: true

require_relative "shell_profile"

module Maquina
  class Credentials
    # Reports which file and key mcr uses here and whether they work together.
    # Changes nothing and never prints a key or a value.
    class Doctor
      KEYCHAIN_SINCE = Gem::Version.new("0.3.0")

      def initialize(stdout:, credentials_path: nil)
        @stdout = stdout
        @explicit_path = credentials_path
        @problems = 0
      end

      # Returns true when nothing is wrong.
      def run
        @env_key = ENV[ENV_KEY].to_s
        @keychain, @keychain_key = Keychain.lookup

        note "mcr #{VERSION}, Ruby #{RUBY_VERSION}"
        check_file
        check_key
        check_decryption
        check_profiles
        check_project

        @stdout.puts
        @stdout.puts((@problems == 0) ? "No problems found." : "Problems found: #{@problems}")
        @problems == 0
      end

      private

      def ok(text) = @stdout.puts("✓ #{text}")

      def note(text) = @stdout.puts("- #{text}")

      def problem(text, fix = nil)
        @problems += 1
        @stdout.puts "✗ #{text}"
        @stdout.puts "  #{fix}" if fix
      end

      def display(path)
        ShellProfile.display(path)
      end

      def check_file
        @path = Credentials.resolve_credentials_path(@explicit_path)
        reason = if !@explicit_path.to_s.empty? then "from --file"
        elsif !ENV[FILE_ENV_KEY].to_s.empty? then "from #{FILE_ENV_KEY}"
        elsif @path == Credentials.user_credentials_path then "used because this folder has none"
        else
          "in this folder"
        end

        if File.file?(@path)
          ok "Credentials file: #{display(@path)} (#{reason})"
        else
          problem "Credentials file not found: #{display(@path)} (#{reason})", "Create one with: mcr setup"
        end
      end

      def check_key
        if !@env_key.empty?
          ok "Master key: from #{ENV_KEY}"
          note "The #{Keychain.name} has a different key; #{ENV_KEY} wins" if @keychain == :found && @keychain_key != @env_key
        elsif @keychain == :found
          ok "Master key: from the #{Keychain.name}"
        else
          problem "No master key: #{ENV_KEY} is not set and the #{Keychain.name} #{(@keychain == :missing) ? "has none" : "is not available"}", missing_key_fix
        end
      end

      def missing_key_fix
        file = profile_files.first
        return "Run: source #{display(file)}" if file

        File.file?(@path) ? "Set the key that encrypted the file: export #{ENV_KEY}=<key>" : "Create one with: mcr setup"
      end

      def check_decryption
        key = @env_key.empty? ? @keychain_key : @env_key
        return unless key && File.file?(@path)

        if (count = count_keys(key))
          ok "The key opens the file (#{count} #{(count == 1) ? "credential" : "credentials"})"
        elsif key != @keychain_key && @keychain_key && count_keys(@keychain_key)
          problem "The key from #{ENV_KEY} does not open the file, but the one in the #{Keychain.name} does", "Run: unset #{ENV_KEY}"
        else
          problem "The key does not open the file", "It may belong to another file, or the file may be damaged."
        end
      end

      # nil when the key does not open the file.
      def count_keys(key)
        document = Document.new(Credentials.decrypt(File.read(@path), key))
        Credentials.leaves(document.data).size
      rescue DecryptionFailed, Psych::Exception, ArgumentError
        nil
      end

      def check_profiles
        profile_files.each do |file|
          if File.stat(file).mode & 0o044 == 0
            note "#{display(file)} has the master key as plain text"
          else
            problem "#{display(file)} has the master key and other users can read it", "Run: chmod 600 #{display(file)}"
          end
        end
      end

      def profile_files
        @profile_files ||= ShellProfile.new.files_with_key
      end

      # Kamal ignores a failing $(mcr read ...) and deploys blank secrets, and
      # Bundler hides mcr from bin/kamal when the gem is not in the bundle.
      def check_project
        lock = File.join(Dir.pwd, "Gemfile.lock")
        return unless File.file?(lock)

        kamal = Dir.glob(File.join(Dir.pwd, ".kamal", "secrets*")).any? { |file| File.file?(file) && File.read(file).match?(/\$\(\s*mcr\s/) }
        locked = File.read(lock)[/^    maquina_credentials \(([^)]+)\)$/, 1]

        if locked.nil?
          text = "maquina_credentials is not in this project's Gemfile, so mcr does not run under Bundler"
          kamal ? problem("#{text} and bin/kamal gets blank secrets", "Run: bundle add maquina_credentials --group development --require false") : note(text)
        elsif Gem::Version.new(locked) < KEYCHAIN_SINCE && @env_key.empty? && @keychain == :found
          problem "This project uses maquina_credentials #{locked}, which cannot read the #{Keychain.name}", "Run: bundle update maquina_credentials"
        else
          ok "This project's bundle has maquina_credentials #{locked}"
        end
      end
    end
  end
end
