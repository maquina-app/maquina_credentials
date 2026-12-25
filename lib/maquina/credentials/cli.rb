# frozen_string_literal: true

require "optparse"
require "securerandom"
require "shellwords"
require "tempfile"
require "yaml"
require_relative "rotation"
require_relative "setup"

module Maquina
  class Credentials
    class CLI
      EDIT_TEMPLATE = <<~YAML
        # Edit your credentials below as YAML, then save and close.
        # Example:
        #   database:
        #     password: s3cret
        #   gh_token: ghp_xxx
      YAML

      DISALLOWED_VALUE = "YAML object tags such as !ruby/object are not supported"

      def self.start(argv, stdout: $stdout, stderr: $stderr, stdin: $stdin, editor: nil)
        new(argv, stdout: stdout, stderr: stderr, stdin: stdin, editor: editor).run
      end

      def initialize(argv, stdout:, stderr:, stdin:, editor: nil)
        @argv = argv.dup
        @stdout = stdout
        @stderr = stderr
        @stdin = stdin
        @editor = editor || method(:default_editor)
        @credentials_path = nil
      end

      def run
        command = parser.parse!(@argv).first

        case command
        when "help", nil
          @stdout.puts parser
          0
        when "setup"
          setup
        when "generate"
          generate
        when "read"
          read(@argv[1])
        when "write"
          write
        when "edit"
          edit
        when "rotate"
          rotate(@argv.drop(1))
        else
          @stderr.puts parser
          command ? 1 : 0
        end
      rescue OptionParser::ParseError => error
        @stderr.puts error.message
        @stderr.puts parser
        1
      rescue MasterKeyMissing
        @stderr.puts "MAQUINA_MASTER_KEY is required. Run `mcr setup` in a terminal to get started."
        1
      rescue KeyMissing => error
        @stderr.puts error.message
        path = Credentials.resolve_credentials_path(@credentials_path)
        @stderr.puts "Credentials file not found: #{path}" unless File.exist?(path)
        1
      rescue DecryptionFailed
        @stderr.puts "Failed to decrypt credentials"
        1
      rescue Psych::DisallowedClass
        @stderr.puts DISALLOWED_VALUE
        1
      rescue SystemCallError => error
        @stderr.puts error.message
        1
      rescue Interrupt
        @stderr.puts
        130
      rescue Psych::Exception
        @stderr.puts "Input must be a valid YAML hash"
        1
      end

      private

      def parser
        @parser ||= OptionParser.new do |options|
          options.banner = <<~TEXT.chomp
            Usage:
              mcr help
              mcr setup [--file PATH]
              mcr generate
              mcr read KEY [--file PATH]
              mcr write [--file PATH] < credentials.yml
              mcr edit [--file PATH]
              mcr rotate [PATH ...]

            Commands:
              help      Show this help text.
              setup     Create a master key and a credentials file, step by step.
                        Can save the key in the system keychain.
              generate  Print a new random master key to stdout.
              read      Print a credential value to stdout. Fails if KEY does not exist.
              write     Merge YAML from stdin into the credentials file.
              edit      Open the decrypted credentials in $EDITOR, re-encrypt on save.
              rotate    Re-encrypt files with a new master key.

            File selection:
              Use --file PATH to read or write a specific file.
              Without --file, mcr uses credentials.yml.enc in the current directory,
              then ~/.config/maquina/credentials.yml.enc.

            Examples:
              mcr setup
              mcr generate
              mcr read database.password
              mcr --file /tmp/credentials.yml.enc write < credentials.yml
              mcr edit
              mcr help
          TEXT

          options.on("-f", "--file PATH", "Credentials file path") do |path|
            @credentials_path = path
          end

          options.on("-v", "--version", "Print the version") do
            @stdout.puts VERSION
            exit 0
          end

          options.on("-h", "--help", "Print this help") do
            @stdout.puts options
            exit 0
          end
        end
      end

      def setup
        unless interactive?
          @stderr.puts "mcr setup needs a terminal. Use `mcr generate` to create a key in scripts."
          return 1
        end

        return 1 unless run_setup(offer_keychain: true)

        Credentials.read_all(credentials_path: @credentials_path)
        @stderr.puts "Ready: #{@credentials_path}"
        @stderr.puts "Add credentials with: mcr edit"
        0
      end

      # Offers first-run setup when someone is at the terminal. Scripts, pipes
      # and $(mcr read KEY) never see a prompt.
      def ensure_setup
        return true unless interactive?

        path = Credentials.resolve_credentials_path(@credentials_path)
        return true if File.exist?(path) && Credentials.find_master_key

        run_setup
      end

      def run_setup(offer_keychain: false)
        setup = Setup.new(stdin: @stdin, stderr: @stderr, credentials_path: @credentials_path)
        path = setup.run
        return false unless path

        @credentials_path = path
        setup.offer_keychain if offer_keychain
        true
      end

      def rotate(paths)
        unless interactive?
          @stderr.puts "mcr rotate needs a terminal, so you can save the new key."
          return 1
        end

        paths = [@credentials_path, *paths].compact
        paths = [Credentials.resolve_credentials_path] if paths.empty?
        Rotation.new(paths, stdin: @stdin, stderr: @stderr).run ? 0 : 1
      end

      def interactive?
        [@stdin, @stdout, @stderr].all?(&:tty?)
      end

      def generate
        @stdout.puts SecureRandom.hex(32)
        0
      end

      def read(key)
        unless key
          @stderr.puts "Missing KEY"
          return 1
        end

        return 1 unless ensure_setup

        @stdout.puts Credentials.new(credentials_path: @credentials_path).fetch(key)
        0
      end

      def write
        input = @stdin.read
        hash = Credentials.parse_yaml(input)

        unless hash.is_a?(Hash)
          @stderr.puts "Input must be a YAML hash"
          return 1
        end

        Credentials.merge(hash, credentials_path: @credentials_path)
        0
      end

      def edit
        return 1 unless ensure_setup

        current = Credentials.read_all(credentials_path: @credentials_path)

        Tempfile.create(["mcr-credentials", ".yml"]) do |file|
          file.chmod(0o600)
          original = current.empty? ? EDIT_TEMPLATE : YAML.dump(current)
          file.write(original)
          file.flush

          hash = nil
          until hash
            return 1 unless @editor.call(file.path)

            edited = File.read(file.path)
            if edited == original
              @stderr.puts "No changes"
              return 0
            end

            hash = parse_edited(edited)
            return 1 unless hash || edit_again?
          end

          Credentials.write(hash, credentials_path: @credentials_path)
        end

        0
      end

      def parse_edited(edited)
        hash = Credentials.parse_yaml(edited)
        return hash if hash.is_a?(Hash)

        @stderr.puts "Edited content must be a YAML hash; no changes saved"
      rescue Psych::DisallowedClass
        @stderr.puts DISALLOWED_VALUE
      rescue Psych::SyntaxError => error
        @stderr.puts "Invalid YAML at line #{error.line}: #{error.problem}; no changes saved"
      rescue Psych::Exception => error
        @stderr.puts "Unsupported YAML: #{error.message}; no changes saved"
      end

      def edit_again?
        return false unless interactive?

        @stderr.print "Reopen the editor to fix it? Answering no discards your edits. [Y/n] "
        answer = @stdin.gets
        !answer.nil? && !answer.strip.downcase.start_with?("n")
      end

      def default_editor(path)
        command = ENV["EDITOR"] || ENV["VISUAL"]

        if command.nil? || command.empty?
          @stderr.puts "Set $EDITOR or $VISUAL to use mcr edit"
          return false
        end

        saved = system(*Shellwords.split(command), path)
        @stderr.puts "Could not run editor: #{command}" if saved.nil?
        saved
      end
    end
  end
end
