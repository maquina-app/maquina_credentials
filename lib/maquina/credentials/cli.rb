# frozen_string_literal: true

require "io/console"
require "optparse"
require "securerandom"
require "shellwords"
require "tempfile"
require "yaml"
require_relative "doctor"
require_relative "prompt"
require_relative "rotation"
require_relative "setup"

module Maquina
  class Credentials
    class CLI
      include Prompt

      EDIT_TEMPLATE = <<~YAML
        # Edit your credentials below as YAML, then save and close.
        # Example:
        #   database:
        #     password: s3cret
        #   gh_token: ghp_xxx
      YAML

      DISALLOWED_VALUE = "YAML object tags such as !ruby/object are not supported"

      def self.start(argv, stdout: $stdout, stderr: $stderr, stdin: $stdin, editor: nil, executor: nil)
        new(argv, stdout: stdout, stderr: stderr, stdin: stdin, editor: editor, executor: executor).run
      end

      def initialize(argv, stdout:, stderr:, stdin:, editor: nil, executor: nil)
        @argv = argv.dup
        @stdout = stdout
        @stderr = stderr
        @stdin = stdin
        @editor = editor || method(:default_editor)
        @executor = executor || Kernel.method(:exec)
        @credentials_path = nil
      end

      def run
        # Everything after -- belongs to the command that mcr run starts.
        separator = @argv.index("--")
        child = separator ? @argv.slice!(separator..).drop(1) : []
        command = parser.parse!(@argv).first
        @argv.concat(child) unless command == "run"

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
        when "list"
          list(@argv[1])
        when "set"
          set(@argv[1], @argv.drop(2))
        when "delete"
          delete(@argv[1])
        when "run"
          run_command(@argv[1], child)
        when "doctor"
          Doctor.new(stdout: @stdout, credentials_path: @credentials_path).run ? 0 : 1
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
        path = Credentials.resolve_credentials_path(@credentials_path)
        source = ENV[ENV_KEY].to_s.empty? ? "the #{Keychain.name}" : ENV_KEY
        @stderr.puts "Could not decrypt #{path} with the key from #{source}."
        @stderr.puts "The key may belong to another file, or the file may be damaged."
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
              mcr list [GROUP] [--file PATH]
              mcr set KEY [--file PATH]
              mcr delete KEY [--file PATH]
              mcr write [--file PATH] < credentials.yml
              mcr edit [--file PATH]
              mcr run [GROUP] [--file PATH] -- COMMAND
              mcr rotate [PATH ...]
              mcr doctor [--file PATH]

            Commands:
              help      Show this help text.
              setup     Create a master key and a credentials file, step by step.
                        Can save the key in the system keychain.
              generate  Print a new random master key to stdout.
              read      Print a credential value to stdout. Fails if KEY does not exist.
              list      Print key names, never values.
              set       Save one value. Asks for it without showing it, or reads stdin.
              delete    Remove a key, or a group and everything in it.
              write     Merge YAML from stdin into the credentials file.
              edit      Open the decrypted credentials in $EDITOR, re-encrypt on save.
              run       Start COMMAND with the credentials as variables, such as
                        DATABASE_PASSWORD. With GROUP, only that group, without its name.
              rotate    Re-encrypt files with a new master key.
              doctor    Check which file and key are used here, and that they work.

            File selection:
              Use --file PATH to read or write a specific file.
              Without --file, mcr uses credentials.yml.enc in the current directory,
              then ~/.config/maquina/credentials.yml.enc.

            Examples:
              mcr setup
              mcr generate
              mcr read database.password
              mcr set database.password
              mcr run -- bin/rails server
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

        value = Credentials.value_at(existing_data, key)
        case value
        when Hash
          @stderr.puts "#{key} is a group. See its keys with: mcr list #{key}"
          return 1
        when Array
          @stdout.puts YAML.dump(value).delete_prefix("---\n")
        else
          @stdout.puts value.to_s
        end
        0
      end

      def list(group)
        return 1 unless ensure_setup

        data = existing_data
        value = group ? Credentials.value_at(data, group) : data
        names = leaf_names(value, group)
        names.empty? ? @stderr.puts("No credentials yet. Add one with: mcr set KEY") : @stdout.puts(names)
        0
      end

      def set(key, extra)
        return 1 unless valid_key?(key)

        if extra.any?
          @stderr.puts "Leave the value out: it would stay in your shell history. mcr asks for it, or reads it from stdin."
          return 1
        end

        return 1 unless ensure_setup

        keys = key.split(".")
        return 1 if set_conflict?(Credentials.read_all(credentials_path: @credentials_path), keys)

        value = read_value(key)
        if value.nil? || value.empty?
          @stderr.puts "No value given; nothing changed"
          return 1
        end
        unless value.valid_encoding?
          @stderr.puts "The value is not valid text; nothing changed"
          return 1
        end

        save { |document| document.set(keys, value) }
        @stderr.puts "Saved #{key}"
        0
      end

      def delete(key)
        return 1 unless valid_key?(key)
        return 1 unless ensure_setup

        value = Credentials.value_at(existing_data, key)
        if interactive?
          leaf_names(value, key).each { |name| @stderr.puts "  #{name}" } if value.is_a?(Hash)
          return 1 unless confirm("Delete #{key}?", default: false)
        end

        save { |document| document.delete(key.split(".")) }
        @stderr.puts "Deleted #{key}"
        0
      end

      # Replaces mcr with the command, so its exit status and signals are its
      # own. Nothing is written to disk.
      def run_command(group, command)
        if command.empty? || @argv.size > 2
          @stderr.puts "Usage: mcr run [GROUP] -- COMMAND"
          return 1
        end

        return 1 unless ensure_setup

        data = existing_data
        data = Credentials.value_at(data, group) if group
        unless data.is_a?(Hash)
          @stderr.puts "#{group} is a value, not a group"
          return 1
        end

        variables = variables_from(data)
        return 1 unless variables

        # The [name, name] form never goes through a shell.
        @executor.call(variables, [command.first, command.first], *command.drop(1))
      rescue Errno::ENOENT
        @stderr.puts "Command not found: #{command.first}"
        127
      rescue Errno::EACCES
        @stderr.puts "Cannot run: #{command.first}"
        126
      end

      # nil, with an explanation, when the credentials do not fit in variables.
      def variables_from(data)
        paths = {}
        variables = {}
        Credentials.leaves(data).each do |path, value|
          name = path.join("_").upcase.gsub(/[^A-Z0-9_]/, "_").sub(/\A(?=\d)/, "_")

          if value.is_a?(Array)
            @stderr.puts "Skipped #{path.join(".")}: a list does not fit in a variable"
            next
          end
          if paths.key?(name)
            @stderr.puts "#{paths[name]} and #{path.join(".")} would both be #{name}"
            return nil
          end
          if value.to_s.include?("\0")
            @stderr.puts "#{path.join(".")} has a null byte, which does not fit in a variable"
            return nil
          end

          paths[name] = path.join(".")
          variables[name] = value.to_s
        end

        @stderr.puts "There are no credentials to pass" if variables.empty?
        variables unless variables.empty?
      end

      # Like read_all, but a missing file is an error.
      def existing_data
        path = Credentials.resolve_credentials_path(@credentials_path)
        raise KeyMissing, "No credentials to read" unless File.exist?(path)

        Credentials.read_all(credentials_path: path)
      end

      def save(&block)
        warn_about_comments(Credentials.update(credentials_path: @credentials_path, &block))
      end

      def warn_about_comments(document)
        return unless document.comments_lost?

        @stderr.puts "Comments in the file could not be kept."
      end

      def leaf_names(value, name)
        return [name].compact if !value.is_a?(Hash) || (value.empty? && name)

        value.flat_map { |key, child| leaf_names(child, [name, key].compact.join(".")) }
      end

      def valid_key?(key)
        return true if key && !key.empty? && key.split(".", -1).none?(&:empty?)

        @stderr.puts key ? "Invalid KEY: #{key}" : "Missing KEY"
        false
      end

      # Refuses to replace a group with a value, or a value with a group.
      def set_conflict?(data, keys)
        keys.each_index do |index|
          path = keys[0..index]
          return false unless data.is_a?(Hash) && data.key?(path.last)

          data = data[path.last]
          last = path.size == keys.size
          next if last ? !data.is_a?(Hash) || data.empty? : data.is_a?(Hash) || data.nil?

          @stderr.puts "#{path.join(".")} is a #{last ? "group" : "value"}. Delete it first: mcr delete #{path.join(".")}"
          return true
        end
        false
      end

      def read_value(key)
        return @stdin.read&.chomp unless @stdin.tty?

        @stderr.print "Value for #{key} (hidden): "
        value = @stdin.respond_to?(:noecho) ? @stdin.noecho(&:gets) : @stdin.gets
        @stderr.puts
        value&.chomp
      end

      def write
        input = @stdin.read
        hash = Credentials.parse_yaml(input)

        unless hash.is_a?(Hash)
          @stderr.puts "Input must be a YAML hash"
          return 1
        end

        warn_about_comments(Credentials.merge(hash, credentials_path: @credentials_path))
        0
      end

      def edit
        return 1 unless ensure_setup

        current = Credentials.load_document(credentials_path: @credentials_path)

        Tempfile.create(["mcr-credentials", ".yml"], private_tmpdir) do |file|
          file.chmod(0o600)
          original = current.data.empty? ? EDIT_TEMPLATE : current.text
          file.write(original)
          file.flush

          hash = edited = nil
          until hash
            return 1 unless @editor.call(file.path)

            edited = File.read(file.path, encoding: Encoding::UTF_8)
            if edited == original
              @stderr.puts "No changes"
              return 0
            end

            hash = parse_edited(edited)
            return 1 unless hash || edit_again?
          end

          Credentials.write_text(edited.delete_prefix(EDIT_TEMPLATE), credentials_path: @credentials_path)
        end

        0
      end

      # On Linux this folder is in memory and only its owner can open it. nil
      # means the system default.
      def private_tmpdir
        dir = ENV["XDG_RUNTIME_DIR"].to_s
        dir if !dir.empty? && File.directory?(dir) && File.writable?(dir)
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
