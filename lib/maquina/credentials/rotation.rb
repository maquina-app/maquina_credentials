# frozen_string_literal: true

require "securerandom"
require_relative "prompt"
require_relative "shell_profile"

module Maquina
  class Credentials
    # Re-encrypts credentials files with a new master key. The new key is shown
    # before anything changes, and every file is re-encrypted and checked before
    # the first one is replaced.
    class Rotation
      include Prompt

      def initialize(paths, stdin:, stderr:)
        @paths = paths
        @stdin = stdin
        @stderr = stderr
      end

      def run
        old_key = Credentials.master_key
        contents = decrypt_all(old_key)
        return false unless contents

        new_key = SecureRandom.hex(32)
        return false unless saved_by_user?(contents.keys, new_key)

        replace_files(contents, new_key)
        update_saved_key(old_key, new_key)
        @stderr.puts "Update #{ENV_KEY} anywhere else you use it: servers, CI, other computers."
        true
      end

      private

      def decrypt_all(key)
        missing = @paths.reject { |path| File.file?(path) }
        missing.each { |path| @stderr.puts "Credentials file not found: #{path}" }
        return if missing.any?

        # realpath, so a symlinked file is updated rather than replaced.
        @paths.map { |path| File.realpath(path) }.uniq.to_h do |path|
          [path, Credentials.decrypt(File.read(path), key)]
        rescue DecryptionFailed
          @stderr.puts "The current key does not open #{display(path)}. Nothing was changed."
          return nil
        end
      end

      def saved_by_user?(paths, new_key)
        @stderr.puts "These files will be re-encrypted with a new key:"
        paths.each { |path| @stderr.puts "  #{display(path)}" }
        @stderr.puts "Any other file that uses the current key needs to be included too:"
        @stderr.puts "  mcr rotate FILE FILE ..."
        @stderr.puts
        @stderr.puts "New key. Save it somewhere safe now:"
        @stderr.puts "  #{new_key}"
        @stderr.puts
        return true if confirm("Saved it, and every file is listed. Continue?", default: false)

        @stderr.puts "Nothing was changed. Discard that key."
        false
      end

      def replace_files(contents, new_key)
        staged = {}
        contents.each do |path, content|
          staged[path] = "#{path}.rotate.#{Process.pid}"
          File.write(staged[path], Credentials.encrypt(content, new_key), perm: 0o600)
          raise DecryptionFailed unless Credentials.decrypt(File.read(staged[path]), new_key).b == content.b
        end

        staged.each do |path, tmp|
          File.rename(tmp, path)
          @stderr.puts "Re-encrypted #{display(path)}"
        end
      ensure
        staged.each_value { |tmp| File.delete(tmp) if File.exist?(tmp) }
      end

      def update_saved_key(old_key, new_key)
        if Keychain.lookup == [:found, old_key]
          if Keychain.store(new_key)
            @stderr.puts "Updated the #{Keychain.name}."
          else
            @stderr.puts "Could not update the #{Keychain.name}: it still has the old key."
          end
        end

        profile = ShellProfile.new
        profile.files_with_key(old_key).each do |file|
          next unless confirm("Replace the old key in #{display(file)}?")

          profile.replace(file, old_key, new_key)
          @stderr.puts "Updated #{display(file)}."
        rescue SystemCallError => error
          @stderr.puts "Could not update #{display(file)}: #{error.message}"
        end

        return unless ENV[ENV_KEY] == old_key

        @stderr.puts "This terminal still has the old key. Open a new one, or run: unset #{ENV_KEY}"
      end
    end
  end
end
