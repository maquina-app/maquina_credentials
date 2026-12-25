# frozen_string_literal: true

module Maquina
  class Credentials
    # Finds and edits the shell startup file that exports the master key.
    class ShellProfile
      NAMES = %w[.zprofile .zshrc .zshenv .bash_profile .bash_login .profile .bashrc].freeze

      def self.display(path)
        path.start_with?("#{Dir.home}/") ? path.sub(Dir.home, "~") : path
      end

      # The file a new terminal reads. macOS terminals open login shells; most
      # Linux terminals do not, so they skip the login profile. nil for shells
      # whose profile we do not know how to write.
      def path
        return @path if defined?(@path)

        @path = case File.basename(ENV["SHELL"].to_s)
        when "zsh" then File.join(zsh_home, Credentials.macos? ? ".zprofile" : ".zshrc")
        when "bash" then Credentials.macos? ? bash_login_profile : File.join(Dir.home, ".bashrc")
        end
      end

      # Every startup file that sets the master key, optionally to a given value.
      def files_with_key(key = nil)
        value = key && /["']?#{Regexp.escape(key)}["']?\s*(?:#.*)?$/
        pattern = /^\s*(?:export\s+)?#{ENV_KEY}=#{value}/
        dirs = [zsh_home, Dir.home].uniq
        dirs.product(NAMES).map { |dir, name| File.join(dir, name) }
          .select { |file| File.file?(file) && File.binread(file).match?(pattern) }
      end

      def append(key)
        existing = File.file?(path) ? File.binread(path) : ""
        separator = (existing.empty? || existing.end_with?("\n")) ? "" : "\n"
        # The mode only applies when the profile is created here.
        File.open(path, "a", 0o600) { |file| file.write("#{separator}#{self.class.export_line(key)}\n") }
      end

      def self.export_line(key)
        "export #{ENV_KEY}=#{key}"
      end

      # Swaps the key in one file, keeping its mode and following symlinks.
      def replace(file, old_key, new_key)
        target = File.realpath(file)
        updated = File.binread(target).gsub(/^(\s*(?:export\s+)?#{ENV_KEY}=["']?)#{Regexp.escape(old_key)}/) { "#{$1}#{new_key}" }
        Credentials.atomic_write(target, updated, mode: File.stat(target).mode & 0o7777)
      end

      private

      def zsh_home
        zdotdir = ENV["ZDOTDIR"].to_s
        zdotdir.empty? ? Dir.home : zdotdir
      end

      # bash reads only the first of these that exists.
      def bash_login_profile
        candidates = %w[.bash_profile .bash_login .profile].map { |name| File.join(Dir.home, name) }
        candidates.find { |file| File.exist?(file) } || candidates.first
      end
    end
  end
end
