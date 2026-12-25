# frozen_string_literal: true

require "open3"

module Maquina
  class Credentials
    # Stores the master key in the macOS Keychain, or in the Linux Secret
    # Service (GNOME Keyring, KWallet) through secret-tool. Uses the system's own
    # commands so the gem stays dependency-free. The key never appears in a
    # command's arguments, where other processes could see it.
    module Keychain
      SERVICE = "maquina"
      ACCOUNT = "master-key"
      LABEL = "Maquina master key"
      TIMEOUT = 60 # leaves time to answer an unlock dialog
      MACOS_NOT_FOUND = 44

      module_function

      def name
        Credentials.macos? ? "macOS Keychain" : "system keyring"
      end

      # Command that shows the saved key.
      def show_command
        if Credentials.macos?
          "security find-generic-password -s #{SERVICE} -a #{ACCOUNT} -w"
        else
          "secret-tool lookup service #{SERVICE} account #{ACCOUNT}"
        end
      end

      # Returns [:found, key], [:missing, nil], or [:unavailable, nil] when there
      # is no keychain, or it is locked or cannot be read.
      def lookup
        status, out, err = run(*show_command.split)
        key = out.to_s.chomp
        return [:found, key] if status == 0 && !key.empty?

        [missing?(status, err) ? :missing : :unavailable, nil]
      end

      # Saves the key, replacing any earlier one, and reads it back to be sure.
      def store(key)
        return false unless key.match?(/\A[A-Za-z0-9+\/=_.-]+\z/)

        if Credentials.macos?
          run("security", "-i", input: "add-generic-password -U -s #{SERVICE} -a #{ACCOUNT} -l \"#{LABEL}\" -w \"#{key}\"\n")
        else
          run("secret-tool", "store", "--label=#{LABEL}", "service", SERVICE, "account", ACCOUNT, input: key)
        end

        lookup == [:found, key]
      end

      def missing?(status, err)
        return status == MACOS_NOT_FOUND if Credentials.macos?
        return false unless status == 1 && err.strip.empty?

        # lookup is also silent about an item in a locked keyring; search lists it.
        status, out, err = run("secret-tool", "search", "service", SERVICE, "account", ACCOUNT)
        !status.nil? && out.strip.empty? && err.strip.empty?
      end

      # Returns [exit status, stdout, stderr]; the status is nil when the command
      # does not exist or never answered.
      def run(*command, input: "")
        Open3.popen3(*command) do |stdin, stdout, stderr, thread|
          begin
            stdin.write(input)
            stdin.close
          rescue Errno::EPIPE
            # The command exited without reading its input.
          end

          unless thread.join(TIMEOUT)
            Process.kill("TERM", thread.pid)
            next [nil, "", ""]
          end

          [thread.value.exitstatus, stdout.read, stderr.read]
        end
      rescue SystemCallError
        [nil, "", ""]
      end
    end
  end
end
